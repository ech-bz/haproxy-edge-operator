mod provider;

use crate::{
    crds::{DomainClaim, IngressGroup},
    error::{OperatorError, Result},
    support::{components::DnsComponent, domain::DomainName},
};
use ech_k8s::{Component, CrMeta, K8sClient, NodeState, ResourcesExt};
use k8s_openapi::{ByteString, api::core::v1::Secret};
use kube::{ResourceExt, api::ListParams};
use provider::{Config, Registry};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub(crate) struct RecordSet {
    pub(crate) kind: String,
    pub(crate) ttl: u64,
    pub(crate) values: BTreeSet<String>,
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(transparent)]
pub(crate) struct Records(BTreeMap<String, Vec<RecordSet>>);

impl std::ops::Deref for Records {
    type Target = BTreeMap<String, Vec<RecordSet>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Records {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Records {
    pub(crate) fn record_values(&self, name: Option<&str>, kinds: &[&str]) -> BTreeSet<String> {
        self.0
            .iter()
            .filter(|(key, _)| name.is_none_or(|name| name == key.as_str()))
            .flat_map(|(_, entries)| entries)
            .filter(|record| kinds.contains(&record.kind.as_str()))
            .flat_map(|record| record.values.iter().cloned())
            .collect()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "backend", content = "config")]
pub(crate) enum DnsProvider {
    Api(Config),
    Uns(String),
}

impl DnsProvider {
    pub(crate) fn supports_https_records(&self) -> bool {
        matches!(self, Self::Api(config) if config.provider != "duckdns")
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct DnsTarget {
    pub(crate) zone: String,
    pub(crate) domain: String,
    pub(crate) secret_name: String,
    pub(crate) secret_namespace: String,
    pub(crate) claim_uid: String,
    pub(crate) provider: DnsProvider,
    pub(crate) ttl: i64,
    pub(crate) state_namespace: String,
}

impl DnsTarget {
    pub(crate) fn record_name(&self) -> String {
        if self.domain == self.zone {
            String::new()
        } else {
            self.domain
                .strip_suffix(&format!(".{}", self.zone))
                .unwrap()
                .to_string()
        }
    }

    pub(crate) async fn new(
        client: &K8sClient,
        group: &IngressGroup,
        state_namespace: &str,
        known: &[DnsState],
    ) -> Result<Vec<Self>> {
        let registry = Registry::new()?;
        let requested = group.domains()?;
        let mut targets = Vec::new();
        for claim in client
            .all::<DomainClaim>()
            .api()
            .list(&ListParams::default())
            .await?
            .items
        {
            if claim.metadata.deletion_timestamp.is_some() || !claim.held_by(group) {
                continue;
            }
            let domain = DomainName::new(&claim.spec.domain)?.0;
            if !requested.contains(&domain) {
                continue;
            }
            let credentials = &claim.spec.credentials_secret_ref;
            let secret = client
                .namespaced::<Secret>(&credentials.namespace)
                .api()
                .get(&credentials.name)
                .await?;
            let data = secret.data.unwrap_or_default();
            let provider = if DomainName::is_uns(&domain) {
                let key = data.get("uns-private-key").ok_or_else(|| {
                    OperatorError::Config(format!(
                        "Secret {}/{} has no uns-private-key",
                        credentials.namespace, credentials.name
                    ))
                })?;
                let key = std::str::from_utf8(&key.0)
                    .map_err(|_| OperatorError::Config("invalid UNS private key encoding".into()))?
                    .trim()
                    .to_string();
                DnsProvider::Uns(key)
            } else {
                let provider: Config = serde_json::from_slice(
                    &data
                        .get("provider.json")
                        .ok_or_else(|| {
                            OperatorError::Config(format!(
                                "Secret {}/{} has no provider.json",
                                credentials.namespace, credentials.name
                            ))
                        })?
                        .0,
                )
                .map_err(|_| OperatorError::Config("invalid DNS provider.json".into()))?;
                DnsProvider::Api(provider)
            };
            let claim_uid = claim
                .uid()
                .ok_or_else(|| OperatorError::Config("DomainClaim has no UID".into()))?;
            let zone = match known.iter().find(|state| {
                state.target.claim_uid == claim_uid
                    && state.target.domain == domain
                    && state.target.secret_name == credentials.name
                    && state.target.secret_namespace == credentials.namespace
                    && state.target.same_provider(&provider)
            }) {
                Some(state) => state.target.zone.clone(),
                None => registry.create(&provider)?.zone(&domain).await?,
            };
            if !DomainName::is_valid(&zone)
                || (domain != zone && !domain.ends_with(&format!(".{zone}")))
            {
                return Err(OperatorError::Config("invalid discovered DNS zone".into()));
            }
            targets.push(Self {
                zone,
                domain,
                secret_name: credentials.name.clone(),
                secret_namespace: credentials.namespace.clone(),
                claim_uid,
                provider,
                ttl: claim.spec.ttl.unwrap_or(300),
                state_namespace: state_namespace.into(),
            });
        }
        targets.sort_by(|a, b| a.domain.cmp(&b.domain));
        Ok(targets)
    }

    pub(crate) fn same_provider(&self, provider: &DnsProvider) -> bool {
        match (&self.provider, provider) {
            (DnsProvider::Api(a), DnsProvider::Api(b)) => a.provider == b.provider,
            (DnsProvider::Uns(_), DnsProvider::Uns(_)) => true,
            _ => false,
        }
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.claim_uid == other.claim_uid
            && self.zone == other.zone
            && self.same_provider(&other.provider)
            && match &other.provider {
                DnsProvider::Api(_) => {
                    self.secret_namespace == other.secret_namespace
                        && self.secret_name == other.secret_name
                }
                DnsProvider::Uns(_) => true,
            }
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct DnsState {
    pub(crate) target: DnsTarget,
    pub(crate) records: Records,
    pub(crate) previous: Records,
    pub(crate) synced: bool,
    pub(crate) initialized: bool,
    pub(crate) draining: bool,
    pub(crate) drain_until: u64,
    pub(crate) cache_until: u64,
}

impl DnsState {
    pub(crate) fn update_records(&mut self, records: Records) -> bool {
        if self.records == records {
            return false;
        }
        self.records = records;
        self.synced = false;
        true
    }

    pub(crate) async fn load(client: &K8sClient, group: &IngressGroup) -> Result<Vec<Self>> {
        let Some(secret) = client
            .namespaced::<Secret>(&group.cr_ns()?)
            .api()
            .get_opt(&DnsComponent.name(group.owner()?))
            .await?
        else {
            return Ok(Vec::new());
        };
        let data = secret
            .data
            .as_ref()
            .and_then(|data| data.get("state.json"))
            .ok_or_else(|| OperatorError::Config("DNS state Secret has no state.json".into()))?;
        serde_json::from_slice(&data.0)
            .map_err(|_| OperatorError::Config("invalid DNS state".into()))
    }

    pub(crate) async fn store(
        states: &[Self],
        client: &K8sClient,
        group: &IngressGroup,
    ) -> Result<()> {
        let secrets = client.namespaced::<Secret>(&group.cr_ns()?);
        let name = DnsComponent.name(group.owner()?);
        let data = BTreeMap::from([("state.json".into(), ByteString(serde_json::to_vec(states)?))]);
        if secrets
            .api()
            .get_opt(&name)
            .await?
            .is_some_and(|secret| secret.data.as_ref() == Some(&data))
        {
            return Ok(());
        }
        secrets
            .apply(
                &name,
                &Secret {
                    metadata: group.metadata(&group.cr_ns()?, DnsComponent)?,
                    data: Some(data),
                    ..Default::default()
                },
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn sync(
        states: &mut [Self],
        client: &K8sClient,
        group: &IngressGroup,
    ) -> Result<NodeState> {
        let timestamp = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .map_err(|_| OperatorError::Config("system clock is before UNIX epoch".into()))
        };
        let registry = Registry::new()?;
        for state in states.iter() {
            registry
                .create(&state.target.provider)?
                .validate(&state.records)?;
        }
        Self::store(states, client, group).await?;
        let mut pending = false;
        for index in 0..states.len() {
            let now = timestamp()?;
            let state = &mut states[index];
            if state.records.is_empty()
                && state.previous.is_empty()
                && state.synced
                && !state.draining
            {
                continue;
            }
            if state.synced
                && !state.draining
                && state.records == state.previous
                && now < state.cache_until
            {
                continue;
            }
            let mut provider = registry.create(&state.target.provider)?;
            if now >= state.cache_until {
                match provider.zone(&state.target.domain).await {
                    Ok(zone) => {
                        if zone != state.target.zone {
                            state.target.zone = zone;
                            state.synced = false;
                        }
                    }
                    Err(error) if error.deferred() => {
                        pending = true;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            let plan = match provider.plan(state).await {
                Ok(plan) => plan,
                Err(error) if error.deferred() => {
                    pending = true;
                    continue;
                }
                Err(error) => return Err(error),
            };
            if !state.synced || plan.changed() {
                state.synced = false;
                state.cache_until = state.cache_until.max(timestamp()? + plan.ttl);
                Self::store(states, client, group).await?;
            }
            let applied = provider.apply(&states[index], &plan, client).await;
            let (outcome, effective_ttl) = match applied {
                Ok(applied) => applied,
                Err(error) if error.deferred() => {
                    pending = true;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let state = &mut states[index];
            if !state.synced {
                state.cache_until = state.cache_until.max(timestamp()? + effective_ttl);
                Self::store(states, client, group).await?;
            }
            if outcome == NodeState::Pending {
                pending = true;
                continue;
            }
            let state = &mut states[index];
            let now = timestamp()?;
            if !state.synced {
                state.cache_until = state.cache_until.max(now + effective_ttl);
                if state.draining {
                    state.drain_until = state.cache_until;
                }
                state.previous = state.records.clone();
                state.synced = true;
                Self::store(states, client, group).await?;
            }
            pending |= states[index].draining && now < states[index].drain_until;
        }
        Ok(if pending {
            NodeState::Pending
        } else {
            NodeState::Ready
        })
    }
}
