mod cloudflare;
mod desec;
mod duckdns;
mod easydns;
mod uns;

use super::{DnsProvider, DnsState, RecordSet, Records};
use crate::error::{OperatorError, Result};
use async_trait::async_trait;
use ech_k8s::{K8sClient, NodeState};
use hickory_resolver::proto::{
    rr::{RData, RecordType},
    serialize::binary::BinEncodable,
};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Config {
    pub(super) provider: String,
    #[serde(flatten)]
    credentials: Map<String, Value>,
}

type Factory = fn(Value, Client) -> Result<Box<dyn Provider>>;

pub(super) struct Registry {
    factories: BTreeMap<&'static str, Factory>,
    client: Client,
}

impl Registry {
    pub(super) fn new() -> Result<Self> {
        let mut registry = Self {
            factories: BTreeMap::new(),
            client: Client::builder()
                .timeout(Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none())
                .user_agent(concat!(
                    env!("CARGO_PKG_NAME"),
                    "/",
                    env!("CARGO_PKG_VERSION")
                ))
                .build()
                .map_err(|_| OperatorError::Config("cannot create DNS API client".into()))?,
        };
        registry.register("cloudflare", cloudflare::Cloudflare::create);
        registry.register("desec", desec::Desec::create);
        registry.register("duckdns", duckdns::Duckdns::create);
        registry.register("easydns", easydns::Easydns::create);
        registry.register("uns", uns::Uns::create);
        Ok(registry)
    }

    fn register(&mut self, name: &'static str, factory: Factory) {
        assert!(self.factories.insert(name, factory).is_none());
    }

    pub(super) fn create(&self, provider: &DnsProvider) -> Result<Box<dyn Provider>> {
        let (name, credentials) = match provider {
            DnsProvider::Api(config) => (
                config.provider.as_str(),
                Value::Object(config.credentials.clone()),
            ),
            DnsProvider::Uns(key) => ("uns", json!({"private_key":key})),
        };
        let factory = self
            .factories
            .get(name)
            .ok_or_else(|| OperatorError::Config("unknown DNS provider".into()))?;
        factory(credentials, self.client.clone())
    }
}

pub(super) struct Entry {
    id: String,
    value: String,
    ttl: u64,
    proxied: bool,
}

impl RecordSet {
    fn matches(&self, entries: &[Entry]) -> Result<bool> {
        if entries
            .iter()
            .any(|entry| entry.ttl != self.ttl || entry.proxied)
        {
            return Ok(false);
        }
        let canonical = |value: &str| -> Result<Vec<u8>> {
            if !matches!(self.kind.as_str(), "HTTPS" | "SVCB") {
                return Ok(value.as_bytes().to_vec());
            }
            let RData::SVCB(mut record) = RData::try_from_str(RecordType::SVCB, value)
                .map_err(|_| OperatorError::Config(format!("invalid DNS {} RDATA", self.kind)))?
            else {
                unreachable!()
            };
            record.target_name = record.target_name.to_lowercase();
            record.svc_params.sort_by_key(|(key, _)| u16::from(*key));
            record
                .to_bytes()
                .map_err(|_| OperatorError::Config(format!("invalid DNS {} RDATA", self.kind)))
        };
        let actual = entries
            .iter()
            .map(|entry| canonical(&entry.value))
            .collect::<Result<BTreeSet<_>>>()?;
        let desired = self
            .values
            .iter()
            .map(|value| canonical(value))
            .collect::<Result<BTreeSet<_>>>()?;
        Ok(actual == desired)
    }
}

impl Entry {
    fn new(record: &Value, value: String) -> Result<Self> {
        Ok(Self {
            id: record["id"]
                .as_str()
                .map(str::to_string)
                .or_else(|| record["id"].as_u64().map(|id| id.to_string()))
                .ok_or_else(|| OperatorError::Config("DNS record has no ID".into()))?,
            ttl: record["ttl"]
                .as_u64()
                .or_else(|| record["ttl"].as_str()?.parse().ok())
                .ok_or_else(|| OperatorError::Config("DNS record has no TTL".into()))?,
            value,
            proxied: record["proxied"] == true,
        })
    }
}

pub(super) struct Change {
    name: String,
    record: RecordSet,
    current: Vec<Entry>,
}

pub(super) struct Plan {
    changes: Vec<Change>,
    pub(super) ttl: u64,
}

impl Plan {
    pub(super) fn changed(&self) -> bool {
        !self.changes.is_empty()
    }
}

#[async_trait]
pub(super) trait Provider: Send + Sync {
    fn validate(&self, _records: &Records) -> Result<()> {
        Ok(())
    }
    async fn zone(&mut self, domain: &str) -> Result<String>;
    async fn plan(&mut self, state: &DnsState) -> Result<Plan>;
    async fn apply(
        &mut self,
        state: &DnsState,
        plan: &Plan,
        client: &K8sClient,
    ) -> Result<(NodeState, u64)>;
}

#[async_trait]
trait RecordProvider: Send + Sync {
    async fn zone(&mut self, domain: &str) -> Result<String>;
    async fn read(&mut self, zone: &str, name: &str, kind: &str) -> Result<Vec<Entry>>;
    async fn write(&mut self, zone: &str, changes: &[Change]) -> Result<()>;
    fn cache_ttl(&self, ttl: u64) -> u64 {
        ttl
    }
}

#[async_trait]
impl<T: RecordProvider> Provider for T {
    async fn zone(&mut self, domain: &str) -> Result<String> {
        RecordProvider::zone(self, domain).await
    }

    async fn plan(&mut self, state: &DnsState) -> Result<Plan> {
        let target = &state.target;
        let records = &state.records;
        let previous = &state.previous;
        let zone = &target.zone;
        let owner = &target.claim_uid;
        let mut changes = Vec::new();
        let mut ttl = previous
            .values()
            .flatten()
            .map(|record| record.ttl)
            .max()
            .unwrap_or(target.ttl as u64);
        let keys: BTreeSet<_> = records
            .iter()
            .chain(previous.iter())
            .flat_map(|(name, entries)| entries.iter().map(move |entry| (name, &entry.kind)))
            .collect();
        let owner = serde_json::to_string(&format!("haproxy-edge-operator:{owner}"))?;
        for (name, kind) in keys {
            let desired = records
                .get(name)
                .into_iter()
                .flatten()
                .find(|record| &record.kind == kind);
            let old = previous
                .get(name)
                .into_iter()
                .flatten()
                .find(|record| &record.kind == kind);
            let record = desired.cloned().unwrap_or_else(|| RecordSet {
                kind: kind.clone(),
                ttl: old.map_or(0, |old| old.ttl),
                values: BTreeSet::new(),
            });
            let marker_name = format!(
                "_haproxy-edge.{}{}",
                kind.to_lowercase(),
                if name.is_empty() {
                    String::new()
                } else {
                    format!(".{}", name.replace('*', "_wildcard"))
                }
            );
            let marker = self.read(zone, &marker_name, "TXT").await?;
            if marker.iter().any(|entry| entry.value != owner) {
                return Err(OperatorError::Config(format!(
                    "DNS {name}.{zone} {kind} belongs to another owner"
                )));
            }
            let current = self.read(zone, name, kind).await?;
            if record.values.is_empty() && marker.is_empty() && !current.is_empty() {
                return Err(OperatorError::Config(format!(
                    "DNS {name}.{zone} {kind} has no ownership marker; refusing cleanup"
                )));
            }
            ttl = ttl.max(self.cache_ttl(record.ttl)).max(
                current
                    .iter()
                    .map(|entry| self.cache_ttl(entry.ttl))
                    .max()
                    .unwrap_or(0),
            );
            let marker_record = RecordSet {
                kind: "TXT".into(),
                ttl: record.ttl,
                values: if record.values.is_empty() {
                    BTreeSet::new()
                } else {
                    BTreeSet::from([owner.clone()])
                },
            };
            let marker_change = Change {
                name: marker_name,
                record: marker_record,
                current: marker,
            };
            let data_change = Change {
                name: name.clone(),
                record,
                current,
            };
            let ordered = if data_change.record.values.is_empty() {
                [data_change, marker_change]
            } else {
                [marker_change, data_change]
            };
            for change in ordered {
                if !change.record.matches(&change.current)? {
                    changes.push(change);
                }
            }
        }
        Ok(Plan { changes, ttl })
    }

    async fn apply(
        &mut self,
        state: &DnsState,
        plan: &Plan,
        _client: &K8sClient,
    ) -> Result<(NodeState, u64)> {
        let zone = &state.target.zone;
        if plan.changed() {
            self.write(zone, &plan.changes).await?;
        }
        for change in &plan.changes {
            let actual = self.read(zone, &change.name, &change.record.kind).await?;
            if !change.record.matches(&actual)? {
                let name = if change.name.is_empty() {
                    zone.to_string()
                } else {
                    format!("{}.{zone}", change.name)
                };
                return Err(OperatorError::Config(format!(
                    "DNS {name} {} does not match the requested RRSet",
                    change.record.kind
                )));
            }
        }
        Ok((NodeState::Ready, plan.ttl))
    }
}

struct Http;

impl Http {
    fn throttled(status: StatusCode, body: &str) -> bool {
        if status == StatusCode::TOO_MANY_REQUESTS || status.as_u16() == 420 {
            return true;
        }
        let body = body.to_ascii_lowercase();
        ["throttled", "rate limit", "too many requests"]
            .iter()
            .any(|marker| body.contains(marker))
    }

    fn describe(error: &(dyn std::error::Error + 'static)) -> String {
        let mut out = error.to_string();
        let mut current = error.source();
        while let Some(source) = current {
            out.push_str(": ");
            out.push_str(&source.to_string());
            current = source.source();
        }
        out
    }

    async fn send(
        label: &str,
        method: &Method,
        request: RequestBuilder,
        missing: &[StatusCode],
    ) -> Result<Option<Vec<u8>>> {
        let response = request.send().await.map_err(|error| {
            OperatorError::Deferred(format!("{label} DNS {method}: {}", Self::describe(&error)))
        })?;
        let status = response.status();
        if method == Method::GET && missing.contains(&status) {
            return Ok(None);
        }
        let retry = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let bytes = response.bytes().await.map_err(|error| {
            OperatorError::Deferred(format!(
                "{label} DNS: incomplete response: {}",
                Self::describe(&error)
            ))
        })?;
        let body = String::from_utf8_lossy(&bytes);
        if Self::throttled(status, &body) {
            return Err(OperatorError::Throttled(retry));
        }
        if !status.is_success() {
            let detail: String = body.chars().take(200).collect();
            let message = format!("{label} DNS {method}: HTTP {status}: {detail}");
            if status.is_server_error() {
                return Err(OperatorError::Deferred(message));
            }
            return Err(OperatorError::Config(message));
        }
        Ok(Some(bytes.to_vec()))
    }

    async fn json(
        label: &str,
        method: &Method,
        request: RequestBuilder,
        missing: &[StatusCode],
    ) -> Result<Option<Value>> {
        let Some(bytes) = Self::send(label, method, request, missing).await? else {
            return Ok(None);
        };
        Ok(Some(if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .map_err(|_| OperatorError::Config(format!("{label} DNS: invalid JSON response")))?
        }))
    }
}
