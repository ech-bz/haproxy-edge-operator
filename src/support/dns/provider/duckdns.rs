use super::{Change, Entry, Http, Plan, Provider};
use crate::{
    error::{OperatorError, Result},
    support::dns::{DnsState, RecordSet, Records},
};
use async_trait::async_trait;
use ech_k8s::{K8sClient, NodeState};
use hickory_resolver::{
    TokioResolver,
    config::{NameServerConfig, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::rr::{RData, RecordType},
};
use reqwest::{Client, Method};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    token: String,
}

pub(super) struct Duckdns {
    credentials: Credentials,
    client: Client,
    resolver: Option<TokioResolver>,
}

impl Duckdns {
    pub(super) fn create(credentials: Value, client: Client) -> Result<Box<dyn Provider>> {
        let credentials = serde_json::from_value(credentials)
            .map_err(|_| OperatorError::Config("invalid DuckDNS credentials".into()))?;
        Ok(Box::new(Self {
            credentials,
            client,
            resolver: None,
        }))
    }

    async fn request(&self, body: Value) -> Result<()> {
        let request = self
            .client
            .get("https://www.duckdns.org/update")
            .query(&[("token", &self.credentials.token)])
            .query(&body);
        let bytes = Http::send("DuckDNS", &Method::GET, request, &[])
            .await?
            .unwrap();
        if bytes.trim_ascii() != b"OK" {
            return Err(OperatorError::Config("DuckDNS rejected update".into()));
        }
        Ok(())
    }

    async fn read(&mut self, zone: &str, name: &str, kind: &str) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        if self.resolver.is_none() {
            let system = TokioResolver::builder_tokio()
                .map_err(|_| OperatorError::Config("cannot read system DNS configuration".into()))?
                .build()
                .map_err(|_| OperatorError::Config("cannot create system DNS resolver".into()))?;
            let nameservers = system
                .lookup("duckdns.org.", RecordType::NS)
                .await
                .map_err(|_| OperatorError::Config("cannot discover DuckDNS nameservers".into()))?;
            let mut servers = Vec::new();
            for record in nameservers.answers() {
                if let RData::NS(name) = &record.data {
                    let addresses = system.lookup_ip(name.0.clone()).await.map_err(|_| {
                        OperatorError::Config("cannot resolve DuckDNS nameserver".into())
                    })?;
                    servers.extend(addresses.iter().map(NameServerConfig::udp_and_tcp));
                }
            }
            if servers.is_empty() {
                return Err(OperatorError::Config(
                    "DuckDNS has no reachable nameservers".into(),
                ));
            }
            let config = ResolverConfig::from_name_servers(servers);
            let mut builder =
                TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
            let options = builder.options_mut();
            options.cache_size = 0;
            options.recursion_desired = false;
            options.timeout = Duration::from_secs(3);
            self.resolver = Some(
                builder
                    .build()
                    .map_err(|_| OperatorError::Config("cannot create DuckDNS resolver".into()))?,
            );
        }
        let fqdn = if name.is_empty() {
            format!("{zone}.")
        } else {
            format!("{name}.{zone}.")
        };
        let kind = kind
            .parse::<RecordType>()
            .map_err(|_| OperatorError::Config("invalid DNS record type".into()))?;
        let response = match self.resolver.as_ref().unwrap().lookup(fqdn, kind).await {
            Ok(response) => response,
            Err(error) if error.is_no_records_found() => return Ok(entries),
            Err(_) => {
                return Err(OperatorError::Config(
                    "DuckDNS authoritative DNS query failed".into(),
                ));
            }
        };
        for record in response
            .answers()
            .iter()
            .filter(|record| record.record_type() == kind)
        {
            let value = match &record.data {
                RData::TXT(value) => {
                    let text = String::from_utf8(value.txt_data.concat()).map_err(|_| {
                        OperatorError::Config("invalid DuckDNS TXT encoding".into())
                    })?;
                    if text.is_empty() {
                        continue;
                    }
                    serde_json::to_string(&text)?
                }
                value => value.to_string(),
            };
            entries.push(Entry {
                id: String::new(),
                value,
                ttl: u64::from(record.ttl),
                proxied: false,
            });
        }
        Ok(entries)
    }
}

#[async_trait]
impl Provider for Duckdns {
    fn validate(&self, records: &Records) -> Result<()> {
        if records
            .values()
            .flatten()
            .any(|record| !matches!(record.kind.as_str(), "A" | "AAAA"))
        {
            return Err(OperatorError::Config(
                "DuckDNS API cannot publish HTTPS or other arbitrary DNS record types".into(),
            ));
        }
        if ["A", "AAAA"]
            .iter()
            .any(|kind| records.record_values(None, &[kind]).len() > 1)
        {
            return Err(OperatorError::Config(
                "DuckDNS supports one IPv4 and one IPv6 address per domain".into(),
            ));
        }
        Ok(())
    }

    async fn zone(&mut self, domain: &str) -> Result<String> {
        let name = domain
            .strip_suffix(".duckdns.org")
            .filter(|name| !name.is_empty() && !name.contains('.'));
        if name.is_none() || domain.contains('*') {
            return Err(OperatorError::Config(
                "DuckDNS requires a registered <name>.duckdns.org domain".into(),
            ));
        }
        Ok(domain.into())
    }

    async fn plan(&mut self, state: &DnsState) -> Result<Plan> {
        let target = &state.target;
        let records = &state.records;
        let zone = &target.zone;
        let desired: BTreeMap<_, _> = ["A", "AAAA"]
            .map(|kind| (kind, records.record_values(None, &[kind])))
            .into();
        let values = |entries: &[Entry]| {
            entries
                .iter()
                .map(|entry| entry.value.clone())
                .collect::<BTreeSet<_>>()
        };
        let owner = format!("haproxy-edge-operator:{}", target.claim_uid);
        let owned = BTreeSet::from([serde_json::to_string(&owner)?]);
        let marker = self.read(zone, "", "TXT").await?;
        if !marker.is_empty() && values(&marker) != owned {
            return Err(OperatorError::Config(format!(
                "DuckDNS {zone} TXT belongs to another owner"
            )));
        }
        let mut current = BTreeMap::new();
        for kind in ["A", "AAAA"] {
            current.insert(kind, self.read(zone, "", kind).await?);
        }
        let publishing = desired.values().any(|values| !values.is_empty());
        if !publishing && marker.is_empty() && current.values().any(|values| !values.is_empty()) {
            return Err(OperatorError::Config(format!(
                "DuckDNS {zone} has no ownership marker; refusing cleanup"
            )));
        }
        let changed = current
            .iter()
            .any(|(kind, records)| values(records) != desired[kind])
            || publishing && marker.is_empty()
            || !publishing && !marker.is_empty();
        let ttl = current
            .values()
            .flatten()
            .map(|entry| entry.ttl)
            .max()
            .unwrap_or(0);
        let mut changes = Vec::new();
        if changed {
            changes.push(Change {
                name: String::new(),
                record: RecordSet {
                    kind: "TXT".into(),
                    ttl,
                    values: if publishing { owned } else { BTreeSet::new() },
                },
                current: marker,
            });
            for (kind, current) in current {
                changes.push(Change {
                    name: String::new(),
                    record: RecordSet {
                        kind: kind.into(),
                        ttl,
                        values: desired[kind].clone(),
                    },
                    current,
                });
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
        if !plan.changed() {
            return Ok((NodeState::Ready, plan.ttl));
        }
        let marker = &plan.changes[0];
        let addresses = &plan.changes[1..];
        let publishing = !marker.record.values.is_empty();
        let domain = zone.strip_suffix(".duckdns.org").unwrap();
        let values = |entries: &[Entry]| {
            entries
                .iter()
                .map(|entry| entry.value.clone())
                .collect::<BTreeSet<_>>()
        };
        let mut ttl = plan.ttl;
        if publishing && marker.current.is_empty() {
            let owner: String = serde_json::from_str(marker.record.values.first().unwrap())?;
            self.request(json!({"domains": domain, "txt": owner}))
                .await?;
            if values(&self.read(zone, "", "TXT").await?) != marker.record.values {
                return Ok((NodeState::Pending, ttl));
            }
        }
        if addresses
            .iter()
            .any(|change| values(&change.current) != change.record.values)
        {
            if addresses
                .iter()
                .any(|change| !change.current.is_empty() && change.record.values.is_empty())
            {
                self.request(json!({"domains": domain, "clear": true}))
                    .await?;
            }
            if publishing {
                let mut update = json!({"domains": domain});
                for change in addresses {
                    if let Some(address) = change.record.values.first() {
                        let parameter = if change.record.kind == "A" {
                            "ip"
                        } else {
                            "ipv6"
                        };
                        update[parameter] = json!(address);
                    }
                }
                self.request(update).await?;
            }
        }
        let mut outcome = NodeState::Ready;
        for change in addresses {
            let actual = self.read(zone, "", &change.record.kind).await?;
            ttl = ttl.max(actual.iter().map(|entry| entry.ttl).max().unwrap_or(0));
            if values(&actual) != change.record.values {
                outcome = NodeState::Pending;
            }
        }
        if outcome == NodeState::Ready && !publishing && !marker.current.is_empty() {
            self.request(json!({"domains": domain, "txt": "", "clear": true}))
                .await?;
            if !self.read(zone, "", "TXT").await?.is_empty() {
                outcome = NodeState::Pending;
            }
        }
        Ok((outcome, ttl))
    }
}
