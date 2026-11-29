use super::{Change, Entry, Http, Provider, RecordProvider};
use crate::error::{OperatorError, Result};
use async_trait::async_trait;
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    token: String,
}

pub(super) struct Cloudflare {
    credentials: Credentials,
    client: Client,
    zones: BTreeMap<String, String>,
}

impl Cloudflare {
    pub(super) fn create(credentials: Value, client: Client) -> Result<Box<dyn Provider>> {
        let credentials = serde_json::from_value(credentials)
            .map_err(|_| OperatorError::Config("invalid Cloudflare credentials".into()))?;
        Ok(Box::new(Self {
            credentials,
            client,
            zones: BTreeMap::new(),
        }))
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Option<Value>> {
        let request = self
            .client
            .request(
                method.clone(),
                format!("https://api.cloudflare.com/client/v4{path}"),
            )
            .bearer_auth(&self.credentials.token);
        let request = if let Some(body) = body {
            request.json(&body)
        } else {
            request
        };
        let response = Http::json("Cloudflare", &method, request, &[StatusCode::NOT_FOUND]).await?;
        if response
            .as_ref()
            .is_some_and(|value| value["success"] != true)
        {
            return Err(OperatorError::Config(format!(
                "Cloudflare DNS {method}: API rejected request"
            )));
        }
        Ok(response)
    }

    async fn zone_id(&mut self, zone: &str) -> Result<String> {
        if !self.zones.contains_key(zone) {
            RecordProvider::zone(self, zone).await?;
        }
        self.zones
            .get(zone)
            .cloned()
            .ok_or_else(|| OperatorError::Config(format!("DNS zone {zone} disappeared")))
    }
}

#[async_trait]
impl RecordProvider for Cloudflare {
    async fn zone(&mut self, domain: &str) -> Result<String> {
        let mut page = 1;
        loop {
            let response = self
                .request(
                    Method::GET,
                    &format!("/zones?per_page=50&page={page}"),
                    None,
                )
                .await?
                .ok_or_else(|| OperatorError::Config("Cloudflare zones endpoint missing".into()))?;
            for zone in response["result"]
                .as_array()
                .ok_or_else(|| OperatorError::Config("invalid Cloudflare zones".into()))?
            {
                let name = zone["name"]
                    .as_str()
                    .ok_or_else(|| OperatorError::Config("Cloudflare zone has no name".into()))?;
                let id = zone["id"]
                    .as_str()
                    .ok_or_else(|| OperatorError::Config("Cloudflare zone has no ID".into()))?;
                self.zones.insert(name.to_string(), id.to_string());
            }
            if page >= response["result_info"]["total_pages"].as_u64().unwrap_or(1) {
                break;
            }
            page += 1;
        }
        self.zones
            .keys()
            .filter(|zone| domain == zone.as_str() || domain.ends_with(&format!(".{zone}")))
            .max_by_key(|zone| zone.len())
            .cloned()
            .ok_or_else(|| OperatorError::Config(format!("no accessible DNS zone for {domain}")))
    }

    async fn read(&mut self, zone: &str, name: &str, kind: &str) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        let fqdn = if name.is_empty() {
            zone.to_string()
        } else {
            format!("{name}.{zone}")
        };
        let mut page = 1;
        let prefix = format!(
            "/zones/{}/dns_records?type={kind}&name={fqdn}&per_page=100",
            self.zone_id(zone).await?
        );
        loop {
            let path = format!("{prefix}&page={page}");
            let response = self
                .request(Method::GET, &path, None)
                .await?
                .ok_or_else(|| OperatorError::Config("DNS records endpoint missing".into()))?;
            let records = response["result"]
                .as_array()
                .ok_or_else(|| OperatorError::Config("invalid DNS records response".into()))?;
            for record in records {
                let host = record["name"].as_str().unwrap_or_default();
                if record["type"] != kind || (host.trim_end_matches('.') != fqdn) {
                    continue;
                }
                let mut value = if matches!(kind, "HTTPS" | "SVCB") {
                    let data = &record["data"];
                    let priority = data["priority"].as_f64().ok_or_else(|| {
                        OperatorError::Config("Cloudflare service binding has no priority".into())
                    })?;
                    let target = data["target"].as_str().ok_or_else(|| {
                        OperatorError::Config("Cloudflare service binding has no target".into())
                    })?;
                    let params = data["value"].as_str().ok_or_else(|| {
                        OperatorError::Config("Cloudflare service binding has no parameters".into())
                    })?;
                    format!("{priority} {target} {params}")
                        .trim_end()
                        .to_string()
                } else {
                    record["content"]
                        .as_str()
                        .ok_or_else(|| OperatorError::Config("DNS record has no RDATA".into()))?
                        .to_string()
                };
                if kind == "TXT" && !value.starts_with('"') {
                    value = serde_json::to_string(&value)?;
                }
                entries.push(Entry::new(record, value)?);
            }
            if page >= response["result_info"]["total_pages"].as_u64().unwrap_or(1) {
                break;
            }
            page += 1;
        }
        Ok(entries)
    }

    async fn write(&mut self, zone: &str, changes: &[Change]) -> Result<()> {
        let mut deletes = Vec::new();
        let mut posts = Vec::new();
        for change in changes {
            let mut remaining = change.record.values.clone();
            for entry in &change.current {
                if entry.ttl == change.record.ttl
                    && !entry.proxied
                    && remaining.remove(&entry.value)
                {
                    continue;
                }
                deletes.push(json!({"id": entry.id}));
            }
            for value in remaining {
                let name = if change.name.is_empty() {
                    zone.to_string()
                } else {
                    format!("{}.{zone}", change.name)
                };
                let mut body = json!({
                    "name": name,
                    "type": change.record.kind,
                    "ttl": change.record.ttl,
                });
                if matches!(change.record.kind.as_str(), "HTTPS" | "SVCB") {
                    let mut parts = value.splitn(3, ' ');
                    let priority = parts
                        .next()
                        .and_then(|value| value.parse::<u16>().ok())
                        .ok_or_else(|| {
                            OperatorError::Config("invalid service binding priority".into())
                        })?;
                    let target = parts.next().ok_or_else(|| {
                        OperatorError::Config("missing service binding target".into())
                    })?;
                    body["data"] = json!({"priority": priority, "target": target, "value": parts.next().unwrap_or_default()});
                } else {
                    body["content"] = json!(value);
                }
                if matches!(change.record.kind.as_str(), "A" | "AAAA") {
                    body["proxied"] = json!(false);
                }
                posts.push(body);
            }
        }
        let id = self.zone_id(zone).await?;
        self.request(
            Method::POST,
            &format!("/zones/{id}/dns_records/batch"),
            Some(json!({"deletes": deletes, "posts": posts})),
        )
        .await?;
        Ok(())
    }

    fn cache_ttl(&self, ttl: u64) -> u64 {
        if ttl == 1 { 300 } else { ttl }
    }
}
