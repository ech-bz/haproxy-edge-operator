use super::{Change, Entry, Http, Provider, RecordProvider};
use crate::error::{OperatorError, Result};
use async_trait::async_trait;
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    token: String,
    api_key: String,
}

pub(super) struct Easydns {
    credentials: Credentials,
    client: Client,
}

impl Easydns {
    pub(super) fn create(credentials: Value, client: Client) -> Result<Box<dyn Provider>> {
        let credentials = serde_json::from_value(credentials)
            .map_err(|_| OperatorError::Config("invalid easyDNS credentials".into()))?;
        Ok(Box::new(Self {
            credentials,
            client,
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
            .request(method.clone(), format!("https://rest.easydns.net{path}"))
            .basic_auth(&self.credentials.token, Some(&self.credentials.api_key));
        let request = if let Some(body) = body {
            request.json(&body)
        } else {
            request
        };
        let response = Http::json(
            "easyDNS",
            &method,
            request,
            if path.starts_with("/domain/") {
                &[StatusCode::NOT_FOUND, StatusCode::BAD_REQUEST]
            } else {
                &[StatusCode::NOT_FOUND]
            },
        )
        .await?;
        if response.as_ref().is_some_and(|value| {
            value.get("error").is_some_and(|error| !error.is_null())
                || value["status"]
                    .as_u64()
                    .is_some_and(|status| !(200..300).contains(&status))
        }) {
            return Err(OperatorError::Config(format!(
                "easyDNS DNS {method}: API rejected request"
            )));
        }
        Ok(response)
    }
}

#[async_trait]
impl RecordProvider for Easydns {
    async fn zone(&mut self, domain: &str) -> Result<String> {
        let mut candidate = domain.trim_start_matches("*.");
        loop {
            let path = format!("/domain/{candidate}?format=json");
            if let Some(value) = self.request(Method::GET, &path, None).await? {
                match value["data"]["exists"].as_str() {
                    Some("Y") => return Ok(candidate.into()),
                    Some("N") => (),
                    _ => return Err(OperatorError::Config("invalid DNS zone response".into())),
                }
            }
            let Some((_, parent)) = candidate.split_once('.') else {
                break;
            };
            candidate = parent;
        }
        Err(OperatorError::Config(format!(
            "no accessible DNS zone for {domain}"
        )))
    }

    async fn read(&mut self, zone: &str, name: &str, kind: &str) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        let mut start = 0;
        let prefix = format!("/zones/records/all/{zone}?format=json&max=1000");
        loop {
            let path = format!("{prefix}&start={start}");
            let response = self
                .request(Method::GET, &path, None)
                .await?
                .ok_or_else(|| OperatorError::Config("DNS records endpoint missing".into()))?;
            let records = response["data"]
                .as_array()
                .ok_or_else(|| OperatorError::Config("invalid DNS records response".into()))?;
            for record in records {
                let host = record["host"].as_str().unwrap_or_default();
                if record["type"] != kind || (host != name && !(host == "@" && name.is_empty())) {
                    continue;
                }
                let mut value = record["rdata"]
                    .as_str()
                    .ok_or_else(|| OperatorError::Config("DNS record has no RDATA".into()))?
                    .to_string();
                if kind == "TXT" {
                    value = serde_json::to_string(&value)?;
                }
                entries.push(Entry::new(record, value)?);
            }
            if response["start"].as_u64() != Some(start as u64) {
                return Err(OperatorError::Config(
                    "invalid easyDNS pagination offset".into(),
                ));
            }
            start += records.len();
            if start >= response["total"].as_u64().unwrap_or(start as u64) as usize {
                break;
            }
            if records.is_empty() {
                return Err(OperatorError::Config(
                    "incomplete easyDNS records response".into(),
                ));
            }
        }
        Ok(entries)
    }

    async fn write(&mut self, zone: &str, changes: &[Change]) -> Result<()> {
        for change in changes {
            let mut remaining = change.record.values.clone();
            for entry in &change.current {
                if entry.ttl == change.record.ttl && remaining.remove(&entry.value) {
                    continue;
                }
                self.request(
                    Method::DELETE,
                    &format!("/zones/records/{zone}/{}?format=json", entry.id),
                    None,
                )
                .await?;
            }
            for value in remaining {
                let rdata = if change.record.kind == "TXT" {
                    serde_json::from_str::<String>(&value)?
                } else {
                    value
                };
                let path = format!(
                    "/zones/records/add/{zone}/{}?format=json",
                    change.record.kind
                );
                let body = json!({
                    "domain": zone,
                    "host": if change.name.is_empty() { "@" } else { &change.name },
                    "type": change.record.kind,
                    "ttl": change.record.ttl.to_string(),
                    "prio": "0",
                    "rdata": rdata,
                });
                self.request(Method::PUT, &path, Some(body)).await?;
            }
        }
        Ok(())
    }
}
