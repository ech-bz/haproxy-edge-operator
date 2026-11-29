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
}

pub(super) struct Desec {
    credentials: Credentials,
    client: Client,
}

impl Desec {
    pub(super) fn create(credentials: Value, client: Client) -> Result<Box<dyn Provider>> {
        let credentials = serde_json::from_value(credentials)
            .map_err(|_| OperatorError::Config("invalid deSEC credentials".into()))?;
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
            .request(method.clone(), format!("https://desec.io/api/v1{path}"))
            .header("Authorization", format!("Token {}", self.credentials.token));
        let request = if let Some(body) = body {
            request.json(&body)
        } else {
            request
        };
        let response = Http::json("deSEC", &method, request, &[StatusCode::NOT_FOUND]).await?;
        Ok(response)
    }
}

#[async_trait]
impl RecordProvider for Desec {
    async fn zone(&mut self, domain: &str) -> Result<String> {
        let mut candidate = domain.trim_start_matches("*.");
        loop {
            let path = format!("/domains/{candidate}/");
            if let Some(value) = self.request(Method::GET, &path, None).await? {
                if value["name"] == candidate {
                    return Ok(candidate.into());
                }
                return Err(OperatorError::Config("invalid DNS zone response".into()));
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
        let subname = if name.is_empty() { "@" } else { name };
        if let Some(record) = self
            .request(
                Method::GET,
                &format!("/domains/{zone}/rrsets/{subname}/{kind}/"),
                None,
            )
            .await?
        {
            let ttl = record["ttl"]
                .as_u64()
                .ok_or_else(|| OperatorError::Config("deSEC RRSet has no TTL".into()))?;
            for value in record["records"]
                .as_array()
                .ok_or_else(|| OperatorError::Config("invalid deSEC RRSet".into()))?
            {
                entries.push(Entry {
                    id: String::new(),
                    ttl,
                    proxied: false,
                    value: value
                        .as_str()
                        .ok_or_else(|| OperatorError::Config("invalid deSEC RDATA".into()))?
                        .into(),
                });
            }
        }
        Ok(entries)
    }

    async fn write(&mut self, zone: &str, changes: &[Change]) -> Result<()> {
        let mut records = Vec::new();
        for change in changes {
            records.push(json!({
                "subname": change.name,
                "type": change.record.kind,
                "ttl": change.record.ttl,
                "records": change.record.values,
            }));
        }
        self.request(
            Method::PATCH,
            &format!("/domains/{zone}/rrsets/"),
            Some(json!(records)),
        )
        .await?;
        Ok(())
    }
}
