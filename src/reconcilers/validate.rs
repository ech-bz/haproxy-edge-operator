use crate::{
    crds::IngressGroup,
    error::{OperatorError, Result},
    support::{
        domain::DomainName,
        haproxy::{BackendUrl, HeaderTemplate},
    },
};
use ech_k8s::{CrMeta, K8sClient, NodeState, Reconciler};
use kube::{ResourceExt, api::ListParams};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Clone, Serialize)]
pub(crate) struct ValidateReconciler;

#[async_trait::async_trait]
impl Reconciler for ValidateReconciler {
    type Crd = IngressGroup;
    type Error = OperatorError;

    async fn reconcile(&self, client: &K8sClient, group: &IngressGroup) -> Result<NodeState> {
        if group.cr_name()?.len() > 63 {
            return Err(OperatorError::Config(
                "group name exceeds the node label limit".into(),
            ));
        }
        let mut seen_domains = BTreeSet::new();
        let covers = group.ech_covers()?;
        let hosts = group.spec.hosts.as_slice();
        if hosts.is_empty() {
            return Err(OperatorError::Config(
                "at least one host block is required".into(),
            ));
        }
        group.uns_host()?;
        for host in hosts {
            if host.domains.is_empty() {
                return Err(OperatorError::Config("host block requires domains".into()));
            }
            let mut protected = false;
            for value in &host.domains {
                let domain = DomainName::new(value)?.0;
                protected |= !DomainName::is_uns(&domain) && !covers.contains(&domain);
                if !seen_domains.insert(domain.clone()) {
                    return Err(OperatorError::Config(format!("duplicate domain {domain}")));
                }
            }
            if let Some(cover) = host.ech_cover()? {
                if DomainName::is_uns(&cover) || cover.starts_with("*.") {
                    return Err(OperatorError::Config(
                        "ECH cover must be a concrete ICANN domain".into(),
                    ));
                }
                if !protected {
                    return Err(OperatorError::Config(
                        "ECH requires a protected ICANN domain in the same host block".into(),
                    ));
                }
            }
        }
        if let Some(gate) = &group.spec.access_gate {
            let hostname = DomainName::new(&gate.hostname)?.0;
            if DomainName::is_uns(&hostname)
                || hostname.starts_with("*.")
                || !seen_domains.contains(&hostname)
            {
                return Err(OperatorError::Config(
                    "accessGate.hostname must be an exact ICANN domain in this group".into(),
                ));
            }
            let BackendUrl(url) = BackendUrl::new(&gate.backend)?;
            if url.scheme_str() != Some("http")
                || url.path() != "/"
                || !DomainName::is_valid(url.host().unwrap())
            {
                return Err(OperatorError::Config(
                    "accessGate.backend requires an HTTP Service URL without a path".into(),
                ));
            }
            if let Some(routes) = &gate.routes {
                let mut seen = BTreeSet::new();
                if routes.is_empty()
                    || routes.iter().any(|route| {
                        route.method.is_empty()
                            || !route.method.bytes().all(|byte| byte.is_ascii_uppercase())
                            || !route.path.starts_with('/')
                            || route.path.len() > 2048
                            || route.path.parse::<http::uri::PathAndQuery>().is_err()
                            || route.path.contains(['?', '#', '%', '\\'])
                            || !seen.insert((&route.method, &route.path))
                    })
                {
                    return Err(OperatorError::Config(
                        "accessGate.routes requires unique uppercase methods and absolute paths without queries or percent escapes".into(),
                    ));
                }
            }
        }
        for trusted in group
            .spec
            .forwarded_trusted_ips
            .as_deref()
            .unwrap_or_default()
        {
            if trusted.parse::<std::net::IpAddr>().is_err()
                && trusted.parse::<ipnet::IpNet>().is_err()
            {
                return Err(OperatorError::Config(format!(
                    "invalid trusted IP or CIDR {trusted}"
                )));
            }
        }
        for host in hosts {
            let mut response_headers = BTreeSet::new();
            for (name, value) in host.response_headers.iter().flatten() {
                if http::HeaderName::from_bytes(name.as_bytes()).is_err()
                    || !response_headers.insert(name.to_ascii_lowercase())
                {
                    return Err(OperatorError::Config(format!(
                        "invalid or duplicate response header {name}"
                    )));
                }
                if value.chars().any(char::is_control) {
                    return Err(OperatorError::Config(format!(
                        "control character in response header {name}"
                    )));
                }
            }
            let mut paths = BTreeSet::new();
            for route in host.routes.iter().flatten() {
                if route.forward_gate_denied == Some(true)
                    && group
                        .spec
                        .access_gate
                        .as_ref()
                        .and_then(|gate| gate.routes.as_ref())
                        .is_none()
                {
                    return Err(OperatorError::Config(
                        "forwardGateDenied requires accessGate.routes".into(),
                    ));
                }
                if !route.path_prefix.starts_with('/')
                    || route.path_prefix.len() > 2048
                    || route
                        .path_prefix
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control() || c == '?' || c == '#')
                    || !paths.insert(&route.path_prefix)
                {
                    return Err(OperatorError::Config(format!(
                        "invalid or duplicate pathPrefix {}",
                        route.path_prefix
                    )));
                }
                match (&route.url, &route.redirect) {
                    (Some(url), None) => {
                        BackendUrl::new(url)?;
                    }
                    (None, Some(redirect)) => {
                        let BackendUrl(url) = BackendUrl::new(&redirect.url)?;
                        if !matches!(url.scheme_str(), Some("http" | "https"))
                            || !matches!(redirect.code.unwrap_or(308), 301 | 302 | 303 | 307 | 308)
                            || route.strip_prefix.is_some()
                            || route.headers.is_some()
                            || route.forward_gate_denied.is_some()
                        {
                            return Err(OperatorError::Config("redirect requires HTTP or HTTPS, a valid redirect code, and no proxy options".into()));
                        }
                    }
                    _ => {
                        return Err(OperatorError::Config(
                            "route requires exactly one of url or redirect".into(),
                        ));
                    }
                }
                let mut headers = BTreeSet::new();
                for (name, value) in route.headers.iter().flatten() {
                    if name.is_empty()
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                        || !headers.insert(name.to_ascii_lowercase())
                    {
                        return Err(OperatorError::Config(format!(
                            "invalid or duplicate request header {name}"
                        )));
                    }
                    HeaderTemplate::new(value)?;
                }
            }
        }
        if group
            .finalizers()
            .iter()
            .any(|value| value == "ech.bz/ingress-cleanup")
        {
            return Err(OperatorError::Config(
                "remove the previous Traefik installation before migrating this group".into(),
            ));
        }
        let name = group.cr_name()?;
        let groups = client
            .all::<IngressGroup>()
            .api()
            .list(&ListParams::default())
            .await?;
        if groups
            .items
            .iter()
            .any(|other| other.name_any() == name && other.namespace() != group.namespace())
        {
            return Err(OperatorError::Config(format!(
                "IngressGroup {name} is ambiguous across namespaces"
            )));
        }
        Ok(NodeState::Ready)
    }
}
