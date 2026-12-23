//! Client ID Metadata Document fetcher: exact operator allowlist, constrained
//! public HTTPS DNS resolution pinned to the checked addresses, and isolated
//! literal-loopback test mode. No referenced URL fetching or redirects.
use crate::oauth_db::RegisteredClient;
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Semaphore;
use url::Url;

const MAX_DOCUMENT: usize = 32768;
const MAX_URLS: usize = 32;
#[derive(Clone)]
pub(crate) struct CimdPolicy {
    urls: Vec<String>,
    mock: bool,
    issuer_ip: Option<IpAddr>,
    concurrent: Arc<Semaphore>,
}
#[derive(Debug, PartialEq)]
pub(crate) enum FetchError {
    Transient,
    Invalid,
}
#[derive(Deserialize)]
struct Document {
    client_id: String,
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    application_type: Option<String>,
    token_endpoint_auth_method: Option<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    scope: Option<String>,
    software_statement: Option<String>,
}
fn private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 31 && c == 196)
        || (a == 192 && b == 52 && c == 193)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 175 && c == 48)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
}
fn private_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Conservative global unicast only; never mapped, link local, ULA,
    // transition prefixes, documentation or IETF special-use allocations.
    s[0] & 0xe000 != 0x2000
        || s[0] == 0x2002
        || (s[0] == 0x2001 && (s[1] <= 0x1ff || s[1] == 0x0db8))
        || (s[0] == 0x3fff && s[1] & 0xf000 == 0)
        || (s[0] == 0x2620 && s[1] == 0x4f && s[2] == 0x8000)
}
pub(crate) fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !private_v4(v),
        IpAddr::V6(v) => !private_v6(v),
    }
}
fn base_id(raw: &str) -> Option<Url> {
    if raw.len() > 2048 || raw.bytes().any(|b| b.is_ascii_control() || b == b'\\') {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    // URL crate normalizes dot segments and case; reject noncanonical input
    // instead of silently changing the identifier used in comparisons.
    if url.as_str() != raw
        || url.path() == "/"
        || url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(url)
}
impl CimdPolicy {
    pub fn from_env(issuer: &str, resource: &str) -> Result<Option<Self>> {
        let public = std::env::var("AIC_AUTH_CIMD_URLS").ok();
        let mock = std::env::var("AIC_AUTH_CIMD_MOCK_URLS").ok();
        ensure!(
            public.is_none() || mock.is_none(),
            "CIMD public and mock policies are mutually exclusive"
        );
        let is_mock = mock.is_some();
        let Some(raw) = public.or(mock) else {
            return Ok(None);
        };
        let issuer_ip = if is_mock {
            let issuer_url = Url::parse(issuer)?;
            Some(
                issuer_url
                    .host_str()
                    .unwrap_or("")
                    .trim_matches(['[', ']'])
                    .parse::<IpAddr>()?,
            )
        } else {
            None
        };
        Self::policy(&raw, issuer, resource, issuer_ip).map(Some)
    }
    pub(crate) fn from_named_env(
        issuer: &str,
        resource: &str,
        fixture: bool,
        addr: IpAddr,
    ) -> Result<Option<Self>> {
        // The named fixture cannot fetch arbitrary public URLs, and the
        // production candidate can never enable loopback metadata fetch.
        let public = std::env::var("AIC_NAMED_CIMD_URLS");
        let mock = std::env::var("AIC_NAMED_CIMD_FIXTURE_URLS");
        if fixture {
            ensure!(
                matches!(public, Err(std::env::VarError::NotPresent)),
                "named fixture refuses public CIMD"
            );
            match mock {
                Ok(raw) => Self::policy(&raw, issuer, resource, Some(addr)).map(Some),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(e) => Err(e.into()),
            }
        } else {
            ensure!(
                matches!(mock, Err(std::env::VarError::NotPresent)),
                "production candidate refuses fixture CIMD"
            );
            match public {
                Ok(raw) => Self::policy(&raw, issuer, resource, None).map(Some),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(e) => Err(e.into()),
            }
        }
    }
    fn policy(raw: &str, issuer: &str, resource: &str, issuer_ip: Option<IpAddr>) -> Result<Self> {
        let urls: Vec<String> = serde_json::from_str(raw)?;
        ensure!(
            !urls.is_empty()
                && urls.len() <= MAX_URLS
                && urls.iter().collect::<std::collections::HashSet<_>>().len() == urls.len(),
            "invalid CIMD URL allowlist"
        );
        let s = Self {
            urls,
            mock: issuer_ip.is_some(),
            issuer_ip,
            concurrent: Arc::new(Semaphore::new(8)),
        };
        let origin = Url::parse(issuer)?.origin();
        ensure!(
            s.urls.iter().all(|v| v != issuer
                && v != resource
                && s.url(v).is_some_and(|u| u.origin() != origin)),
            "invalid CIMD allowlisted URL"
        );
        Ok(s)
    }
    fn url(&self, raw: &str) -> Option<Url> {
        let u = base_id(raw)?;
        if self.mock {
            let ip = u
                .host_str()?
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .ok()?;
            if u.scheme() != "http"
                || Some(ip) != self.issuer_ip
                || !ip.is_loopback()
                || u.port().is_none()
            {
                return None;
            }
        } else {
            // Public mode accepts DNS hostnames on HTTPS only, default port.
            // Never use client-supplied IP literals or a different scheme.
            if u.scheme() != "https"
                || u.port_or_known_default() != Some(443)
                || !matches!(u.host(),Some(url::Host::Domain(h)) if h!="localhost"&&!h.ends_with(".localhost")&&!h.ends_with('.')&&h.contains('.'))
            {
                return None;
            }
        }
        Some(u)
    }
    pub fn allows(&self, id: &str) -> bool {
        self.urls.iter().any(|v| v == id) && self.url(id).is_some()
    }
    pub fn valid_redirect(&self, id: &str, raw: &str, application_type: &str) -> bool {
        let Ok(url) = Url::parse(raw) else {
            return false;
        };
        if url.as_str() != raw
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.query().is_some()
            || raw.len() > 2048
        {
            return false;
        }
        if application_type == "native" && url.scheme() == "http" && url.port().is_some() {
            let h = url.host_str().unwrap_or("").trim_matches(['[', ']']);
            return h == "localhost" || h.parse::<IpAddr>().is_ok_and(|p| p.is_loopback());
        }
        if application_type != "web" && application_type != "native" {
            return false;
        }
        if !self.mock && url.scheme() == "https" {
            return self.url(id).is_some_and(|doc| doc.origin() == url.origin());
        }
        // In mock mode only local native callbacks; no external navigation.
        false
    }
    pub async fn fetch(&self, id: &str) -> Result<RegisteredClient, FetchError> {
        if !self.allows(id) {
            return Err(FetchError::Invalid);
        }
        let u = self.url(id).ok_or(FetchError::Invalid)?;
        let _permit = self
            .concurrent
            .try_acquire()
            .map_err(|_| FetchError::Transient)?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(6));
        if !self.mock {
            let host = u.host_str().ok_or(FetchError::Invalid)?;
            let addresses: Vec<SocketAddr> =
                tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((host, 443)))
                    .await
                    .map_err(|_| FetchError::Transient)?
                    .map_err(|_| FetchError::Transient)?
                    .collect();
            if addresses.is_empty() {
                return Err(FetchError::Transient);
            }
            if addresses.len() > 32 || addresses.iter().any(|a| !public(a.ip())) {
                return Err(FetchError::Invalid);
            }
            // Prevent DNS rebinding between policy check and actual connection;
            // TLS still authenticates the HTTPS document's hostname.
            builder = builder.resolve_to_addrs(host, &addresses);
        }
        let client = builder.build().map_err(|_| FetchError::Transient)?;
        let mut r = client
            .get(u)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| FetchError::Transient)?;
        if r.status().is_server_error() || r.status().as_u16() == 429 {
            return Err(FetchError::Transient);
        }
        if r.status() != reqwest::StatusCode::OK {
            return Err(FetchError::Invalid);
        }
        if !r
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .is_some_and(|s| {
                s.split(';')
                    .next()
                    .is_some_and(|m| m.trim() == "application/json")
            })
        {
            return Err(FetchError::Invalid);
        }
        if r.content_length().is_some_and(|n| n > MAX_DOCUMENT as u64) {
            return Err(FetchError::Invalid);
        }
        let mut raw = Vec::new();
        loop {
            match r.chunk().await.map_err(|_| FetchError::Transient)? {
                Some(c) if raw.len() + c.len() <= MAX_DOCUMENT => raw.extend_from_slice(&c),
                Some(_) => return Err(FetchError::Invalid),
                None => break,
            }
        }
        self.decode(id, &raw)
    }
    fn decode(&self, id: &str, raw: &[u8]) -> Result<RegisteredClient, FetchError> {
        if !self.allows(id) || raw.len() > MAX_DOCUMENT {
            return Err(FetchError::Invalid);
        }
        let d: Document = serde_json::from_slice(raw).map_err(|_| FetchError::Invalid)?;
        let app = d.application_type.unwrap_or_else(|| "native".into());
        // MCP SEP-3149: the plural array is the supported-method set,
        // legacy singular is a preference during migration. This server
        // implements only public PKCE clients, never assertion exchange.
        let permits_none = match d.token_endpoint_auth_methods_supported.as_ref() {
            Some(methods) => methods.len() <= 16 && methods.iter().any(|m| m == "none"),
            None => d.token_endpoint_auth_method.as_deref() == Some("none"),
        };
        if d.client_id != id
            || d.software_statement.is_some()
            || !permits_none
            || d.scope.as_deref().is_some_and(|v| v != "mcp:access")
            || d.grant_types.as_ref().is_none_or(|v| {
                !v.iter().any(|x| x == "authorization_code")
                    || !v.iter().any(|x| x == "refresh_token")
            })
            || d.response_types
                .as_ref()
                .is_none_or(|v| !v.iter().any(|x| x == "code"))
            || d.redirect_uris.is_empty()
            || d.redirect_uris.len() > 8
            || d.redirect_uris
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != d.redirect_uris.len()
            || !d
                .redirect_uris
                .iter()
                .all(|r| self.valid_redirect(id, r, &app))
        {
            return Err(FetchError::Invalid);
        }
        let name = d
            .client_name
            .unwrap_or_else(|| "Unverified application".into());
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            return Err(FetchError::Invalid);
        }
        Ok(RegisteredClient {
            id: id.into(),
            name,
            redirects: d.redirect_uris,
            application_type: app,
            issued: chrono::Utc::now().timestamp(),
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_policy_rejects_special_use() {
        for x in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
        ] {
            assert!(!public(x.parse().unwrap()), "{x}");
        }
        assert!(public("8.8.8.8".parse().unwrap()));
        assert!(public("2606:4700:4700::1111".parse().unwrap()));
    }
    #[test]
    fn named_public_cimd_supports_none_from_plural_metadata() {
        // Synthetic shape matching the published ChatGPT CIMD transition.
        // No external metadata request or assertion authentication.
        let id = "https://client.example/oauth/client.json";
        let callback = "https://client.example/connector_platform_oauth_redirect";
        let p = CimdPolicy::policy(
            &serde_json::to_string(&[id]).unwrap(),
            "https://relay.example",
            "https://relay.example/mcp",
            None,
        )
        .unwrap();
        let mut d = serde_json::json!({"client_id":id, "redirect_uris":[callback],
            "client_name":"Synthetic public client", "token_endpoint_auth_method":"private_key_jwt",
            "token_endpoint_auth_methods_supported":["none","private_key_jwt"],
            "grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],
            "response_types":["code"], "jwks_uri":"https://client.example/unused"});
        let parsed = p.decode(id, &serde_json::to_vec(&d).unwrap()).unwrap();
        assert_eq!(parsed.redirects, vec![callback]);
        d["token_endpoint_auth_methods_supported"] = serde_json::json!(["private_key_jwt"]);
        assert!(p.decode(id, &serde_json::to_vec(&d).unwrap()).is_err());
        d["token_endpoint_auth_method"] = serde_json::json!("none");
        assert!(p.decode(id, &serde_json::to_vec(&d).unwrap()).is_err());
        d["token_endpoint_auth_methods_supported"] = serde_json::json!(["none"]);
        d["redirect_uris"] = serde_json::json!(["https://other.example/callback"]);
        assert!(p.decode(id, &serde_json::to_vec(&d).unwrap()).is_err());
        assert!(
            CimdPolicy::policy(
                r#"["https://relay.example/client.json"]"#,
                "https://relay.example",
                "https://relay.example/mcp",
                None
            )
            .is_err()
        );
    }
    #[test]
    fn identifiers_reject_normalization_and_non_path() {
        for x in [
            "https://example.com/",
            "https://example.com/a/../b",
            "https://example.com/%2e/b",
            "https://user@example.com/a",
            "https://example.com/a#x",
            "https://example.com/a?x=1",
            "https://example.com/a\\b",
        ] {
            assert!(base_id(x).is_none(), "{x}");
        }
        assert!(base_id("https://example.com/oauth/client.json").is_some());
    }
}
