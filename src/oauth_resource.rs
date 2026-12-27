//! OAuth protected-resource foundation. The authorization server is deliberately
//! separate; this module consumes RFC 7662 introspection, not browser sessions.
use anyhow::{Context, Result, ensure};
use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SCOPE: &str = "mcp:access";
const MAX_RESPONSE: usize = 32768;

#[derive(Clone)]
pub struct OAuthResource {
    client: Client,
    resource: String,
    issuer: String,
    metadata_url: String,
    introspection_url: Url,
    transport_url: Url,
    transport_host: Option<HeaderValue>,
    client_id: String,
    client_secret: String,
    owner_subject: String,
    tenant_db: Option<std::sync::Arc<std::sync::Mutex<crate::oauth_db::AuthDb>>>,
}

enum Decision {
    Allow(Option<String>),
    Tenant(crate::tenant_scope::McpPrincipal),
    Invalid,
    Scope,
    Unavailable,
}

#[derive(Deserialize)]
struct Introspection {
    active: bool,
    client_id: Option<String>,
    iss: Option<String>,
    sub: Option<String>,
    account_id: Option<String>,
    aud: Option<Value>,
    scope: Option<String>,
    exp: Option<u64>,
    nbf: Option<u64>,
    token_type: Option<String>,
}

fn checked_url(raw: &str, test: bool) -> Result<Url> {
    let u = Url::parse(raw).context("invalid OAuth URL")?;
    ensure!(
        u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none(),
        "OAuth URLs must not include credentials, queries or fragments"
    );
    if test {
        let host = u.host_str().unwrap_or("").trim_matches(['[', ']']);
        ensure!(
            u.scheme() == "http" && host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()),
            "mock OAuth mode requires literal loopback HTTP URLs"
        );
    } else {
        ensure!(
            u.scheme() == "https" && u.host_str().is_some(),
            "OAuth URLs require HTTPS"
        );
    }
    Ok(u)
}

impl OAuthResource {
    pub(crate) fn tenant_enabled(&self) -> bool {
        self.tenant_db.is_some()
    }

    pub(crate) fn with_tenant_db(
        mut self,
        db: std::sync::Arc<std::sync::Mutex<crate::oauth_db::AuthDb>>,
    ) -> Result<Self> {
        ensure!(
            db.lock()
                .map_err(|_| anyhow::anyhow!("tenant authorization store unavailable"))?
                .tenant_ready()
                .is_some(),
            "tenant authorization store is not ready"
        );
        self.tenant_db = Some(db);
        Ok(self)
    }

    // The URL validator permits plaintext only in the explicit loopback mock mode.
    pub(crate) fn is_loopback_mock(&self) -> bool {
        self.introspection_url.scheme() == "http"
    }

    pub(crate) fn matches_issuer(
        &self,
        issuer: &str,
        resource: &str,
        subject: &str,
        introspection_hash: &[u8; 32],
    ) -> bool {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use subtle::ConstantTimeEq;
        let basic = crate::wire::digest(&format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", self.client_id, self.client_secret))
        ));
        self.issuer == issuer
            && self.resource == resource
            && self.owner_subject == subject
            && self.introspection_url.as_str() == format!("{issuer}/introspect")
            && bool::from(basic.ct_eq(introspection_hash))
    }
    pub fn from_env() -> Result<Option<Self>> {
        Self::from_env_inner(None)
    }
    pub(crate) fn from_named_env(
        config: &crate::named_server::NamedServer,
    ) -> Result<Option<Self>> {
        Self::from_env_inner(Some(config))
    }
    fn from_env_inner(named: Option<&crate::named_server::NamedServer>) -> Result<Option<Self>> {
        let resource = match std::env::var("AIC_OAUTH_RESOURCE") {
            Ok(v) => v,
            Err(std::env::VarError::NotPresent) => {
                for name in [
                    "AIC_OAUTH_ISSUER",
                    "AIC_OAUTH_INTROSPECTION_URL",
                    "AIC_OAUTH_CLIENT_ID",
                    "AIC_OAUTH_CLIENT_SECRET",
                    "AIC_OAUTH_OWNER_SUBJECT",
                    "AIC_OAUTH_MOCK_LOOPBACK",
                ] {
                    ensure!(
                        std::env::var_os(name).is_none(),
                        "partial OAuth configuration"
                    );
                }
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        fn required(name: &str) -> Result<String> {
            let value = std::env::var(name).with_context(|| format!("missing {name}"))?;
            ensure!(!value.is_empty() && value.len() <= 4096, "invalid {name}");
            Ok(value)
        }
        let test = match std::env::var("AIC_OAUTH_MOCK_LOOPBACK") {
            Ok(v) => {
                ensure!(v == "1", "invalid mock OAuth setting");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        ensure!(
            !test || (!crate::tls::configured()? && !crate::tls::explicit_ca()),
            "TLS configuration cannot use plaintext OAuth introspection"
        );
        let issuer = required("AIC_OAUTH_ISSUER")?;
        let resource_url = checked_url(&resource, test)?;
        let issuer_url = checked_url(&issuer, test)?;
        ensure!(
            resource_url.path() == "/mcp",
            "OAuth resource must be the exact /mcp endpoint"
        );
        ensure!(
            resource_url.as_str() == resource,
            "OAuth resource must use canonical URL form"
        );
        // A single trusted owner subject is intentionally required in this
        // single-owner relay; access tokens must never grant admin privileges.
        let client_id = required("AIC_OAUTH_CLIENT_ID")?;
        ensure!(
            client_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b)),
            "introspection client identifier must be URL-safe ASCII"
        );
        let client_secret = required("AIC_OAUTH_CLIENT_SECRET")?;
        ensure!(
            client_secret.len() >= 32
                && client_secret
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b)),
            "introspection secret must be high entropy"
        );
        let owner_subject = required("AIC_OAUTH_OWNER_SUBJECT")?;
        let introspection_url = checked_url(&required("AIC_OAUTH_INTROSPECTION_URL")?, test)?;
        ensure!(
            issuer_url.origin() == introspection_url.origin(),
            "introspection must be on the configured issuer origin"
        );
        let mut metadata = resource_url.clone();
        metadata.set_path("/.well-known/oauth-protected-resource/mcp");
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(6));
        let mut transport_url = introspection_url.clone();
        let mut transport_host = None;
        if let Some(named) = named {
            ensure!(
                !test
                    && issuer == named.origin
                    && resource == format!("{issuer}/mcp")
                    && introspection_url.as_str() == format!("{issuer}/introspect"),
                "incorrect named introspection origin"
            );
            // Keep HTTPS/SNI/Host unchanged, but do not send confidential
            // introspection credentials through public DNS or a reverse proxy.
            // An explicitly configured local proxy can use a different
            // origin port. SNI stays the exact DNS name and HTTP Host remains
            // the canonical public authority, not the backend socket.
            transport_url
                .set_port(Some(named.addr.port()))
                .map_err(|_| anyhow::anyhow!("cannot select named loopback introspection port"))?;
            transport_host = Some(HeaderValue::from_str(
                issuer.split_once("://").context("invalid issuer origin")?.1,
            )?);
            builder = builder.resolve(&named.host, named.addr).http1_only();
        }
        let client = crate::tls::http_builder(builder)?.build()?;
        Ok(Some(Self {
            client,
            resource,
            issuer,
            metadata_url: metadata.to_string(),
            introspection_url,
            transport_url,
            transport_host,
            client_id,
            client_secret,
            owner_subject,
            tenant_db: None,
        }))
    }

    pub fn metadata(&self) -> Response {
        (
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({
                "resource": self.resource,
                "authorization_servers": [self.issuer],
                "bearer_methods_supported": ["header"],
                "scopes_supported": [SCOPE]
            })),
        )
            .into_response()
    }

    fn challenge(&self, code: StatusCode, error: Option<&str>) -> Response {
        let mut value = format!(
            "Bearer resource_metadata=\"{}\", scope=\"{}\"",
            self.metadata_url, SCOPE
        );
        if let Some(error) = error {
            value.push_str(&format!(", error=\"{error}\""));
        }
        let mut response = (
            code,
            Json(json!({"error": error.unwrap_or("authentication_required")})),
        )
            .into_response();
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_str(&value).expect("validated URL"),
        );
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }

    pub fn invalid(&self) -> Response {
        self.challenge(StatusCode::UNAUTHORIZED, Some("invalid_token"))
    }

    pub async fn authorize(
        &self,
        token: Option<&str>,
    ) -> std::result::Result<Option<String>, Response> {
        if self.tenant_enabled() {
            return Err(self.invalid());
        }
        match self.authorize_decision(token).await? {
            Decision::Allow(client_id) => Ok(client_id),
            _ => Err(self.invalid()),
        }
    }

    pub(crate) async fn authorize_tenant(
        &self,
        token: Option<&str>,
    ) -> std::result::Result<crate::tenant_scope::McpPrincipal, Response> {
        if !self.tenant_enabled() {
            return Err(self.invalid());
        }
        match self.authorize_decision(token).await? {
            Decision::Tenant(principal) => Ok(principal),
            _ => Err(self.invalid()),
        }
    }

    async fn authorize_decision(
        &self,
        token: Option<&str>,
    ) -> std::result::Result<Decision, Response> {
        let Some(token) = token else {
            return Err(self.challenge(StatusCode::UNAUTHORIZED, None));
        };
        if token.is_empty()
            || token.len() > 8192
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
        {
            return Err(self.invalid());
        }
        match self.inspect(token).await {
            decision @ (Decision::Allow(_) | Decision::Tenant(_)) => Ok(decision),
            Decision::Invalid => Err(self.invalid()),
            Decision::Scope => {
                Err(self.challenge(StatusCode::FORBIDDEN, Some("insufficient_scope")))
            }
            Decision::Unavailable => Err((
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::CACHE_CONTROL, "no-store")],
                Json(json!({"error":"authorization_service_unavailable"})),
            )
                .into_response()),
        }
    }

    async fn inspect(&self, token: &str) -> Decision {
        // Do not log credentials or responses, use redirects or inherited proxy
        // settings. No token caching: revocation takes effect on the next request.
        let mut request = self
            .client
            .post(self.transport_url.clone())
            .basic_auth(&self.client_id, Some(&self.client_secret))
            .form(&[("token", token), ("token_type_hint", "access_token")]);
        if let Some(host) = &self.transport_host {
            request = request.header(header::HOST, host.clone());
        }
        let mut response = match request.send().await {
            Ok(r) if r.status().is_success() => r,
            _ => return Decision::Unavailable,
        };
        let mut body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(c)) if body.len() + c.len() <= MAX_RESPONSE => body.extend_from_slice(&c),
                Ok(None) => break,
                _ => return Decision::Unavailable,
            }
        }
        let data: Introspection = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return Decision::Unavailable,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // Exact audience, not simply membership in a multi-resource audience.
        let aud_matches = match data.aud {
            Some(Value::String(aud)) => aud == self.resource,
            Some(Value::Array(aud)) => {
                aud.len() == 1 && aud[0].as_str() == Some(self.resource.as_str())
            }
            _ => false,
        };
        if !data.active
            || !aud_matches
            || data.iss.as_deref() != Some(self.issuer.as_str())
            || (!self.tenant_enabled()
                && data.sub.as_deref() != Some(self.owner_subject.as_str()))
            || !data.exp.is_some_and(|exp| exp > now)
            || data.nbf.is_some_and(|nbf| nbf > now)
            || !data
                .token_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("Bearer"))
        {
            return Decision::Invalid;
        }
        if !data
            .scope
            .as_deref()
            .is_some_and(|s| s.split_ascii_whitespace().any(|scope| scope == SCOPE))
        {
            return Decision::Scope;
        }
        if let Some(db) = &self.tenant_db {
            // Introspection is fresh and authenticated against the configured
            // issuer. The claimed durable account must agree with the exact
            // stored subject alias, and the OAuth client must be present.
            if data.scope.as_deref() != Some(SCOPE) {
                return Decision::Scope;
            }
            let (Some(subject), Some(account), Some(client)) = (
                data.sub.as_deref(),
                data.account_id.as_deref(),
                data.client_id.as_deref(),
            ) else {
                return Decision::Invalid;
            };
            let Ok(account) = crate::account_auth::AccountId::from_db(account) else {
                return Decision::Invalid;
            };
            let Ok(db) = db.lock() else {
                return Decision::Unavailable;
            };
            return match db.verified_mcp_principal(subject, client) {
                Ok(Some(principal)) if principal.account_id() == account => {
                    Decision::Tenant(principal)
                }
                Ok(_) => Decision::Invalid,
                Err(_) => Decision::Unavailable,
            };
        }
        Decision::Allow(
            data.client_id
                .filter(|id| crate::device_binding::valid_client_id(id)),
        )
    }
}
