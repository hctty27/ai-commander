//! Isolated single-owner authorization server preview. Oxide Auth implements
//! the OAuth grant state machines and PKCE; storage and explicit consent are
//! bounded; optional private SQLite preserves hashed issued grants. Pending
//! consent and codes are deliberately reset on restart. Never expose publicly.
use crate::{
    account_auth::AccountId,
    cimd::{CimdPolicy, FetchError},
    oauth_db::{AuthDb, RegisteredClient, SavedToken, TenantSavedToken},
    tenant_scope::BrowserPrincipal,
    wire::{digest, secret},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{FromRequest, RawQuery, State},
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Duration, Utc};
use oxide_auth::{
    endpoint::{AccessTokenFlow, AuthorizationFlow, OwnerConsent, RefreshFlow, Solicitation},
    frontends::simple::{
        endpoint::{FnSolicitor, Generic, Vacant},
        extensions::{AddonList, Extended, Pkce},
    },
    primitives::{
        authorizer::Authorizer,
        grant::Grant,
        issuer::{IssuedToken, Issuer, RefreshedToken, TokenType},
        registrar::{Client, ClientMap, ExactUrl},
    },
};
use oxide_auth_axum::OAuthRequest;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration as StdDuration, Instant},
};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

const SCOPE: &str = "mcp:access";
const MAX: usize = 2048;
const MAX_CLIENTS: usize = 64;
type Hash = [u8; 32];
const ACCESS_SECONDS: i64 = 300;
const DEFAULT_FAMILY_DAYS: u32 = 30;
const MIN_FAMILY_DAYS: u32 = 1;
const MAX_FAMILY_DAYS: u32 = 90;

fn parse_grant_days(raw: Option<&str>) -> Option<u32> {
    match raw {
        None => Some(DEFAULT_FAMILY_DAYS),
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let days: u32 = trimmed.parse().ok()?;
            (MIN_FAMILY_DAYS..=MAX_FAMILY_DAYS)
                .contains(&days)
                .then_some(days)
        }
    }
}

#[derive(Default)]
struct CodeStore {
    entries: HashMap<Hash, Grant>,
    days: HashMap<Hash, u32>,
    next_days: Option<u32>,
}
impl Authorizer for CodeStore {
    fn authorize(&mut self, mut grant: Grant) -> Result<String, ()> {
        let now = Utc::now();
        self.entries.retain(|_, g| g.until > now);
        self.days.retain(|h, _| self.entries.contains_key(h));
        if self.entries.len() >= MAX {
            return Err(());
        }
        grant.until = now + Duration::minutes(5);
        let code = secret();
        let h = digest(&code);
        let days = self
            .next_days
            .take()
            .unwrap_or(DEFAULT_FAMILY_DAYS)
            .clamp(MIN_FAMILY_DAYS, MAX_FAMILY_DAYS);
        self.entries.insert(h, grant);
        self.days.insert(h, days);
        Ok(code)
    }
    fn extract(&mut self, code: &str) -> Result<Option<Grant>, ()> {
        let h = digest(code);
        self.days.remove(&h);
        Ok(self.entries.remove(&h).filter(|g| g.until > Utc::now()))
    }
}
#[derive(Clone)]
struct Stored {
    grant: Grant,
    family: Uuid,
}
struct TokenStore {
    access: HashMap<Hash, Stored>,
    refresh: HashMap<Hash, Stored>,
    spent: HashMap<Hash, Stored>,
    db: Option<Arc<Mutex<AuthDb>>>,
    healthy: bool,
    next_family_days: Option<u32>,
}
impl Default for TokenStore {
    fn default() -> Self {
        Self {
            access: HashMap::new(),
            refresh: HashMap::new(),
            spent: HashMap::new(),
            db: None,
            healthy: true,
            next_family_days: None,
        }
    }
}
impl TokenStore {
    fn persistent(
        db: AuthDb,
        template: Grant,
        clients: &HashMap<String, RegisteredClient>,
    ) -> Result<Self> {
        let mut s = Self::default();
        let records: Vec<(SavedToken, Option<String>)> = if db.tenant_ready().is_some() {
            db.load_tenant(MAX)?
                .into_iter()
                .map(|row| (row.token, Some(row.oauth_subject)))
                .collect()
        } else {
            db.load(MAX)?.into_iter().map(|row| (row, None)).collect()
        };
        for (record, subject) in records {
            let until = chrono::DateTime::from_timestamp(record.expires, 0)
                .context("invalid OAuth expiry")?;
            let mut grant = template.clone();
            if let Some(subject) = subject {
                // Tenant load validated the durable subject-to-account binding.
                // Never reconstruct a new account using the configured legacy
                // owner's grant template.
                grant.owner_id = subject;
            }
            grant.until = until;
            match (record.client_id, record.redirect) {
                (Some(client), Some(redirect)) => {
                    ensure!(
                        clients
                            .get(&client)
                            .is_some_and(|c| c.redirects.contains(&redirect)),
                        "stored OAuth grant client mismatch"
                    );
                    grant.client_id = client;
                    grant.redirect_uri = redirect.parse()?;
                }
                (None, None) => {}
                _ => anyhow::bail!("incomplete stored OAuth client binding"),
            }
            match record.kind {
                0 => {
                    s.access.insert(
                        record.hash,
                        Stored {
                            grant,
                            family: record.family,
                        },
                    );
                }
                1 => {
                    s.refresh.insert(
                        record.hash,
                        Stored {
                            grant,
                            family: record.family,
                        },
                    );
                }
                2 => {
                    s.spent.insert(
                        record.hash,
                        Stored {
                            grant,
                            family: record.family,
                        },
                    );
                }
                _ => anyhow::bail!("invalid OAuth token type"),
            }
        }
        s.db = Some(Arc::new(Mutex::new(db)));
        s.prune();
        Ok(s)
    }
    fn persist(&mut self) -> Result<(), ()> {
        if !self.healthy {
            return Err(());
        }
        if self.db.is_none() {
            return Ok(());
        }
        let mut rows = Vec::new();
        for (kind, map) in [(0, &self.access), (1, &self.refresh)] {
            for (hash, stored) in map {
                rows.push(SavedToken {
                    kind,
                    hash: *hash,
                    family: stored.family,
                    expires: stored.grant.until.timestamp(),
                    client_id: Some(stored.grant.client_id.clone()),
                    redirect: Some(stored.grant.redirect_uri.to_string()),
                });
            }
        }
        for (hash, stored) in &self.spent {
            rows.push(SavedToken {
                kind: 2,
                hash: *hash,
                family: stored.family,
                expires: stored.grant.until.timestamp(),
                client_id: Some(stored.grant.client_id.clone()),
                redirect: Some(stored.grant.redirect_uri.to_string()),
            });
        }
        let persisted = (|| -> anyhow::Result<()> {
            let mut db = self
                .db
                .as_ref()
                .unwrap()
                .lock()
                .map_err(|_| anyhow::anyhow!("OAuth storage unavailable"))?;
            if db.tenant_ready().is_none() {
                return db.save(&rows);
            }
            let mut scoped = Vec::with_capacity(rows.len());
            for row in rows {
                let stored = match row.kind {
                    0 => self.access.get(&row.hash),
                    1 => self.refresh.get(&row.hash),
                    2 => self.spent.get(&row.hash),
                    _ => None,
                }
                .context("missing live tenant token")?;
                let subject = stored.grant.owner_id.clone();
                let account_id = db
                    .resolve_oauth_subject(&subject)?
                    .context("unmapped live tenant token subject")?;
                scoped.push(TenantSavedToken {
                    token: row,
                    account_id,
                    oauth_subject: subject,
                });
            }
            db.save_tenant(&scoped)
        })();
        if persisted.is_err() {
            self.healthy = false;
            eprintln!(
                "OAuth durable grant state write failed; denying all access tokens until operator checks storage"
            );
            return Err(());
        }
        Ok(())
    }

    fn prune(&mut self) {
        let now = Utc::now();
        self.access.retain(|_, v| v.grant.until > now);
        self.refresh.retain(|_, v| v.grant.until > now);
        self.spent.retain(|_, v| v.grant.until > now);
    }
    fn remove_family(&mut self, family: Uuid, subject: &str) {
        self.access
            .retain(|_, v| v.family != family || v.grant.owner_id != subject);
        self.refresh
            .retain(|_, v| v.family != family || v.grant.owner_id != subject);
        // Retain spent hashes until absolute expiry so replay cannot recreate a family.
    }
    fn replay(&mut self, token: &str, client: &str) -> Result<bool, ()> {
        if !self.healthy {
            return Err(());
        }
        self.prune();
        if let Some((family, subject)) = self
            .spent
            .get(&digest(token))
            .filter(|v| v.grant.client_id == client)
            .map(|v| (v.family, v.grant.owner_id.clone()))
        {
            self.remove_family(family, &subject);
            self.persist()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    fn revoke(&mut self, token: &str, client: &str) -> Result<(), ()> {
        if !self.healthy {
            return Err(());
        }
        let h = digest(token);
        let family = self
            .access
            .get(&h)
            .or_else(|| self.refresh.get(&h))
            .or_else(|| self.spent.get(&h))
            .filter(|v| v.grant.client_id == client)
            .map(|v| (v.family, v.grant.owner_id.clone()));
        if let Some((family, subject)) = family {
            self.remove_family(family, &subject);
            self.persist()?;
        }
        Ok(())
    }
    // Caller already authenticated the exact owner, client and family under
    // the issuer mutex. Keep this operation scoped to one live refresh hash.
    fn extend_refresh_family(
        &mut self,
        hash: Hash,
        expected_expiry: i64,
        days: u32,
    ) -> Result<Option<i64>, ()> {
        if !self.healthy {
            return Err(());
        }
        let Some(selected) = self.refresh.get(&hash).cloned() else {
            return Ok(None);
        };
        let now = Utc::now();
        if !matches!(days, 7 | 30 | 90)
            || selected.grant.until <= now
            || selected.grant.until.timestamp() != expected_expiry
        {
            return Ok(None);
        }
        let expires = (selected.grant.until + Duration::days(i64::from(days)))
            .min(now + Duration::days(i64::from(MAX_FAMILY_DAYS)));
        let expires = chrono::DateTime::from_timestamp(expires.timestamp(), 0).ok_or(())?;
        if expires.timestamp() <= expected_expiry {
            return Ok(None);
        }
        // Preserve replay defense for all spent hashes, but never extend the
        // existing short-lived access token.
        self.refresh.get_mut(&hash).ok_or(())?.grant.until = expires;
        for spent in self.spent.values_mut() {
            if spent.family == selected.family
                && spent.grant.owner_id == selected.grant.owner_id
                && spent.grant.client_id == selected.grant.client_id
                && spent.grant.redirect_uri == selected.grant.redirect_uri
            {
                spent.grant.until = expires;
            }
        }
        self.persist()?;
        Ok(Some(expires.timestamp()))
    }
    fn mint(
        &mut self,
        mut grant: Grant,
        family: Uuid,
        expires: chrono::DateTime<Utc>,
    ) -> Result<IssuedToken, ()> {
        if self.access.len() + self.refresh.len() + self.spent.len() + 2 > MAX
            || expires <= Utc::now()
        {
            return Err(());
        }
        let access = secret();
        let refresh = secret();
        grant.until = (Utc::now() + Duration::seconds(ACCESS_SECONDS)).min(expires);
        let until = grant.until;
        self.access.insert(
            digest(&access),
            Stored {
                grant: grant.clone(),
                family,
            },
        );
        grant.until = expires;
        self.refresh
            .insert(digest(&refresh), Stored { grant, family });
        Ok(IssuedToken {
            token: access,
            refresh: Some(refresh),
            until,
            token_type: TokenType::Bearer,
        })
    }
}
impl Issuer for TokenStore {
    fn issue(&mut self, grant: Grant) -> Result<IssuedToken, ()> {
        if !self.healthy {
            return Err(());
        }
        self.prune();
        let days = self
            .next_family_days
            .take()
            .unwrap_or(DEFAULT_FAMILY_DAYS)
            .clamp(MIN_FAMILY_DAYS, MAX_FAMILY_DAYS);
        let result = self.mint(
            grant,
            Uuid::new_v4(),
            Utc::now() + Duration::days(i64::from(days)),
        );
        self.persist()?;
        result
    }
    fn refresh(&mut self, refresh: &str, grant: Grant) -> Result<RefreshedToken, ()> {
        if !self.healthy {
            return Err(());
        }
        self.prune();
        let h = digest(refresh);
        if self.refresh.get(&h).is_none_or(|v| {
            v.grant.client_id != grant.client_id
                || v.grant.owner_id != grant.owner_id
                || v.grant.redirect_uri != grant.redirect_uri
        }) {
            return Err(());
        }
        let old = self.refresh.remove(&h).ok_or(())?;
        // Rotate both tokens; old refresh reuse later revokes this entire family.
        self.remove_family(old.family, &old.grant.owner_id);
        self.spent.insert(h, old.clone());
        let next = self.mint(grant, old.family, old.grant.until);
        self.persist()?;
        let next = next?;
        Ok(RefreshedToken {
            token: next.token,
            refresh: next.refresh,
            until: next.until,
            token_type: next.token_type,
        })
    }
    fn recover_token<'a>(&'a self, token: &'a str) -> Result<Option<Grant>, ()> {
        if !self.healthy {
            return Err(());
        }
        Ok(self
            .access
            .get(&digest(token))
            .filter(|v| v.grant.until > Utc::now())
            .map(|v| v.grant.clone()))
    }
    fn recover_refresh<'a>(&'a self, token: &'a str) -> Result<Option<Grant>, ()> {
        if !self.healthy {
            return Err(());
        }
        Ok(self
            .refresh
            .get(&digest(token))
            .filter(|v| v.grant.until > Utc::now())
            .map(|v| v.grant.clone()))
    }
}
#[derive(Clone)]
struct Pending {
    client_id: String,
    client_name: String,
    redirect: String,
    query: String,
    deadline: Instant,
    // Set only by a verified browser session on first authenticated consent
    // rendering. Another account/session cannot take over that consent.
    tenant_consent: Option<TenantConsentBinding>,
}
#[derive(Clone, Eq, PartialEq)]
struct TenantConsentBinding {
    account: AccountId,
    session: Hash,
}
struct BrowserAuth {
    principal: BrowserPrincipal,
    binding: TenantConsentBinding,
    raw: String,
}
struct Inner {
    codes: CodeStore,
    tokens: TokenStore,
    pending: HashMap<Hash, Pending>,
    registrar: ClientMap,
    clients: HashMap<String, RegisteredClient>,
}
// Owner pairing UI may display this exact client identity and active
// callback; the self-asserted name is explicitly not verified. No token,
// token digest, OAuth owner subject, or refresh-family identifier leaves here.
#[derive(Clone, serde::Serialize)]
pub(crate) struct PairingClient {
    pub(crate) client_id: String,
    pub(crate) client_name_unverified: String,
    pub(crate) active_redirect_uris: Vec<String>,
}

#[derive(Clone)]
pub struct AuthorizationServer {
    inner: Arc<Mutex<Inner>>,
    issuer: String,
    resource: String,
    dcr: bool,
    https_redirects: Vec<String>,
    cimd: Option<CimdPolicy>,
    owner_subject: String,
    owner_hash: Option<Hash>,
    introspection_auth_hash: Hash,
    oidc: Option<crate::oidc_login::OidcLogin>,
    shared_dashboard: bool,
    tenant_mode: bool,
    account_http: Option<std::sync::Arc<crate::account_http::AccountHttp>>,
}
fn local_url(raw: &str, path: Option<&str>, scheme: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    let host = url.host_str().unwrap_or("").trim_matches(['[', ']']);
    ensure!(
        url.scheme() == scheme
            && host.parse::<IpAddr>().is_ok_and(|i| i.is_loopback())
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "authorization preview requires configured scheme and literal loopback URLs"
    );
    if let Some(path) = path {
        ensure!(url.path() == path, "incorrect preview URL path");
    }
    Ok(url)
}
fn literal_local(raw: &str, path: Option<&str>) -> Result<Url> {
    local_url(raw, path, "http")
}
fn required(name: &str) -> Result<String> {
    let s = std::env::var(name).with_context(|| format!("missing {name}"))?;
    ensure!(!s.is_empty() && s.len() < 4096, "invalid {name}");
    Ok(s)
}
fn urlsafe(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}
fn valid_redirect(raw: &str, application_type: &str, https_redirects: &[String]) -> bool {
    if application_type == "native" {
        return Url::parse(raw).is_ok_and(|u| {
            u.scheme() == "http"
                && u.port().is_some()
                && u.as_str() == raw
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && u.host_str().is_some_and(|h| {
                    h == "localhost"
                        || h.trim_matches(['[', ']'])
                            .parse::<IpAddr>()
                            .is_ok_and(|i| i.is_loopback())
                })
        });
    }
    if application_type != "web" || !https_redirects.iter().any(|v| v == raw) {
        return false;
    }
    Url::parse(raw).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && u.query().is_none()
            && u.as_str() == raw
    })
}
fn registered(
    c: &RegisteredClient,
    https_redirects: &[String],
    cimd: Option<&CimdPolicy>,
) -> Result<Client> {
    ensure!(
        !c.id.is_empty()
            && (urlsafe(&c.id) && c.id.len() <= 128
                || cimd.is_some_and(|policy| policy.allows(&c.id)))
            && !c.name.is_empty()
            && c.name.len() <= 128
            && !c.name.chars().any(char::is_control)
            && !c.redirects.is_empty()
            && c.redirects.len() <= 8
            && c.redirects.iter().all(|r| if urlsafe(&c.id) {
                valid_redirect(r, &c.application_type, https_redirects)
            } else {
                cimd.is_some_and(|p| p.valid_redirect(&c.id, r, &c.application_type))
            }),
        "invalid registered client"
    );
    let exact: Vec<oxide_auth::primitives::registrar::RegisteredUrl> = c
        .redirects
        .iter()
        .map(|r| ExactUrl::new(r.clone()).map(Into::into))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(Client::public(&c.id, exact[0].clone(), SCOPE.parse()?)
        .with_additional_redirect_uris(exact.into_iter().skip(1).collect()))
}
impl AuthorizationServer {
    pub fn from_env() -> Result<Self> {
        Self::from_env_inner(None, None)
    }
    pub(crate) fn from_named_env(config: &crate::named_server::NamedServer) -> Result<Self> {
        Self::from_env_inner(Some(config), None)
    }
    pub(crate) fn from_named_tenant_db(
        config: &crate::named_server::NamedServer,
        db: AuthDb,
    ) -> Result<Self> {
        ensure!(
            db.tenant_ready().is_some(),
            "tenant issuer database not ready"
        );
        Self::from_env_inner(Some(config), Some(db))
    }
    fn from_env_inner(
        named: Option<&crate::named_server::NamedServer>,
        tenant_db: Option<AuthDb>,
    ) -> Result<Self> {
        let requested_tenant = tenant_db.is_some();
        ensure!(
            named.is_some() || std::env::var("AIC_AUTH_SERVER_LOCAL_PREVIEW").as_deref() == Ok("1"),
            "authorization server is local preview only"
        );
        let issuer = required("AIC_AUTH_ISSUER")?;
        let scheme = if crate::tls::configured()? {
            "https"
        } else {
            "http"
        };
        let resource = required("AIC_AUTH_RESOURCE")?;
        if let Some(named) = named {
            ensure!(
                scheme == "https" && issuer == named.origin && resource == format!("{issuer}/mcp"),
                "named issuer resource mismatch"
            );
        } else {
            local_url(&issuer, Some("/"), scheme)?;
            ensure!(!issuer.ends_with('/'), "issuer must omit trailing slash");
            let u = local_url(&resource, Some("/mcp"), scheme)?;
            ensure!(u.as_str() == resource, "resource must be canonical");
        }
        let client_id = required("AIC_AUTH_CLIENT_ID")?;
        ensure!(urlsafe(&client_id), "invalid registered public client");
        let redirect = required("AIC_AUTH_REDIRECT")?;
        ensure!(
            literal_local(&redirect, None)?.as_str() == redirect,
            "registered callback must be canonical"
        );
        let owner_subject = required("AIC_AUTH_OWNER_SUBJECT")?;
        let owner = if named.is_some() {
            None
        } else {
            Some(required("AIC_AUTH_TEST_OWNER_TOKEN")?)
        };
        let id = required("AIC_AUTH_INTROSPECTION_ID")?;
        let key = required("AIC_AUTH_INTROSPECTION_SECRET")?;
        ensure!(
            urlsafe(&id)
                && urlsafe(&key)
                && key.len() >= 32
                && owner.as_ref().is_none_or(|o| o.len() >= 43 && o != &key),
            "use separate high entropy preview credentials"
        );
        let (dcr, https_redirects, cimd) = if let Some(named) = named {
            (named.dcr, named.https_redirects.clone(), named.cimd.clone())
        } else {
            let dcr = match std::env::var("AIC_AUTH_DCR_LOCAL_PREVIEW") {
                Ok(v) => {
                    ensure!(v == "1", "invalid local registration setting");
                    true
                }
                Err(std::env::VarError::NotPresent) => false,
                Err(e) => return Err(e.into()),
            };
            let https_redirects = match std::env::var("AIC_AUTH_DCR_HTTPS_REDIRECTS") {
                Ok(v) => {
                    ensure!(dcr, "HTTPS callbacks require explicit registration preview");
                    serde_json::from_str::<Vec<String>>(&v)?
                }
                Err(std::env::VarError::NotPresent) => vec![],
                Err(e) => return Err(e.into()),
            };
            ensure!(
                https_redirects.len() <= 32
                    && https_redirects
                        .iter()
                        .all(|v| valid_redirect(v, "web", &https_redirects)),
                "invalid allowlisted HTTPS callback"
            );
            let cimd = CimdPolicy::from_env(&issuer, &resource)?;
            (dcr, https_redirects, cimd)
        };
        let mut registrar = ClientMap::new();
        registrar.register_client(Client::public(
            &client_id,
            ExactUrl::new(redirect.clone())?.into(),
            SCOPE.parse()?,
        ));
        let mut clients = HashMap::new();
        clients.insert(
            client_id.clone(),
            RegisteredClient {
                id: client_id.clone(),
                name: client_id.clone(),
                redirects: vec![redirect.clone()],
                application_type: "native".into(),
                issued: Utc::now().timestamp(),
            },
        );
        let tokens = match std::env::var_os("AIC_AUTH_DB")
            .or_else(|| tenant_db.as_ref().map(|_| std::ffi::OsString::new()))
        {
            Some(path) => {
                let mut binding = vec![
                    issuer.clone(),
                    resource.clone(),
                    client_id.clone(),
                    redirect.clone(),
                    owner_subject.clone(),
                ];
                if let Ok(oidc_issuer) = std::env::var("AIC_OIDC_ISSUER") {
                    binding.extend([
                        oidc_issuer,
                        required("AIC_OIDC_CLIENT_ID")?,
                        required("AIC_OIDC_OWNER_SUBJECT")?,
                    ]);
                }
                if let Some(named) = named {
                    binding.push(
                        if named.fixture {
                            "named-fixture"
                        } else {
                            "named-production-candidate"
                        }
                        .into(),
                    );
                }
                let identity = digest(&serde_json::to_string(&binding)?);
                let template = Grant {
                    owner_id: owner_subject.clone(),
                    client_id: client_id.clone(),
                    scope: SCOPE.parse()?,
                    redirect_uri: redirect.parse()?,
                    until: Utc::now(),
                    extensions: Default::default(),
                };
                let db = match tenant_db {
                    Some(db) => db,
                    None => AuthDb::open(std::path::Path::new(&path), &identity)?,
                };
                for record in db.load_clients(MAX_CLIENTS - 1)? {
                    ensure!(
                        if urlsafe(&record.id) {
                            dcr
                        } else {
                            cimd.as_ref().is_some_and(|p| p.allows(&record.id))
                        },
                        "registered dynamic clients require explicitly enabled registration policy"
                    );
                    let c = registered(&record, &https_redirects, cimd.as_ref())?;
                    ensure!(
                        !clients.contains_key(&record.id),
                        "duplicate registered client ID"
                    );
                    registrar.register_client(c);
                    clients.insert(record.id.clone(), record);
                }
                TokenStore::persistent(db, template, &clients)?
            }
            None if named.is_none() => TokenStore::default(),
            None => anyhow::bail!("named HTTPS requires persistent OAuth database"),
        };
        let tenant_mode = tokens
            .db
            .as_ref()
            .is_some_and(|db| db.lock().is_ok_and(|db| db.tenant_ready().is_some()));
        ensure!(
            tenant_mode == requested_tenant,
            "tenant authorization startup mismatch"
        );
        let introspection_auth_hash =
            digest(&format!("Basic {}", STANDARD.encode(format!("{id}:{key}"))));
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                codes: Default::default(),
                tokens,
                pending: Default::default(),
                registrar,
                clients,
            })),
            issuer,
            resource,
            dcr,
            https_redirects,
            cimd,
            owner_subject,
            owner_hash: owner.map(|owner| digest(&format!("Bearer {owner}"))),
            introspection_auth_hash,
            oidc: None,
            shared_dashboard: false,
            tenant_mode,
            account_http: None,
        })
    }
    pub(crate) fn tenant_enabled(&self) -> bool {
        self.tenant_mode
    }
    pub(crate) fn auth_db(&self) -> Option<Arc<Mutex<AuthDb>>> {
        self.inner.lock().ok()?.tokens.db.clone()
    }
    pub(crate) fn account_registration_enabled(&self) -> bool {
        self.account_http
            .as_ref()
            .is_some_and(|http| http.registration_enabled())
    }
    pub(crate) fn account_http(&self) -> Option<Arc<crate::account_http::AccountHttp>> {
        self.account_http.clone()
    }
    pub(crate) fn configure_accounts(
        mut self,
        http: crate::account_http::AccountHttp,
    ) -> Result<Self> {
        ensure!(self.tenant_mode, "account HTTP requires ready tenant mode");
        self.account_http = Some(Arc::new(http));
        Ok(self)
    }
    pub(crate) fn account_auth_ready(&self) -> bool {
        if !self.tenant_mode || self.account_http.is_none() {
            return false;
        }
        self.inner.lock().is_ok_and(|i| {
            i.tokens.healthy
                && i.tokens
                    .db
                    .as_ref()
                    .is_some_and(|db| db.lock().is_ok_and(|db| db.tenant_ready().is_some()))
        })
    }
    pub(crate) fn browser_principal(&self, h: &HeaderMap) -> Option<BrowserPrincipal> {
        self.browser_auth(h).map(|auth| auth.principal)
    }
    pub(crate) fn browser_post_principal(&self, h: &HeaderMap) -> Option<BrowserPrincipal> {
        if !same_origin(self, h) {
            return None;
        }
        let mut values = h.get_all("x-aic-csrf").iter();
        let csrf = values.next()?.to_str().ok()?;
        if values.next().is_some() {
            return None;
        }
        let auth = self.browser_auth(h)?;
        bool::from(digest(csrf).ct_eq(&digest(auth.principal.csrf()))).then_some(auth.principal)
    }
    fn browser_auth(&self, h: &HeaderMap) -> Option<BrowserAuth> {
        let i = self.inner.lock().ok()?;
        self.browser_auth_locked(&i, h)
    }
    fn browser_auth_locked_for_decision(
        &self,
        i: &Inner,
        h: &HeaderMap,
        expected: &TenantConsentBinding,
    ) -> Option<AccountId> {
        let auth = self.browser_auth_locked(i, h)?;
        (auth.binding == *expected).then_some(auth.principal.account_id())
    }
    fn browser_auth_locked(&self, i: &Inner, h: &HeaderMap) -> Option<BrowserAuth> {
        if !self.tenant_mode || !i.tokens.healthy {
            return None;
        }
        let (google, local) = crate::account_http::session_cookies(h).ok()?;
        let mut db = i.tokens.db.as_ref()?.lock().ok()?;
        let mut slot = None;
        for (raw, expected_local) in [(google, false), (local, true)] {
            let Some(raw) = raw else { continue };
            if let Some(principal) = db.browser_principal(&raw, Utc::now().timestamp()).ok()? {
                if principal.is_local() != expected_local || slot.is_some() {
                    // Never infer a principal when two live browser identities
                    // or mismatched cookie types are present.
                    return None;
                }
                slot = Some(BrowserAuth {
                    binding: TenantConsentBinding {
                        account: principal.account_id(),
                        session: digest(&raw),
                    },
                    principal,
                    raw,
                });
            }
        }
        slot
    }
    pub(crate) fn browser_token_known(&self, raw: &str) -> bool {
        if !self.tenant_mode {
            return self.oidc.as_ref().is_some_and(|o| o.is_browser_token(raw));
        }
        let Some(db) = self.auth_db() else {
            return true;
        };
        db.lock()
            .ok()
            .and_then(|mut db| db.browser_principal(raw, Utc::now().timestamp()).ok())
            .map(|principal| principal.is_some())
            .unwrap_or(true)
    }
    pub(crate) fn origin(&self) -> &str {
        &self.issuer
    }

    pub(crate) fn browser_login_available(&self, h: &HeaderMap) -> bool {
        let Ok((google, local)) = crate::account_http::session_cookies(h) else {
            return false;
        };
        let Ok(i) = self.inner.lock() else {
            return false;
        };
        if !self.tenant_mode || !i.tokens.healthy {
            return false;
        }
        let Some(db) = i.tokens.db.as_ref() else {
            return false;
        };
        let Ok(mut db) = db.lock() else { return false };
        for raw in [google, local].into_iter().flatten() {
            match db.browser_principal(&raw, Utc::now().timestamp()) {
                Ok(None) => {}
                _ => return false,
            }
        }
        true
    }

    pub(crate) fn start_google_link(
        &self,
        h: &HeaderMap,
        proof: crate::account_auth::LoginProof,
    ) -> Result<(String, String)> {
        let Some(auth) = self.browser_auth(h) else {
            anyhow::bail!("verified local linking session required");
        };
        ensure!(
            auth.principal.is_local() && auth.principal.account_id() == proof.account(),
            "linking account mismatch"
        );
        let (google, _) = crate::account_http::session_cookies(h)?;
        ensure!(google.is_none(), "logout before linking browser account");
        let db = self.auth_db().context("tenant database unavailable")?;
        ensure!(
            db.lock()
                .map_err(|_| anyhow::anyhow!("tenant database unavailable"))?
                .with_accounts(|store| store.verify_login_proof(&proof))?,
            "linking password credential changed"
        );
        self.oidc
            .as_ref()
            .context("Google identity provider unavailable")?
            .start_link(h, &auth.raw, proof)
    }

    // Password reset commits session and durable grant revocation atomically
    // in the account DB. The issuer lock excludes refresh/introspection and
    // consent issue until the same account's live grants/codes are removed.
    pub(crate) fn finish_account_reset(
        &self,
        proof: crate::account_auth::ChallengeProof,
        password: crate::account_auth::PasswordDigest,
    ) -> Result<bool> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("issuer unavailable"))?;
        ensure!(
            self.tenant_mode && i.tokens.healthy,
            "tenant issuer unavailable"
        );
        let db = i.tokens.db.clone().context("tenant store unavailable")?;
        let reset =
            (|| -> anyhow::Result<Option<(AccountId, std::collections::HashSet<String>)>> {
                let mut db = db
                    .lock()
                    .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
                let Some(account) =
                    db.finish_account_reset(proof, password, Utc::now().timestamp())?
                else {
                    return Ok(None);
                };
                let mut subjects = std::collections::HashSet::new();
                for subject in i
                    .tokens
                    .access
                    .values()
                    .chain(i.tokens.refresh.values())
                    .chain(i.tokens.spent.values())
                    .map(|v| &v.grant.owner_id)
                    .chain(i.codes.entries.values().map(|v| &v.owner_id))
                {
                    let owner = db
                        .resolve_oauth_subject(subject)?
                        .context("unmapped live OAuth grant")?;
                    if owner == account {
                        subjects.insert(subject.clone());
                    }
                }
                Ok(Some((account, subjects)))
            })();
        let (account, subjects) = match reset {
            Ok(Some(value)) => value,
            Ok(None) => return Ok(false),
            Err(e) => {
                i.tokens.healthy = false;
                return Err(e);
            }
        };
        i.tokens
            .access
            .retain(|_, v| !subjects.contains(&v.grant.owner_id));
        i.tokens
            .refresh
            .retain(|_, v| !subjects.contains(&v.grant.owner_id));
        i.tokens
            .spent
            .retain(|_, v| !subjects.contains(&v.grant.owner_id));
        i.codes
            .entries
            .retain(|_, v| !subjects.contains(&v.owner_id));
        i.pending.retain(|_, p| {
            p.tenant_consent
                .as_ref()
                .is_none_or(|b| b.account != account)
        });
        Ok(true)
    }

    pub async fn configure_oidc(mut self) -> Result<Self> {
        let db = self.inner.lock().unwrap().tokens.db.clone();
        self.oidc = crate::oidc_login::OidcLogin::from_env(&self.issuer, db).await?;
        Ok(self)
    }
    pub(crate) fn combined_named_router(
        self,
        relay: crate::relay::Relay,
        oauth: crate::oauth_resource::OAuthResource,
        fixture: bool,
    ) -> Result<Router> {
        ensure!(
            self.owner_hash.is_none()
                && self
                    .oidc
                    .as_ref()
                    .is_some_and(|login| login.is_mock() == fixture),
            "named HTTPS requires verified matching OIDC mode without legacy owner bearer"
        );
        self.combined_router(relay, oauth)
    }
    fn pairing_clients_locked(
        &self,
        i: &Inner,
        account: Option<AccountId>,
    ) -> Result<Vec<PairingClient>> {
        ensure!(i.tokens.healthy, "authorization storage unavailable");
        let db = if account.is_some() {
            let db = i
                .tokens
                .db
                .as_ref()
                .context("tenant issuer database missing")?;
            let db = db
                .lock()
                .map_err(|_| anyhow::anyhow!("tenant issuer database unavailable"))?;
            ensure!(
                db.tenant_ready().is_some(),
                "tenant issuer database not ready"
            );
            Some(db)
        } else {
            // Explicit non-tenant fixture/legacy mode only; no fallback
            // after migration.
            if let Some(db) = &i.tokens.db {
                ensure!(
                    db.lock()
                        .map_err(|_| anyhow::anyhow!("issuer database unavailable"))?
                        .tenant_ready()
                        .is_none(),
                    "tenant account required"
                );
            }
            None
        };
        let now = Utc::now();
        let mut eligible: HashMap<String, std::collections::BTreeSet<String>> = HashMap::new();
        for stored in i.tokens.access.values().chain(i.tokens.refresh.values()) {
            let grant = &stored.grant;
            let owner_matches = if let Some(db) = db.as_ref() {
                db.resolve_oauth_subject(&grant.owner_id)? == account
            } else {
                grant.owner_id == self.owner_subject
            };
            if grant.until <= now
                || !owner_matches
                || grant.scope.to_string() != SCOPE
                || !crate::device_binding::valid_client_id(&grant.client_id)
            {
                continue;
            }
            let Some(client) = i.clients.get(&grant.client_id) else {
                continue;
            };
            let redirect = grant.redirect_uri.to_string();
            if !client.redirects.contains(&redirect) {
                continue;
            }
            eligible
                .entry(client.id.clone())
                .or_default()
                .insert(redirect);
        }
        let mut clients: Vec<_> = eligible
            .into_iter()
            .filter_map(|(id, redirects)| {
                let client = i.clients.get(&id)?;
                Some(PairingClient {
                    client_id: id,
                    client_name_unverified: client.name.clone(),
                    active_redirect_uris: redirects.into_iter().collect(),
                })
            })
            .collect();
        clients.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        Ok(clients)
    }
    pub(crate) fn pairing_clients(&self, account: AccountId) -> Result<Vec<PairingClient>> {
        let i = self.inner.lock().unwrap();
        self.pairing_clients_locked(&i, Some(account))
    }
    pub(crate) fn pairing_clients_fixture(&self) -> Result<Vec<PairingClient>> {
        let i = self.inner.lock().unwrap();
        self.pairing_clients_locked(&i, None)
    }
    // Browser-only opaque identifier: not a token or raw grant-family UUID.
    fn family_selector(family: Uuid) -> String {
        STANDARD.encode(digest(&format!("aic-account-family-v1:{family}")))
    }

    fn account_refresh_families_locked(
        &self,
        i: &Inner,
        account: AccountId,
    ) -> Result<Vec<(Hash, Stored)>> {
        let db = i.tokens.db.as_ref().context("tenant store unavailable")?;
        let db = db
            .lock()
            .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
        let now = Utc::now();
        let mut result = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (hash, stored) in &i.tokens.refresh {
            let g = &stored.grant;
            if g.until <= now
                || g.scope.to_string() != SCOPE
                || db.resolve_oauth_subject(&g.owner_id)? != Some(account)
                || !i
                    .clients
                    .get(&g.client_id)
                    .is_some_and(|c| c.redirects.contains(&g.redirect_uri.to_string()))
            {
                continue;
            }
            ensure!(
                seen.insert(stored.family),
                "duplicate active refresh family"
            );
            result.push((*hash, stored.clone()));
        }
        result.sort_by_key(|(_, s)| (s.grant.until, s.family));
        Ok(result)
    }

    // Browser-only active OAuth authorization list. There is no durable
    // authorization issuance timestamp in the historical grant schema.
    pub(crate) fn account_authorized_clients(
        &self,
        h: &HeaderMap,
    ) -> Result<Option<Vec<serde_json::Value>>> {
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("issuer unavailable"))?;
        ensure!(
            self.tenant_mode && i.tokens.healthy,
            "tenant issuer unavailable"
        );
        let Some(auth) = self.browser_auth_locked(&i, h) else {
            return Ok(None);
        };
        let clients = self.pairing_clients_locked(&i, Some(auth.principal.account_id()))?;
        let families = self.account_refresh_families_locked(&i, auth.principal.account_id())?;
        Ok(Some(
            clients
                .into_iter()
                .map(|c| {
                    let active: Vec<_> = families
                        .iter()
                        .filter(|(_, stored)| stored.grant.client_id == c.client_id)
                        .map(|(_, stored)| {
                            json!({
                                "id": Self::family_selector(stored.family),
                                "redirect_uri": stored.grant.redirect_uri.to_string(),
                                "expires_at": stored.grant.until.timestamp()
                            })
                        })
                        .collect();
                    let expires_at = families
                        .iter()
                        .filter(|(_, stored)| stored.grant.client_id == c.client_id)
                        .map(|(_, stored)| stored.grant.until.timestamp())
                        .max();
                    json!({
                        "client_id": c.client_id,
                        "client_name_unverified": c.client_name_unverified,
                        "active_redirect_uris": c.active_redirect_uris,
                        "authorized_at": null,
                        "expires_at": expires_at,
                        "grant_families": active
                    })
                })
                .collect(),
        ))
    }

    // The exact active refresh family is revalidated under the same issuer
    // lock used by refresh and revocation. An expired/revoked family cannot
    // be recreated by extension; the expected expiry fences stale UI actions.
    pub(crate) fn extend_account_client(
        &self,
        h: &HeaderMap,
        client: &str,
        selector: &str,
        expected_expiry: i64,
        days: u32,
    ) -> Result<Option<Option<i64>>> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("issuer unavailable"))?;
        ensure!(
            self.tenant_mode && i.tokens.healthy,
            "tenant issuer unavailable"
        );
        let Some(auth) = self.browser_auth_locked(&i, h) else {
            return Ok(None);
        };
        let mut values = h.get_all("x-aic-csrf").iter();
        let valid_csrf = values
            .next()
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| bool::from(digest(v).ct_eq(&digest(auth.principal.csrf()))))
            && values.next().is_none();
        if !same_origin(self, h) || !valid_csrf {
            return Ok(None);
        }
        if !matches!(days, 7 | 30 | 90)
            || !crate::device_binding::valid_client_id(client)
            || selector.len() != 44
        {
            return Ok(Some(None));
        }
        let families = self.account_refresh_families_locked(&i, auth.principal.account_id())?;
        let Some((hash, selected)) = families.into_iter().find(|(_, v)| {
            v.grant.client_id == client
                && Self::family_selector(v.family) == selector
                && v.grant.until.timestamp() == expected_expiry
        }) else {
            return Ok(Some(None));
        };
        let _ = selected; // selection above is exact; TokenStore revalidates the live hash.
        let expiry = i
            .tokens
            .extend_refresh_family(hash, expected_expiry, days)
            .map_err(|_| anyhow::anyhow!("tenant grant extension unavailable"))?;
        Ok(Some(expiry))
    }

    // Revalidate the browser identity and CSRF under the same issuer lock
    // as all live grants and refresh/code operations. Durable persistence
    // succeeds before reporting revocation; storage failure denies grants.
    pub(crate) fn revoke_account_client(
        &self,
        h: &HeaderMap,
        client: &str,
    ) -> Result<Option<bool>> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("issuer unavailable"))?;
        ensure!(
            self.tenant_mode && i.tokens.healthy,
            "tenant issuer unavailable"
        );
        let Some(auth) = self.browser_auth_locked(&i, h) else {
            return Ok(None);
        };
        let mut values = h.get_all("x-aic-csrf").iter();
        let valid_csrf = values
            .next()
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| bool::from(digest(v).ct_eq(&digest(auth.principal.csrf()))))
            && values.next().is_none();
        if !same_origin(self, h) || !valid_csrf {
            return Ok(None);
        }
        let account = auth.principal.account_id();
        if !crate::device_binding::valid_client_id(client)
            || !self
                .pairing_clients_locked(&i, Some(account))?
                .iter()
                .any(|c| c.client_id == client)
        {
            return Ok(Some(false));
        }
        let db = i.tokens.db.clone().context("tenant store unavailable")?;
        let subjects = (|| -> Result<std::collections::HashSet<String>> {
            let db = db
                .lock()
                .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
            let mut subjects = std::collections::HashSet::new();
            for grant in i
                .tokens
                .access
                .values()
                .chain(i.tokens.refresh.values())
                .map(|v| &v.grant)
                .chain(i.codes.entries.values())
                .filter(|g| g.client_id == client)
            {
                let owner = db
                    .resolve_oauth_subject(&grant.owner_id)?
                    .context("unmapped OAuth grant")?;
                if owner == account {
                    subjects.insert(grant.owner_id.clone());
                }
            }
            Ok(subjects)
        })();
        let subjects = match subjects {
            Ok(v) if !v.is_empty() => v,
            _ => {
                i.tokens.healthy = false;
                anyhow::bail!("tenant grant authority unavailable");
            }
        };
        let matches =
            |grant: &Grant| grant.client_id == client && subjects.contains(&grant.owner_id);
        i.tokens.access.retain(|_, v| !matches(&v.grant));
        i.tokens.refresh.retain(|_, v| !matches(&v.grant));
        // Keep spent hashes for replay defense, but remove any approved
        // unredeemed code and this account's outstanding consent for the client.
        let codes = &mut i.codes;
        codes.entries.retain(|_, g| !matches(g));
        codes.days.retain(|h, _| codes.entries.contains_key(h));
        i.pending.retain(|_, p| {
            p.client_id != client
                || !p
                    .tenant_consent
                    .as_ref()
                    .is_some_and(|b| b.account == account)
        });
        i.tokens
            .persist()
            .map_err(|_| anyhow::anyhow!("tenant grant revocation unavailable"))?;
        Ok(Some(true))
    }

    // Hold the issuer lock across the synchronous relay transaction. The
    // caller must never hold the relay lock before entry or await here.
    // Revocation/registry changes cannot race the exact grant selection.
    pub(crate) fn with_pairing_client<R>(
        &self,
        account: AccountId,
        exact_client_id: &str,
        f: impl FnOnce(&PairingClient) -> R,
    ) -> Result<Option<R>> {
        let i = self.inner.lock().unwrap();
        let eligible = self.pairing_clients_locked(&i, Some(account))?;
        Ok(eligible
            .iter()
            .find(|c| c.client_id == exact_client_id)
            .map(f))
    }

    pub(crate) fn with_pairing_client_fixture<R>(
        &self,
        exact_client_id: &str,
        f: impl FnOnce(&PairingClient) -> R,
    ) -> Result<Option<R>> {
        let i = self.inner.lock().unwrap();
        let eligible = self.pairing_clients_locked(&i, None)?;
        Ok(eligible
            .iter()
            .find(|c| c.client_id == exact_client_id)
            .map(f))
    }
    pub fn combined_router(
        mut self,
        relay: crate::relay::Relay,
        oauth: crate::oauth_resource::OAuthResource,
    ) -> Result<Router> {
        let login = self
            .oidc
            .clone()
            .context("combined mode requires verified OIDC login configuration")?;
        ensure!(
            self.resource == format!("{}/mcp", self.issuer)
                && oauth.matches_issuer(
                    &self.issuer,
                    &self.resource,
                    &self.owner_subject,
                    &self.introspection_auth_hash
                ),
            "combined issuer and protected resource configuration mismatch"
        );
        ensure!(
            self.tenant_mode == oauth.tenant_enabled(),
            "issuer/resource tenant mode mismatch"
        );
        self.shared_dashboard = true;
        let relay = relay
            .with_oauth_resource(Some(oauth))
            .with_admin_session(self.issuer.clone(), login)
            .with_pairing_issuer(self.clone());
        let merged = relay.router().merge(self.clone().router());
        Ok(merged.layer(middleware::from_fn_with_state(self, issuer_host_gate)))
    }
    pub fn router(self) -> Router {
        let account_routes = self.tenant_mode;
        let router = Router::new()
            .route("/.well-known/oauth-authorization-server", get(metadata))
            .route("/authorize", get(prepare_consent))
            .route("/authorize/decision", post(decide))
            .route("/authorize/browser-decision", post(browser_decide))
            .route("/authorize/resume", get(resume_consent))
            .route("/signin/start", get(signin_start))
            .route("/signin/dashboard", get(signin_dashboard))
            .route("/signin/callback", get(signin_callback))
            .route("/signin/logout", post(signout))
            .route("/assets/consent.css", get(consent_css))
            .route("/token", post(token))
            .route("/register", post(register_client))
            .route("/introspect", post(introspect))
            .route("/revoke", post(revoke));
        let router = if account_routes {
            router.merge(crate::account_http::routes())
        } else {
            router
        };
        router
            .layer(axum::extract::DefaultBodyLimit::max(16384))
            .layer(middleware::from_fn_with_state(
                self.clone(),
                issuer_host_gate,
            ))
            .with_state(self)
    }
    pub fn check_bind(&self, addr: std::net::SocketAddr) -> Result<()> {
        let expected = local_url(
            &self.issuer,
            Some("/"),
            if crate::tls::configured()? {
                "https"
            } else {
                "http"
            },
        )?;
        ensure!(
            addr.ip().is_loopback() && expected.port_or_known_default() == Some(addr.port()),
            "issuer must identify bound loopback port"
        );
        let host = expected
            .host_str()
            .unwrap_or("")
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()?;
        ensure!(addr.ip() == host, "issuer and bound host mismatch");
        Ok(())
    }
}
async fn issuer_host_gate(
    State(s): State<AuthorizationServer>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let (scheme, expected) = s.issuer.split_once("://").expect("validated issuer");
    let host = hosts.next();
    let authority = req.uri().authority().map(|value| value.as_str());
    let request_scheme = req.uri().scheme_str();
    let valid_host = if req.version() == axum::http::Version::HTTP_2 {
        // HTTP/2 identifies the destination with :authority; Host may be
        // absent. If present, it must agree with the configured authority.
        authority == Some(expected)
            && request_scheme == Some(scheme)
            && host.is_none_or(|value| value.to_str().ok() == Some(expected))
    } else {
        host.and_then(|value| value.to_str().ok()) == Some(expected)
            && authority.is_none_or(|value| value == expected)
            && request_scheme.is_none_or(|value| value == scheme)
    };
    if !valid_host || hosts.next().is_some() {
        return error(StatusCode::BAD_REQUEST, "invalid_host");
    }
    secure(next.run(req).await)
}
fn response(status: StatusCode, value: Value) -> Response {
    secure((status, Json(value)).into_response())
}
fn secure(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r.headers_mut()
        .entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("no-referrer"));
    r
}
fn error(status: StatusCode, code: &str) -> Response {
    response(status, json!({"error":code}))
}
fn auth(h: &HeaderMap, hash: &Hash) -> bool {
    let mut values = h.get_all(header::AUTHORIZATION).iter();
    let Some(v) = values.next().and_then(|h| h.to_str().ok()) else {
        return false;
    };
    values.next().is_none() && bool::from(digest(v).ct_eq(hash))
}
fn parameters(raw: &[u8]) -> Option<HashMap<String, String>> {
    if raw.len() > 16384 {
        return None;
    }
    let mut out = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(raw) {
        if k.len() > 64 || v.len() > 4096 || out.insert(k.into_owned(), v.into_owned()).is_some() {
            return None;
        }
    }
    Some(out)
}
fn getp<'a>(p: &'a HashMap<String, String>, key: &str) -> &'a str {
    p.get(key).map(String::as_str).unwrap_or("")
}
fn exactly(p: &HashMap<String, String>, keys: &[&str]) -> bool {
    p.keys().all(|k| keys.contains(&k.as_str()))
}
fn form(h: &HeaderMap, body: &Bytes) -> Option<HashMap<String, String>> {
    if h.get(header::CONTENT_TYPE)?
        .to_str()
        .ok()?
        .split(';')
        .next()?
        .trim()
        != "application/x-www-form-urlencoded"
    {
        return None;
    }
    parameters(body)
}
fn pkce_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len()) && urlsafe(v)
}
fn addons() -> AddonList {
    let mut a = AddonList::new();
    a.push_code(Pkce::required());
    a
}
async fn metadata(State(s): State<AuthorizationServer>) -> Response {
    let mut value = json!({"issuer":s.issuer,"authorization_endpoint":format!("{}/authorize",s.issuer),"token_endpoint":format!("{}/token",s.issuer),"introspection_endpoint":format!("{}/introspect",s.issuer),"revocation_endpoint":format!("{}/revoke",s.issuer),"response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none"],"scopes_supported":[SCOPE],"authorization_response_iss_parameter_supported":true});
    if s.dcr {
        value["registration_endpoint"] = json!(format!("{}/register", s.issuer))
    }
    if s.cimd.is_some() {
        value["client_id_metadata_document_supported"] = json!(true)
    }
    response(StatusCode::OK, value)
}
#[derive(Deserialize)]
struct Registration {
    redirect_uris: Vec<String>,
    client_name: Option<String>,
    application_type: Option<String>,
    token_endpoint_auth_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    scope: Option<String>,
    software_statement: Option<String>,
}
async fn register_client(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<Registration>,
) -> Response {
    if !s.dcr {
        return error(StatusCode::NOT_FOUND, "registration_disabled");
    }
    if h.contains_key(header::AUTHORIZATION) || p.software_statement.is_some() {
        return error(StatusCode::BAD_REQUEST, "invalid_client_metadata");
    }
    let application_type = p.application_type.unwrap_or_else(|| {
        // OAuth web clients may omit the optional application_type field.
        // Only infer web when all supplied redirects are HTTPS and still
        // require the explicit exact allowlist before creating a client.
        if !p.redirect_uris.is_empty() && p.redirect_uris.iter().all(|r| r.starts_with("https://"))
        {
            "web".into()
        } else {
            "native".into()
        }
    });
    if p.token_endpoint_auth_method
        .as_deref()
        .is_some_and(|v| v != "none")
        || p.scope.as_deref().is_some_and(|v| v != SCOPE)
        || p.grant_types.as_ref().is_some_and(|v| {
            v.len() != 2
                || !v.iter().any(|v| v == "authorization_code")
                || !v.iter().any(|v| v == "refresh_token")
        })
        || p.response_types
            .as_ref()
            .is_some_and(|v| v.len() != 1 || v[0] != "code")
        || p.redirect_uris
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != p.redirect_uris.len()
    {
        return error(StatusCode::BAD_REQUEST, "invalid_client_metadata");
    }
    let client = RegisteredClient {
        id: secret(),
        name: p
            .client_name
            .unwrap_or_else(|| "Unverified application".into()),
        redirects: p.redirect_uris,
        application_type,
        issued: Utc::now().timestamp(),
    };
    let Ok(registration) = registered(&client, &s.https_redirects, None) else {
        return error(StatusCode::BAD_REQUEST, "invalid_redirect_uri");
    };
    let mut i = s.inner.lock().unwrap();
    if i.clients.len() >= MAX_CLIENTS {
        return error(StatusCode::TOO_MANY_REQUESTS, "registration_capacity");
    }
    if !i.tokens.healthy {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        );
    }
    if let Some(db) = &i.tokens.db {
        if db.lock().unwrap().save_client(&client).is_err() {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization_storage_unavailable",
            );
        }
    }
    i.registrar.register_client(registration);
    i.clients.insert(client.id.clone(), client.clone());
    response(
        StatusCode::CREATED,
        json!({"client_id":client.id,"client_id_issued_at":client.issued,"client_name":client.name,"redirect_uris":client.redirects,"application_type":client.application_type,"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scope":SCOPE}),
    )
}

fn invalidate_client(s: &AuthorizationServer, id: &str) -> std::result::Result<(), ()> {
    let mut i = s.inner.lock().unwrap();
    i.pending.retain(|_, p| p.client_id != id);
    i.codes.entries.retain(|_, g| g.client_id != id);
    let tokens = &mut i.tokens;
    let old = tokens.access.len() + tokens.refresh.len();
    tokens.access.retain(|_, v| v.grant.client_id != id);
    tokens.refresh.retain(|_, v| v.grant.client_id != id);
    if old != tokens.access.len() + tokens.refresh.len() {
        tokens.persist()?
    }
    Ok(())
}
async fn ensure_cimd_client(
    s: &AuthorizationServer,
    id: &str,
) -> std::result::Result<(), Response> {
    if !id.starts_with("https://") && !id.starts_with("http://") {
        return Ok(());
    }
    let Some(policy) = s.cimd.as_ref().filter(|p| p.allows(id)) else {
        return Err(error(StatusCode::BAD_REQUEST, "invalid_client"));
    };
    let record = match policy.fetch(id).await {
        Ok(v) => v,
        Err(FetchError::Transient) => {
            return Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
            ));
        }
        Err(FetchError::Invalid) => {
            if invalidate_client(s, id).is_err() {
                return Err(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_storage_unavailable",
                ));
            }
            return Err(error(StatusCode::BAD_REQUEST, "invalid_client"));
        }
    };
    let mut i = s.inner.lock().unwrap();
    if let Some(existing) = i.clients.get(id) {
        if existing.name == record.name
            && existing.redirects == record.redirects
            && existing.application_type == record.application_type
        {
            return Ok(());
        }
        // A changed security-sensitive document is not silently accepted.
        // Revoke observed old grants and require operator re-onboarding.
        drop(i);
        if invalidate_client(s, id).is_err() {
            return Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization_storage_unavailable",
            ));
        }
        return Err(error(StatusCode::BAD_REQUEST, "invalid_client"));
    }
    if i.clients.len() >= MAX_CLIENTS {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "registration_capacity",
        ));
    }
    if !i.tokens.healthy {
        return Err(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        ));
    }
    let client = registered(&record, &s.https_redirects, Some(policy))
        .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid_client"))?;
    if let Some(db) = &i.tokens.db {
        db.lock().unwrap().save_client(&record).map_err(|_| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization_storage_unavailable",
            )
        })?;
    }
    i.registrar.register_client(client);
    i.clients.insert(id.into(), record);
    Ok(())
}
async fn prepare_consent(
    State(s): State<AuthorizationServer>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(query) = query else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(mut p) = parameters(query.as_bytes()) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    // ChatGPT supplies the optional OIDC ui_locales presentation hint.
    // This relay does not localize consent yet: validate and discard the
    // hint, without changing any security-relevant OAuth parameter.
    let query = if let Some(locales) = p.remove("ui_locales") {
        let nonempty_tags = locales.split(' ').all(|tag| !tag.is_empty());
        let valid = locales
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" -".contains(&b));
        if locales.len() > 256 || !nonempty_tags || !valid {
            return error(StatusCode::BAD_REQUEST, "invalid_request");
        }
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(p.iter())
            .finish()
    } else {
        query
    };
    let challenge = getp(&p, "code_challenge");
    if !exactly(
        &p,
        &[
            "response_type",
            "client_id",
            "redirect_uri",
            "scope",
            "state",
            "resource",
            "code_challenge",
            "code_challenge_method",
        ],
    ) || getp(&p, "response_type") != "code"
        || getp(&p, "scope") != SCOPE
        || getp(&p, "resource") != s.resource
        || getp(&p, "state").len() < 16
        || getp(&p, "code_challenge_method") != "S256"
        || challenge.len() != 43
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    if let Err(r) = ensure_cimd_client(&s, getp(&p, "client_id")).await {
        return r;
    }
    let mut i = s.inner.lock().unwrap();
    let Some(client) = i
        .clients
        .get(getp(&p, "client_id"))
        .filter(|c| c.redirects.iter().any(|r| r == getp(&p, "redirect_uri")))
        .cloned()
    else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let redirect = getp(&p, "redirect_uri").to_owned();
    i.pending.retain(|_, p| p.deadline > Instant::now());
    if i.pending.len() >= MAX {
        return error(StatusCode::TOO_MANY_REQUESTS, "capacity");
    }
    let id = secret();
    i.pending.insert(
        digest(&id),
        Pending {
            client_id: client.id.clone(),
            client_name: client.name.clone(),
            redirect: redirect.clone(),
            query,
            deadline: Instant::now() + StdDuration::from_secs(300),
            tenant_consent: None,
        },
    );
    drop(i);
    if headers
        .get(header::ACCEPT)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|v| v.split(',').any(|x| x.trim().starts_with("text/html")))
    {
        return consent_page(&s, &id, &headers);
    }
    response(
        StatusCode::OK,
        json!({"consent_id":id,"client_id":client.id,"client_name":client.name,"redirect_uri":redirect,"resource":s.resource,"scope":SCOPE,"requires_owner_consent":true,"preview":true}),
    )
}
fn pending_valid(s: &AuthorizationServer, id: &str) -> bool {
    s.inner
        .lock()
        .unwrap()
        .pending
        .get(&digest(id))
        .is_some_and(|p| p.deadline > Instant::now())
}
fn query_params(raw: Option<String>) -> Option<HashMap<String, String>> {
    parameters(raw?.as_bytes())
}
fn redirect_to(location: &str, cookies: &[String]) -> Response {
    let Ok(location) = HeaderValue::from_str(location) else {
        return error(StatusCode::BAD_REQUEST, "invalid_redirect");
    };
    let mut r = secure(StatusCode::SEE_OTHER.into_response());
    r.headers_mut().insert(header::LOCATION, location);
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(cookie) {
            r.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    r
}
async fn signin_start(
    State(s): State<AuthorizationServer>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    let Some(oidc) = &s.oidc else {
        return error(StatusCode::NOT_FOUND, "OIDC not configured");
    };
    let Some(p) = query_params(q) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let id = getp(&p, "consent_id");
    if !exactly(&p, &["consent_id"]) || !pending_valid(&s, id) {
        return error(StatusCode::BAD_REQUEST, "invalid_consent");
    }
    if s.tenant_mode && !s.browser_login_available(&h) {
        return error(StatusCode::FORBIDDEN, "logout_before_account_switch");
    }
    match oidc.start(id, &h) {
        Ok((url, cookie)) => redirect_to(&url, &[cookie]),
        Err(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity_login_unavailable",
        ),
    }
}
async fn signin_dashboard(State(s): State<AuthorizationServer>, h: HeaderMap) -> Response {
    if !s.shared_dashboard {
        return error(StatusCode::NOT_FOUND, "dashboard login not configured");
    }
    let Some(oidc) = &s.oidc else {
        return error(StatusCode::NOT_FOUND, "OIDC not configured");
    };
    if (s.tenant_mode && s.browser_auth(&h).is_some())
        || (!s.tenant_mode && oidc.csrf(&h).is_some())
    {
        return redirect_to("/", &[]);
    }
    if s.tenant_mode && !s.browser_login_available(&h) {
        return error(StatusCode::FORBIDDEN, "logout_before_account_switch");
    }
    match oidc.start("__dashboard__", &h) {
        Ok((url, cookie)) => redirect_to(&url, &[cookie]),
        Err(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity_login_unavailable",
        ),
    }
}
async fn signin_callback(
    State(s): State<AuthorizationServer>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    let Some(oidc) = &s.oidc else {
        return error(StatusCode::NOT_FOUND, "OIDC not configured");
    };
    let Some(p) = query_params(q) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if p.contains_key("error") {
        return error(StatusCode::UNAUTHORIZED, "identity_login_denied");
    }
    match oidc.finish(&h, getp(&p, "state"), getp(&p, "code")).await {
        Ok((id, cookie)) if s.tenant_mode && id == "__account_link__" => {
            redirect_to("/?linked=google", &[cookie])
        }
        Ok((id, cookie)) if s.shared_dashboard && id == "__dashboard__" => {
            redirect_to("/", &[cookie, oidc.clear_flow_cookie()])
        }
        Ok((id, cookie)) if pending_valid(&s, &id) => redirect_to(
            &format!("/authorize/resume?consent_id={id}"),
            &[cookie, oidc.clear_flow_cookie()],
        ),
        _ => error(StatusCode::UNAUTHORIZED, "identity_login_denied"),
    }
}
async fn resume_consent(
    State(s): State<AuthorizationServer>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    let Some(p) = query_params(q) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let id = getp(&p, "consent_id");
    if !exactly(&p, &["consent_id"]) || !pending_valid(&s, id) {
        return error(StatusCode::BAD_REQUEST, "invalid_consent");
    }
    consent_page(&s, id, &h)
}
fn same_origin(s: &AuthorizationServer, h: &HeaderMap) -> bool {
    let mut origins = h.get_all(header::ORIGIN).iter();
    origins.next().and_then(|h| h.to_str().ok()) == Some(s.issuer.as_str())
        && origins.next().is_none()
}
async fn signout(State(s): State<AuthorizationServer>, h: HeaderMap, body: Bytes) -> Response {
    let Some(oidc) = &s.oidc else {
        return error(StatusCode::NOT_FOUND, "OIDC not configured");
    };
    if !same_origin(&s, &h) {
        return error(StatusCode::FORBIDDEN, "invalid_origin");
    }
    let Some(p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !exactly(&p, &["csrf", "consent_id"]) {
        return error(StatusCode::FORBIDDEN, "invalid_session");
    }
    let csrf = getp(&p, "csrf");
    let mut cookies = vec![oidc.clear_session_cookie()];
    if s.tenant_mode {
        let Some(auth) = s.browser_auth(&h) else {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        };
        if !bool::from(digest(csrf).ct_eq(&digest(auth.principal.csrf()))) {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        let logged_out = if auth.principal.is_local() {
            s.auth_db()
                .and_then(|db| {
                    db.lock()
                        .ok()?
                        .with_accounts(|store| {
                            store.logout(&auth.raw, csrf, Utc::now().timestamp())
                        })
                        .ok()
                })
                .unwrap_or(false)
        } else {
            oidc.logout(&h, csrf)
        };
        if !logged_out {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        cookies.push(crate::account_http::clear_local_cookie());
    } else if !oidc.logout(&h, csrf) {
        return error(StatusCode::FORBIDDEN, "invalid_session");
    }
    let id = getp(&p, "consent_id");
    if !s.tenant_mode && pending_valid(&s, id) {
        redirect_to(&format!("/authorize/resume?consent_id={id}"), &cookies)
    } else {
        let mut r = secure(StatusCode::NO_CONTENT.into_response());
        for cookie in cookies {
            r.headers_mut()
                .append(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
        }
        r
    }
}
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
        .replace('{', "&#123;")
        .replace('}', "&#125;")
}
fn consent_page(s: &AuthorizationServer, id: &str, headers: &HeaderMap) -> Response {
    let (client, redirect, tenant_csrf) = {
        let mut i = s.inner.lock().unwrap();
        let auth = if s.tenant_mode {
            s.browser_auth_locked(&i, headers)
        } else {
            None
        };
        let Some(p) = i
            .pending
            .get_mut(&digest(id))
            .filter(|p| p.deadline > Instant::now())
        else {
            return error(StatusCode::BAD_REQUEST, "invalid_consent");
        };
        let tenant_csrf = if let Some(auth) = auth {
            if p.tenant_consent
                .as_ref()
                .is_some_and(|prior| prior != &auth.binding)
            {
                return error(StatusCode::FORBIDDEN, "invalid_consent_session");
            }
            p.tenant_consent = Some(auth.binding);
            Some(auth.principal.csrf().to_owned())
        } else {
            if s.tenant_mode && p.tenant_consent.is_some() {
                return error(StatusCode::FORBIDDEN, "invalid_consent_session");
            }
            None
        };
        (
            format!("{} (unverified name; ID: {})", p.client_name, p.client_id),
            p.redirect.clone(),
            tenant_csrf,
        )
    };
    let mut html = include_str!("../web/consent.html").to_owned();
    for (key, value) in [
        ("CLIENT", client.as_str()),
        ("RESOURCE", s.resource.as_str()),
        ("REDIRECT", redirect.as_str()),
        ("SCOPE", SCOPE),
        ("ID", id),
    ] {
        html = html.replace(&format!("{{{{{key}}}}}"), &html_escape(value));
    }
    let controls = if let Some(oidc) = &s.oidc {
        let csrf = if s.tenant_mode {
            tenant_csrf
        } else {
            oidc.csrf(headers)
        };
        if let Some(csrf) = csrf {
            format!(
                r#"<div class="notice">Verified owner account. Review the exact requested permissions.</div><form method="post" action="/authorize/browser-decision"><input type="hidden" name="consent_id" value="{id}"><input type="hidden" name="csrf" value="{csrf}"><label for="grant-days">Authorization duration (days, 1–90)</label><input id="grant-days" name="grant_days" type="number" min="1" max="90" step="1" value="30" required><div class="actions"><button name="decision" value="deny" formnovalidate class="secondary">Deny</button><button name="decision" value="allow" class="primary">Authorize</button></div></form><form method="post" action="/signin/logout"><input type="hidden" name="consent_id" value="{id}"><input type="hidden" name="csrf" value="{csrf}"><button class="secondary" type="submit">Sign out</button></form>"#,
                id = html_escape(id),
                csrf = html_escape(&csrf)
            )
        } else {
            let label = if oidc.is_mock() {
                "Sign in with test identity provider"
            } else {
                "Sign in with Google"
            };
            let email_link = if s.tenant_mode {
                format!(
                    r#"<p><a class="secondary sign-in" href="/account/login?consent_id={}">Sign in with email</a></p>"#,
                    html_escape(id)
                )
            } else {
                String::new()
            };
            format!(
                r#"<div class="notice">Sign in to verify the owner account before approving access.</div><p><a class="primary sign-in" href="/signin/start?consent_id={}">{label}</a></p>{email_link}"#,
                html_escape(id)
            )
        }
    } else {
        format!(
            r#"<div class="notice">This is an isolated local test. Use only the generated test owner credential. Google or email login is not enabled.</div><form method="post" action="/authorize/browser-decision"><input type="hidden" name="consent_id" value="{}"><label for="credential">Local test owner credential</label><input id="credential" name="credential" type="password" autocomplete="off" required><label for="grant-days">Authorization duration (days, 1–90)</label><input id="grant-days" name="grant_days" type="number" min="1" max="90" step="1" value="30" required><div class="actions"><button name="decision" value="deny" formnovalidate class="secondary">Deny</button><button name="decision" value="allow" class="primary">Authorize</button></div></form>"#,
            html_escape(id)
        )
    };
    html = html.replace("{{CONTROLS}}", &controls);
    let destination = Url::parse(&redirect)
        .expect("validated URL")
        .origin()
        .ascii_serialization();
    let csp = format!(
        "default-src 'none'; style-src 'self'; form-action 'self' {destination}; frame-ancestors 'none'; base-uri 'none'"
    );
    let mut r = secure(
        (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            html,
        )
            .into_response(),
    );
    r.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp).expect("validated origin"),
    );
    // A no-referrer policy makes browser navigation POSTs send Origin: null.
    // Keep the real same-origin header for the consent and logout forms while
    // withholding the full authorization URL from external destinations.
    r.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    r
}
async fn consent_css() -> Response {
    secure(
        (
            [
                (header::CONTENT_TYPE, "text/css; charset=utf-8"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            include_str!("../web/consent.css"),
        )
            .into_response(),
    )
}
async fn browser_decide(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    if !same_origin(&s, &h) {
        return error(StatusCode::FORBIDDEN, "invalid_origin");
    }
    let Some(p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !matches!(getp(&p, "decision"), "allow" | "deny") {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let allow = getp(&p, "decision") == "allow";
    let tenant = if s.tenant_mode {
        if !exactly(&p, &["consent_id", "csrf", "decision", "grant_days"]) {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        let Some(auth) = s.browser_auth(&h) else {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        };
        if !bool::from(digest(getp(&p, "csrf")).ct_eq(&digest(auth.principal.csrf()))) {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        Some((auth.binding, h.clone()))
    } else if let Some(oidc) = &s.oidc {
        if !exactly(&p, &["consent_id", "csrf", "decision", "grant_days"])
            || !oidc.valid_csrf(&h, getp(&p, "csrf"))
        {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        None
    } else {
        if !exactly(&p, &["consent_id", "credential", "decision", "grant_days"]) {
            return error(StatusCode::BAD_REQUEST, "invalid_request");
        }
        let presented = digest(&format!("Bearer {}", getp(&p, "credential")));
        if !s
            .owner_hash
            .as_ref()
            .is_some_and(|hash| bool::from(presented.ct_eq(hash)))
        {
            return error(StatusCode::UNAUTHORIZED, "owner_required");
        }
        None
    };
    let grant_days = if allow {
        let Some(days) = parse_grant_days(p.get("grant_days").map(String::as_str)) else {
            return error(StatusCode::BAD_REQUEST, "invalid_grant_days");
        };
        Some(days)
    } else {
        None
    };
    decide_inner(
        s,
        Consent {
            consent_id: getp(&p, "consent_id").into(),
            allow,
            grant_days,
        },
        tenant,
    )
    .await
}
#[derive(Deserialize)]
struct Consent {
    consent_id: String,
    allow: bool,
    #[serde(default)]
    grant_days: Option<u32>,
}
async fn decide(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<Consent>,
) -> Response {
    if s.oidc.is_some() || !s.owner_hash.as_ref().is_some_and(|hash| auth(&h, hash)) {
        return error(StatusCode::UNAUTHORIZED, "owner_required");
    }
    decide_inner(s, p, None).await
}
async fn decide_inner(
    s: AuthorizationServer,
    p: Consent,
    tenant: Option<(TenantConsentBinding, HeaderMap)>,
) -> Response {
    let grant_days = match p.grant_days {
        None => DEFAULT_FAMILY_DAYS,
        Some(days) if (MIN_FAMILY_DAYS..=MAX_FAMILY_DAYS).contains(&days) => days,
        Some(_) => return error(StatusCode::BAD_REQUEST, "invalid_grant_days"),
    };
    let pending = {
        let mut i = s.inner.lock().unwrap();
        if s.tenant_mode {
            let Some((expected, headers)) = tenant.as_ref() else {
                return error(StatusCode::FORBIDDEN, "invalid_session");
            };
            if s.browser_auth_locked_for_decision(&i, headers, expected)
                .is_none()
                || !i
                    .pending
                    .get(&digest(&p.consent_id))
                    .is_some_and(|p| p.tenant_consent.as_ref() == Some(expected))
            {
                return error(StatusCode::FORBIDDEN, "invalid_session");
            }
        } else if tenant.is_some() {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        if s.tenant_mode {
            // Keep the scoped consent record until the final locked decision.
            // A same-account client revocation can cancel this record during
            // asynchronous client metadata validation.
            i.pending.get(&digest(&p.consent_id)).cloned()
        } else {
            i.pending.remove(&digest(&p.consent_id))
        }
    };
    let Some(pending) = pending.filter(|p| p.deadline > Instant::now()) else {
        return error(StatusCode::BAD_REQUEST, "invalid_consent");
    };
    if let Err(r) = ensure_cimd_client(&s, &pending.client_id).await {
        return r;
    }
    let Ok(req) = Request::builder()
        .uri(format!("/authorize?{}", pending.query))
        .body(Body::empty())
    else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Ok(request) = OAuthRequest::from_request(req, &()).await else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let mut i = s.inner.lock().unwrap();
    let owner = if let Some((expected, headers)) = tenant {
        let Some(current) = s.browser_auth_locked_for_decision(&i, &headers, &expected) else {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        };
        if !i.pending.get(&digest(&p.consent_id)).is_some_and(|record| {
            record.tenant_consent.as_ref() == Some(&expected) && record.deadline > Instant::now()
        }) {
            return error(StatusCode::BAD_REQUEST, "invalid_consent");
        }
        i.pending.remove(&digest(&p.consent_id));
        let Some(db) = i.tokens.db.as_ref() else {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization_storage_unavailable",
            );
        };
        let mut db = match db.lock() {
            Ok(db) => db,
            Err(_) => {
                return error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_storage_unavailable",
                );
            }
        };
        match db.ensure_oauth_subject(current) {
            Ok(subject) => subject,
            Err(_) => {
                return error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_storage_unavailable",
                );
            }
        }
    } else {
        if s.tenant_mode {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        s.owner_subject.clone()
    };
    let Inner {
        registrar, codes, ..
    } = &mut *i;
    codes.next_days = Some(grant_days);
    let solicitor = FnSolicitor(move |_: &mut OAuthRequest, _: Solicitation<'_>| {
        if p.allow {
            OwnerConsent::Authorized(owner.clone())
        } else {
            OwnerConsent::Denied
        }
    });
    let endpoint = Extended::extend_with(
        Generic {
            registrar: &*registrar,
            authorizer: codes,
            issuer: Vacant,
            solicitor,
            scopes: Vacant,
            response: Vacant,
        },
        addons(),
    );
    let outcome = AuthorizationFlow::prepare(endpoint).and_then(|mut flow| flow.execute(request));
    i.codes.next_days = None;
    match outcome {
        Ok(r) => {
            let mut response = r.into_response();
            if let Some(location) = response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| Url::parse(v).ok())
            {
                let mut location = location;
                location.query_pairs_mut().append_pair("iss", &s.issuer);
                if let Ok(value) = HeaderValue::from_str(location.as_str()) {
                    response.headers_mut().insert(header::LOCATION, value);
                }
            }
            secure(response)
        }
        Err(_) => error(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}
// Compatibility for the observed Google Antigravity public OAuth refresh
// request format. These are exact, explicitly configured DCR callbacks, not
// self-reported client names or generic domain/origin matches.
fn antigravity_callback(s: &AuthorizationServer, redirect: &str) -> bool {
    matches!(
        redirect,
        "https://antigravity.google/oauth-callback"
            | "https://antigravity.google.com/oauth/callback"
    ) && s.https_redirects.iter().any(|allowed| allowed == redirect)
}

fn compatible_public_refresh_client(s: &AuthorizationServer, client: &RegisteredClient) -> bool {
    s.dcr
        && client.application_type == "web"
        && !client.id.is_empty()
        && client.id.len() <= 128
        && urlsafe(&client.id)
        && client.redirects.iter().any(|r| antigravity_callback(s, r))
}

// Public DCR clients have no secret. Some OAuth libraries nevertheless send
// client_id as HTTP Basic with an empty password. Interpret that exact syntax
// only as an identifier, never as confidential client authentication.
fn public_refresh_basic(h: &HeaderMap) -> Option<String> {
    let mut values = h.get_all(header::AUTHORIZATION).iter();
    let raw = values.next()?.to_str().ok()?;
    if values.next().is_some() || raw.len() > 192 {
        return None;
    }
    let (scheme, encoded) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") || encoded.is_empty() || encoded.len() > 176 {
        return None;
    }
    let decoded = STANDARD.decode(encoded).ok()?;
    if STANDARD.encode(&decoded) != encoded {
        return None;
    }
    let (id, password) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
    (!id.is_empty() && id.len() <= 128 && urlsafe(id) && password.is_empty()).then(|| id.to_owned())
}

fn compatible_refresh_grant(
    s: &AuthorizationServer,
    client: &RegisteredClient,
    stored: &Stored,
) -> bool {
    let grant = &stored.grant;
    grant.client_id == client.id
        && grant.scope.to_string() == SCOPE
        && grant.until > Utc::now()
        && client
            .redirects
            .iter()
            .any(|r| r == grant.redirect_uri.as_str())
        && antigravity_callback(s, grant.redirect_uri.as_str())
}

async fn token(State(s): State<AuthorizationServer>, h: HeaderMap, body: Bytes) -> Response {
    let Some(mut p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let is_refresh = getp(&p, "grant_type") == "refresh_token";
    let compatibility = !p.contains_key("resource") || h.contains_key(header::AUTHORIZATION);
    // An explicit empty/mismatched resource is never implicit. Duplicate
    // fields are already rejected by form()/parameters().
    if (p.contains_key("resource") && getp(&p, "resource") != s.resource)
        || (compatibility && !is_refresh)
    {
        return error(StatusCode::BAD_REQUEST, "invalid_client_or_resource");
    }
    if compatibility {
        if h.contains_key(header::AUTHORIZATION) {
            let Some(id) = public_refresh_basic(&h) else {
                return error(StatusCode::BAD_REQUEST, "invalid_client_or_resource");
            };
            if p.contains_key("client_id") && getp(&p, "client_id") != id {
                return error(StatusCode::BAD_REQUEST, "invalid_client_or_resource");
            }
            p.insert("client_id".into(), id);
        }
        // This issuer has exactly one fixed resource. Inference is restricted
        // further below to a live/spent grant bound to an exact allowed callback.
        p.entry("resource".into())
            .or_insert_with(|| s.resource.clone());
    } else if let Err(r) = ensure_cimd_client(&s, getp(&p, "client_id")).await {
        return r;
    }
    let Some(client) = s
        .inner
        .lock()
        .unwrap()
        .clients
        .get(getp(&p, "client_id"))
        .cloned()
    else {
        return error(
            StatusCode::BAD_REQUEST,
            if compatibility {
                "invalid_client_or_resource"
            } else {
                "invalid_client"
            },
        );
    };
    if compatibility && !compatible_public_refresh_client(&s, &client) {
        return error(StatusCode::BAD_REQUEST, "invalid_client_or_resource");
    }
    let grant_type = getp(&p, "grant_type");
    if is_refresh {
        if !exactly(
            &p,
            &[
                "grant_type",
                "client_id",
                "resource",
                "refresh_token",
                "scope",
            ],
        ) || getp(&p, "refresh_token").is_empty()
            || (p.contains_key("scope") && getp(&p, "scope") != SCOPE)
        {
            return error(StatusCode::BAD_REQUEST, "invalid_request");
        }
    } else if grant_type != "authorization_code"
        || !exactly(
            &p,
            &[
                "grant_type",
                "client_id",
                "resource",
                "code",
                "redirect_uri",
                "code_verifier",
            ],
        )
        || !client
            .redirects
            .iter()
            .any(|r| r == getp(&p, "redirect_uri"))
        || !pkce_verifier(getp(&p, "code_verifier"))
        || getp(&p, "code").is_empty()
    {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    // Pass a single normalized public client ID/resource to Oxide Auth only
    // for the compatible refresh shape; the standard flow is byte-for-byte
    // unchanged. Never forward the Basic header as client authentication.
    let body = if compatibility {
        let mut encoded = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in &p {
            encoded.append_pair(name, value);
        }
        Bytes::from(encoded.finish())
    } else {
        body
    };
    let req = Request::builder()
        .method("POST")
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let Ok(request) = OAuthRequest::from_request(req, &()).await else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let mut i = s.inner.lock().unwrap();
    let Inner {
        registrar,
        codes,
        tokens,
        ..
    } = &mut *i;
    if !tokens.healthy {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        );
    }
    let result = if is_refresh {
        if compatibility {
            let hash = digest(getp(&p, "refresh_token"));
            // A live refresh or tracked spent refresh must already be bound to
            // this exact registered client, owner grant, scope and approved
            // callback. A spent match proceeds to existing replay revocation.
            if tokens
                .refresh
                .get(&hash)
                .or_else(|| tokens.spent.get(&hash))
                .is_none_or(|stored| !compatible_refresh_grant(&s, &client, stored))
            {
                return error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
        }
        match tokens.replay(getp(&p, "refresh_token"), &client.id) {
            Ok(true) => return error(StatusCode::BAD_REQUEST, "invalid_grant"),
            Ok(false) => {}
            Err(()) => {
                return error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_storage_unavailable",
                );
            }
        }
        // Public clients are not confidentially authenticated by the library.
        // Enforce the request's client identifier before the library flow,
        // rather than relying on the recovered grant to identify the requester.
        if tokens
            .refresh
            .get(&digest(getp(&p, "refresh_token")))
            .is_none_or(|v| v.grant.client_id != client.id || v.grant.until <= Utc::now())
        {
            return error(StatusCode::BAD_REQUEST, "invalid_grant");
        }
        let ep = Generic {
            registrar: &*registrar,
            authorizer: Vacant,
            issuer: &mut *tokens,
            solicitor: Vacant,
            scopes: Vacant,
            response: Vacant,
        };
        match RefreshFlow::prepare(ep).and_then(|mut flow| flow.execute(request)) {
            Ok(r) => secure(r.into_response()),
            Err(_) => error(StatusCode::BAD_REQUEST, "invalid_grant"),
        }
    } else {
        let code_hash = digest(getp(&p, "code"));
        if codes.entries.get(&code_hash).is_none_or(|g| {
            g.client_id != client.id
                || g.redirect_uri.as_str() != getp(&p, "redirect_uri")
                || g.until <= Utc::now()
        }) {
            return error(StatusCode::BAD_REQUEST, "invalid_grant");
        }
        tokens.next_family_days = Some(
            codes
                .days
                .get(&code_hash)
                .copied()
                .unwrap_or(DEFAULT_FAMILY_DAYS),
        );
        let ep = Extended::extend_with(
            Generic {
                registrar: &*registrar,
                authorizer: codes,
                issuer: &mut *tokens,
                solicitor: Vacant,
                scopes: Vacant,
                response: Vacant,
            },
            addons(),
        );
        let outcome = AccessTokenFlow::prepare(ep).and_then(|mut flow| flow.execute(request));
        tokens.next_family_days = None;
        match outcome {
            Ok(r) => secure(r.into_response()),
            Err(_) => error(StatusCode::BAD_REQUEST, "invalid_grant"),
        }
    };
    if !tokens.healthy {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        )
    } else {
        result
    }
}
async fn introspect(State(s): State<AuthorizationServer>, h: HeaderMap, body: Bytes) -> Response {
    if !auth(&h, &s.introspection_auth_hash) {
        return error(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    let Some(p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !exactly(&p, &["token", "token_type_hint"]) {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let i = s.inner.lock().unwrap();
    if !i.tokens.healthy {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        );
    }
    match i.tokens.recover_token(getp(&p, "token")) {
        Ok(Some(g)) => {
            let mut value = json!({"active":true,"iss":s.issuer,"aud":s.resource,"sub":g.owner_id,"client_id":g.client_id,"scope":g.scope.to_string(),"exp":g.until.timestamp(),"token_type":"Bearer"});
            if s.tenant_mode {
                let Some(db) = i.tokens.db.as_ref() else {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authorization_storage_unavailable",
                    );
                };
                let Ok(db) = db.lock() else {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authorization_storage_unavailable",
                    );
                };
                match db.resolve_oauth_subject(&g.owner_id) {
                    Ok(Some(account)) => value["account_id"] = json!(account.db()),
                    Ok(None) => return response(StatusCode::OK, json!({"active":false})),
                    Err(_) => {
                        return error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "authorization_storage_unavailable",
                        );
                    }
                }
            }
            response(StatusCode::OK, value)
        }
        _ => response(StatusCode::OK, json!({"active":false})),
    }
}
async fn revoke(State(s): State<AuthorizationServer>, h: HeaderMap, body: Bytes) -> Response {
    let Some(p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if h.contains_key(header::AUTHORIZATION)
        || !exactly(&p, &["client_id", "token", "token_type_hint"])
        || getp(&p, "token").is_empty()
    {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let mut i = s.inner.lock().unwrap();
    if !i.clients.contains_key(getp(&p, "client_id")) {
        return error(StatusCode::BAD_REQUEST, "invalid_client");
    }
    if i.tokens
        .revoke(getp(&p, "token"), getp(&p, "client_id"))
        .is_err()
    {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        );
    }
    secure(StatusCode::OK.into_response())
}

// Test-only real in-memory issuer state for relay authorization regression
// fixtures. Mint through the actual token store; no environment mutation,
// grant bypass, HTTP listener, or production constructor is exposed.
#[cfg(test)]
pub(crate) fn test_pairing_issuer(client_ids: &[&str]) -> AuthorizationServer {
    let owner_subject = "fixture-owner".to_owned();
    let redirect = "http://127.0.0.1:9999/cb";
    let mut registrar = ClientMap::new();
    let mut clients = HashMap::new();
    let mut tokens = TokenStore::default();
    for &id in client_ids {
        let record = RegisteredClient {
            id: id.into(),
            name: id.into(),
            redirects: vec![redirect.into()],
            application_type: "native".into(),
            issued: Utc::now().timestamp(),
        };
        registrar.register_client(registered(&record, &[], None).unwrap());
        assert!(clients.insert(record.id.clone(), record).is_none());
        tokens
            .issue(Grant {
                owner_id: owner_subject.clone(),
                client_id: id.into(),
                scope: SCOPE.parse().unwrap(),
                redirect_uri: redirect.parse().unwrap(),
                until: Utc::now() + Duration::minutes(5),
                extensions: Default::default(),
            })
            .unwrap();
    }
    let issuer = AuthorizationServer {
        inner: Arc::new(Mutex::new(Inner {
            codes: Default::default(),
            tokens,
            pending: Default::default(),
            registrar,
            clients,
        })),
        issuer: "http://127.0.0.1:9999".into(),
        resource: "http://127.0.0.1:9999/mcp".into(),
        dcr: false,
        https_redirects: vec![],
        cimd: None,
        owner_subject,
        owner_hash: None,
        introspection_auth_hash: digest(&secret()),
        oidc: None,
        shared_dashboard: false,
        tenant_mode: false,
        account_http: None,
    };
    let eligible = issuer.pairing_clients_fixture().unwrap();
    assert_eq!(eligible.len(), client_ids.len());
    for id in client_ids {
        assert!(eligible.iter().any(|c| c.client_id == *id));
    }
    issuer
}

#[cfg(test)]
mod tests {
    use super::*;
    fn grant() -> Grant {
        Grant {
            owner_id: "fixture".into(),
            client_id: "fixture-client".into(),
            scope: SCOPE.parse().unwrap(),
            redirect_uri: "http://127.0.0.1:9999/cb".parse().unwrap(),
            until: Utc::now() + Duration::minutes(5),
            extensions: Default::default(),
        }
    }
    #[test]
    fn public_basic_is_only_one_exact_empty_password_identifier() {
        let mut h = HeaderMap::new();
        assert!(public_refresh_basic(&h).is_none());
        let value = format!("Basic {}", STANDARD.encode("public-client:"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&value).unwrap(),
        );
        assert_eq!(public_refresh_basic(&h).as_deref(), Some("public-client"));
        h.append(
            header::AUTHORIZATION,
            HeaderValue::from_str(&value).unwrap(),
        );
        assert!(public_refresh_basic(&h).is_none());
        for raw in [
            "public-client:password",
            "public-client",
            ":",
            "http://foreign.invalid/id:",
            "client space:",
            "a::",
        ] {
            let v = format!("Basic {}", STANDARD.encode(raw));
            h.insert(header::AUTHORIZATION, HeaderValue::from_str(&v).unwrap());
            assert!(public_refresh_basic(&h).is_none(), "{raw}");
        }
        for raw in [
            "Bearer abc",
            "Basic !!!!",
            "Basic  YTo=",
            "Basic YTo",
            "Basic YTo==",
        ] {
            h.insert(header::AUTHORIZATION, HeaderValue::from_static(raw));
            assert!(public_refresh_basic(&h).is_none(), "{raw}");
        }
    }
    #[test]
    fn expired_code_cannot_be_redeemed() {
        let mut codes = CodeStore::default();
        let code = codes.authorize(grant()).unwrap();
        codes.entries.get_mut(&digest(&code)).unwrap().until = Utc::now() - Duration::seconds(1);
        assert!(codes.extract(&code).unwrap().is_none());
        assert!(codes.extract(&code).unwrap().is_none());
    }
    #[test]
    fn expired_access_and_absolute_refresh_deadline() {
        let mut tokens = TokenStore::default();
        let pair = tokens.issue(grant()).unwrap();
        let refresh = pair.refresh.unwrap();
        tokens
            .access
            .get_mut(&digest(&pair.token))
            .unwrap()
            .grant
            .until = Utc::now() - Duration::seconds(1);
        assert!(tokens.recover_token(&pair.token).unwrap().is_none());
        assert!(tokens.recover_refresh(&refresh).unwrap().is_some());
        tokens
            .refresh
            .get_mut(&digest(&refresh))
            .unwrap()
            .grant
            .until = Utc::now() - Duration::seconds(1);
        assert!(tokens.recover_refresh(&refresh).unwrap().is_none());
        assert!(tokens.refresh(&refresh, grant()).is_err());
    }
    #[test]
    fn extension_preserves_access_expiry_and_spent_replay_defense() {
        let mut tokens = TokenStore::default();
        let first = tokens.issue(grant()).unwrap();
        let first_refresh = first.refresh.unwrap();
        let second = tokens.refresh(&first_refresh, grant()).unwrap();
        let live = second.refresh.unwrap();
        let hash = digest(&live);
        let prior = tokens.refresh.get(&hash).unwrap().grant.until.timestamp();
        let access_expiry = tokens.recover_token(&second.token).unwrap().unwrap().until;
        let unrelated = tokens.issue(grant()).unwrap().refresh.unwrap();
        let other_expiry = tokens.recover_refresh(&unrelated).unwrap().unwrap().until;
        assert_eq!(tokens.extend_refresh_family(hash, prior, 8).unwrap(), None);
        let new = tokens
            .extend_refresh_family(hash, prior, 7)
            .unwrap()
            .unwrap();
        assert_eq!(new, prior + 7 * 86400);
        assert_eq!(
            tokens
                .spent
                .get(&digest(&first_refresh))
                .unwrap()
                .grant
                .until
                .timestamp(),
            new
        );
        assert_eq!(
            tokens.recover_token(&second.token).unwrap().unwrap().until,
            access_expiry
        );
        assert_eq!(
            tokens.recover_refresh(&unrelated).unwrap().unwrap().until,
            other_expiry
        );
        assert_eq!(tokens.extend_refresh_family(hash, prior, 7).unwrap(), None);
        assert!(tokens.replay(&first_refresh, "fixture-client").unwrap());
        assert!(tokens.recover_refresh(&live).unwrap().is_none());
        assert_eq!(tokens.extend_refresh_family(hash, new, 30).unwrap(), None);
        let other = digest(&unrelated);
        tokens.refresh.get_mut(&other).unwrap().grant.until = Utc::now() - Duration::seconds(1);
        let expired = tokens.refresh.get(&other).unwrap().grant.until.timestamp();
        assert_eq!(
            tokens.extend_refresh_family(other, expired, 7).unwrap(),
            None
        );
    }
    #[test]
    fn custom_grant_days_bounded_and_applied() {
        assert_eq!(parse_grant_days(None), Some(30));
        assert_eq!(parse_grant_days(Some("1")), Some(1));
        assert_eq!(parse_grant_days(Some("30")), Some(30));
        assert_eq!(parse_grant_days(Some("90")), Some(90));
        assert_eq!(parse_grant_days(Some(" 45 ")), Some(45));
        assert_eq!(parse_grant_days(Some("")), None);
        assert_eq!(parse_grant_days(Some("0")), None);
        assert_eq!(parse_grant_days(Some("91")), None);
        assert_eq!(parse_grant_days(Some("-5")), None);
        assert_eq!(parse_grant_days(Some("abc")), None);

        let mut tokens = TokenStore::default();
        let before = Utc::now();
        let default_pair = tokens.issue(grant()).unwrap();
        let default_until = tokens
            .recover_refresh(default_pair.refresh.as_deref().unwrap())
            .unwrap()
            .unwrap()
            .until;
        assert!(default_until >= before + Duration::days(29));
        assert!(default_until <= Utc::now() + Duration::days(31));

        tokens.next_family_days = Some(90);
        let max_pair = tokens.issue(grant()).unwrap();
        let max_until = tokens
            .recover_refresh(max_pair.refresh.as_deref().unwrap())
            .unwrap()
            .unwrap()
            .until;
        assert!(max_until >= before + Duration::days(89));
        assert!(max_until <= Utc::now() + Duration::days(91));

        tokens.next_family_days = Some(1);
        let min_pair = tokens.issue(grant()).unwrap();
        let min_until = tokens
            .recover_refresh(min_pair.refresh.as_deref().unwrap())
            .unwrap()
            .unwrap()
            .until;
        assert!(min_until >= before + Duration::hours(23));
        assert!(min_until <= Utc::now() + Duration::hours(25));
    }
}
