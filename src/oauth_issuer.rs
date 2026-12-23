//! Isolated single-owner authorization server preview. Oxide Auth implements
//! the OAuth grant state machines and PKCE; storage and explicit consent are
//! bounded, in-memory and deliberately reset on restart. Never expose publicly.
use crate::wire::{digest, secret};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{FromRequest, RawQuery, State},
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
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
type Hash = [u8; 32];
const ACCESS_SECONDS: i64 = 300;
const FAMILY_HOURS: i64 = 24;

#[derive(Default)]
struct CodeStore {
    entries: HashMap<Hash, Grant>,
}
impl Authorizer for CodeStore {
    fn authorize(&mut self, mut grant: Grant) -> Result<String, ()> {
        self.entries.retain(|_, g| g.until > Utc::now());
        if self.entries.len() >= MAX {
            return Err(());
        }
        grant.until = Utc::now() + Duration::minutes(5);
        let code = secret();
        self.entries.insert(digest(&code), grant);
        Ok(code)
    }
    fn extract(&mut self, code: &str) -> Result<Option<Grant>, ()> {
        Ok(self
            .entries
            .remove(&digest(code))
            .filter(|g| g.until > Utc::now()))
    }
}
#[derive(Clone)]
struct Stored {
    grant: Grant,
    family: Uuid,
}
#[derive(Default)]
struct TokenStore {
    access: HashMap<Hash, Stored>,
    refresh: HashMap<Hash, Stored>,
    spent: HashMap<Hash, (Uuid, chrono::DateTime<Utc>)>,
}
impl TokenStore {
    fn prune(&mut self) {
        let now = Utc::now();
        self.access.retain(|_, v| v.grant.until > now);
        self.refresh.retain(|_, v| v.grant.until > now);
        self.spent.retain(|_, (_, expiry)| *expiry > now);
    }
    fn remove_family(&mut self, family: Uuid) {
        self.access.retain(|_, v| v.family != family);
        self.refresh.retain(|_, v| v.family != family);
        // Retain spent hashes until absolute expiry so replay cannot recreate a family.
    }
    fn replay(&mut self, token: &str) -> bool {
        self.prune();
        if let Some((family, _)) = self.spent.get(&digest(token)).copied() {
            self.remove_family(family);
            true
        } else {
            false
        }
    }
    fn revoke(&mut self, token: &str) {
        let h = digest(token);
        let family = self
            .access
            .get(&h)
            .or_else(|| self.refresh.get(&h))
            .map(|v| v.family)
            .or_else(|| self.spent.get(&h).map(|v| v.0));
        if let Some(family) = family {
            self.remove_family(family)
        }
    }
    fn mint(
        &mut self,
        mut grant: Grant,
        family: Uuid,
        expires: chrono::DateTime<Utc>,
    ) -> Result<IssuedToken, ()> {
        if self.access.len() + self.refresh.len() + self.spent.len() >= MAX || expires <= Utc::now()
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
        self.prune();
        self.mint(
            grant,
            Uuid::new_v4(),
            Utc::now() + Duration::hours(FAMILY_HOURS),
        )
    }
    fn refresh(&mut self, refresh: &str, grant: Grant) -> Result<RefreshedToken, ()> {
        self.prune();
        let h = digest(refresh);
        let old = self.refresh.remove(&h).ok_or(())?;
        // Rotate both tokens; old refresh reuse later revokes this entire family.
        self.remove_family(old.family);
        self.spent.insert(h, (old.family, old.grant.until));
        let next = self.mint(grant, old.family, old.grant.until)?;
        Ok(RefreshedToken {
            token: next.token,
            refresh: next.refresh,
            until: next.until,
            token_type: next.token_type,
        })
    }
    fn recover_token<'a>(&'a self, token: &'a str) -> Result<Option<Grant>, ()> {
        Ok(self
            .access
            .get(&digest(token))
            .filter(|v| v.grant.until > Utc::now())
            .map(|v| v.grant.clone()))
    }
    fn recover_refresh<'a>(&'a self, token: &'a str) -> Result<Option<Grant>, ()> {
        Ok(self
            .refresh
            .get(&digest(token))
            .filter(|v| v.grant.until > Utc::now())
            .map(|v| v.grant.clone()))
    }
}
struct Pending {
    query: String,
    deadline: Instant,
}
struct Inner {
    codes: CodeStore,
    tokens: TokenStore,
    pending: HashMap<Hash, Pending>,
    registrar: ClientMap,
}
#[derive(Clone)]
pub struct AuthorizationServer {
    inner: Arc<Mutex<Inner>>,
    issuer: String,
    resource: String,
    client_id: String,
    redirect: String,
    owner_subject: String,
    owner_hash: Hash,
    introspection_auth_hash: Hash,
}
fn literal_local(raw: &str, path: Option<&str>) -> Result<Url> {
    let url = Url::parse(raw)?;
    let host = url.host_str().unwrap_or("").trim_matches(['[', ']']);
    ensure!(
        url.scheme() == "http"
            && host.parse::<IpAddr>().is_ok_and(|i| i.is_loopback())
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "authorization preview requires literal loopback HTTP URLs"
    );
    if let Some(path) = path {
        ensure!(url.path() == path, "incorrect preview URL path");
    }
    Ok(url)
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
impl AuthorizationServer {
    pub fn from_env() -> Result<Self> {
        ensure!(
            std::env::var("AIC_AUTH_SERVER_LOCAL_PREVIEW").as_deref() == Ok("1"),
            "authorization server is local preview only"
        );
        let issuer = required("AIC_AUTH_ISSUER")?;
        literal_local(&issuer, Some("/"))?;
        ensure!(!issuer.ends_with('/'), "issuer must omit trailing slash");
        let resource = required("AIC_AUTH_RESOURCE")?;
        let u = literal_local(&resource, Some("/mcp"))?;
        ensure!(u.as_str() == resource, "resource must be canonical");
        let client_id = required("AIC_AUTH_CLIENT_ID")?;
        ensure!(urlsafe(&client_id), "invalid registered public client");
        let redirect = required("AIC_AUTH_REDIRECT")?;
        literal_local(&redirect, None)?;
        let owner_subject = required("AIC_AUTH_OWNER_SUBJECT")?;
        let owner = required("AIC_AUTH_TEST_OWNER_TOKEN")?;
        let id = required("AIC_AUTH_INTROSPECTION_ID")?;
        let key = required("AIC_AUTH_INTROSPECTION_SECRET")?;
        ensure!(
            urlsafe(&id) && urlsafe(&key) && key.len() >= 32 && owner.len() >= 43 && owner != key,
            "use separate high entropy preview credentials"
        );
        let mut registrar = ClientMap::new();
        registrar.register_client(Client::public(
            &client_id,
            ExactUrl::new(redirect.clone())?.into(),
            SCOPE.parse()?,
        ));
        let introspection_auth_hash =
            digest(&format!("Basic {}", STANDARD.encode(format!("{id}:{key}"))));
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                codes: Default::default(),
                tokens: Default::default(),
                pending: Default::default(),
                registrar,
            })),
            issuer,
            resource,
            client_id,
            redirect,
            owner_subject,
            owner_hash: digest(&format!("Bearer {owner}")),
            introspection_auth_hash,
        })
    }
    pub fn router(self) -> Router {
        Router::new()
            .route("/.well-known/oauth-authorization-server", get(metadata))
            .route("/authorize", get(prepare_consent))
            .route("/authorize/decision", post(decide))
            .route("/token", post(token))
            .route("/introspect", post(introspect))
            .route("/revoke", post(revoke))
            .layer(axum::extract::DefaultBodyLimit::max(16384))
            .with_state(self)
    }
    pub fn check_bind(&self, addr: std::net::SocketAddr) -> Result<()> {
        let expected = literal_local(&self.issuer, Some("/"))?;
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
fn response(status: StatusCode, value: Value) -> Response {
    secure((status, Json(value)).into_response())
}
fn secure(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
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
    response(
        StatusCode::OK,
        json!({"issuer":s.issuer,"authorization_endpoint":format!("{}/authorize",s.issuer),"token_endpoint":format!("{}/token",s.issuer),"introspection_endpoint":format!("{}/introspect",s.issuer),"revocation_endpoint":format!("{}/revoke",s.issuer),"response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none"],"scopes_supported":[SCOPE]}),
    )
}
async fn prepare_consent(
    State(s): State<AuthorizationServer>,
    RawQuery(query): RawQuery,
) -> Response {
    let Some(query) = query else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(p) = parameters(query.as_bytes()) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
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
        || getp(&p, "client_id") != s.client_id
        || getp(&p, "redirect_uri") != s.redirect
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
    let mut i = s.inner.lock().unwrap();
    i.pending.retain(|_, p| p.deadline > Instant::now());
    if i.pending.len() >= MAX {
        return error(StatusCode::TOO_MANY_REQUESTS, "capacity");
    }
    let id = secret();
    i.pending.insert(
        digest(&id),
        Pending {
            query,
            deadline: Instant::now() + StdDuration::from_secs(300),
        },
    );
    response(
        StatusCode::OK,
        json!({"consent_id":id,"client_id":s.client_id,"redirect_uri":s.redirect,"resource":s.resource,"scope":SCOPE,"requires_owner_consent":true,"preview":true}),
    )
}
#[derive(Deserialize)]
struct Consent {
    consent_id: String,
    allow: bool,
}
async fn decide(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<Consent>,
) -> Response {
    if !auth(&h, &s.owner_hash) {
        return error(StatusCode::UNAUTHORIZED, "owner_required");
    }
    let pending = {
        s.inner
            .lock()
            .unwrap()
            .pending
            .remove(&digest(&p.consent_id))
    };
    let Some(pending) = pending.filter(|p| p.deadline > Instant::now()) else {
        return error(StatusCode::BAD_REQUEST, "invalid_consent");
    };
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
    let Inner {
        registrar, codes, ..
    } = &mut *i;
    let owner = s.owner_subject.clone();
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
    match AuthorizationFlow::prepare(endpoint).and_then(|mut flow| flow.execute(request)) {
        Ok(r) => secure(r.into_response()),
        Err(_) => error(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}
async fn token(State(s): State<AuthorizationServer>, h: HeaderMap, body: Bytes) -> Response {
    let Some(p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if h.contains_key(header::AUTHORIZATION)
        || getp(&p, "client_id") != s.client_id
        || getp(&p, "resource") != s.resource
    {
        return error(StatusCode::BAD_REQUEST, "invalid_client_or_resource");
    }
    let grant_type = getp(&p, "grant_type");
    let is_refresh = grant_type == "refresh_token";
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
        || getp(&p, "redirect_uri") != s.redirect
        || !pkce_verifier(getp(&p, "code_verifier"))
        || getp(&p, "code").is_empty()
    {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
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
    if is_refresh {
        if tokens.replay(getp(&p, "refresh_token")) {
            return error(StatusCode::BAD_REQUEST, "invalid_grant");
        }
        let ep = Generic {
            registrar: &*registrar,
            authorizer: Vacant,
            issuer: tokens,
            solicitor: Vacant,
            scopes: Vacant,
            response: Vacant,
        };
        match RefreshFlow::prepare(ep).and_then(|mut flow| flow.execute(request)) {
            Ok(r) => secure(r.into_response()),
            Err(_) => error(StatusCode::BAD_REQUEST, "invalid_grant"),
        }
    } else {
        let ep = Extended::extend_with(
            Generic {
                registrar: &*registrar,
                authorizer: codes,
                issuer: tokens,
                solicitor: Vacant,
                scopes: Vacant,
                response: Vacant,
            },
            addons(),
        );
        match AccessTokenFlow::prepare(ep).and_then(|mut flow| flow.execute(request)) {
            Ok(r) => secure(r.into_response()),
            Err(_) => error(StatusCode::BAD_REQUEST, "invalid_grant"),
        }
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
    match i.tokens.recover_token(getp(&p, "token")) {
        Ok(Some(g)) => response(
            StatusCode::OK,
            json!({"active":true,"iss":s.issuer,"aud":s.resource,"sub":g.owner_id,"client_id":g.client_id,"scope":g.scope.to_string(),"exp":g.until.timestamp(),"token_type":"Bearer"}),
        ),
        _ => response(StatusCode::OK, json!({"active":false})),
    }
}
async fn revoke(State(s): State<AuthorizationServer>, h: HeaderMap, body: Bytes) -> Response {
    let Some(p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if h.contains_key(header::AUTHORIZATION)
        || getp(&p, "client_id") != s.client_id
        || !exactly(&p, &["client_id", "token", "token_type_hint"])
        || getp(&p, "token").is_empty()
    {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    s.inner.lock().unwrap().tokens.revoke(getp(&p, "token"));
    secure(StatusCode::OK.into_response())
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
}
