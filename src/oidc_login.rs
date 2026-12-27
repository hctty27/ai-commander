//! OIDC relying party for the isolated authorization preview. A provider ID
//! token is verified locally; provider credentials never become MCP tokens.
use crate::wire::{digest, secret};
use anyhow::{Context, Result, ensure};
use axum::http::{HeaderMap, header};
use openidconnect::{
    AccessTokenHash, AsyncHttpClient, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpRequest, HttpResponse, IssuerUrl, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreJwsSigningAlgorithm, CoreProviderMetadata},
};
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use url::Url;

const MAX: usize = 128;
const PERSISTENT_SESSION_SECONDS: i64 = 7 * 24 * 60 * 60;
const MEMORY_SESSION_SECONDS: u64 = 1800;
const FLOW_COOKIE: &str = "aic_oidc_flow";
const SESSION_COOKIE: &str = "aic_oidc_session";
type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;
type Hash = [u8; 32];

#[derive(Clone)]
struct GuardedHttp {
    http: reqwest::Client,
    mock_origin: Option<String>,
}
impl GuardedHttp {
    fn allowed(&self, u: &Url) -> bool {
        if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
            return false;
        }
        if let Some(origin) = &self.mock_origin {
            return u.origin().ascii_serialization() == *origin;
        }
        u.scheme() == "https"
            && u.port_or_known_default() == Some(443)
            && matches!(
                u.host_str(),
                Some("accounts.google.com" | "oauth2.googleapis.com" | "www.googleapis.com")
            )
    }
}
impl<'c> AsyncHttpClient<'c> for GuardedHttp {
    type Error = io::Error;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<HttpResponse, Self::Error>> + Send + 'c>>;
    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let url = Url::parse(&parts.uri.to_string()).map_err(io::Error::other)?;
            if !self.allowed(&url) {
                return Err(io::Error::other("OIDC endpoint not allowlisted"));
            }
            let mut r = self
                .http
                .request(parts.method, url)
                .headers(parts.headers)
                .body(body)
                .send()
                .await
                .map_err(|_| io::Error::other("OIDC transport failed"))?;
            let status = r.status();
            let headers = r.headers().clone();
            let mut data = Vec::new();
            loop {
                match r
                    .chunk()
                    .await
                    .map_err(|_| io::Error::other("OIDC transport failed"))?
                {
                    Some(chunk) if data.len() + chunk.len() <= 1024 * 1024 => {
                        data.extend_from_slice(&chunk)
                    }
                    Some(_) => return Err(io::Error::other("OIDC response too large")),
                    None => break,
                }
            }
            let mut out = openidconnect::http::Response::builder()
                .status(status)
                .body(data)
                .map_err(io::Error::other)?;
            *out.headers_mut() = headers;
            Ok(out)
        })
    }
}
struct LinkFlow {
    account: crate::account_auth::AccountId,
    session: Hash,
    proof: crate::account_auth::LoginProof,
}
struct LoginFlow {
    browser: Hash,
    consent: String,
    link: Option<LinkFlow>,
    nonce: Nonce,
    verifier: PkceCodeVerifier,
    deadline: Instant,
}
struct Session {
    csrf: String,
    deadline: Instant,
}
#[derive(Default)]
struct Inner {
    flows: HashMap<Hash, LoginFlow>,
    sessions: HashMap<Hash, Session>,
}
#[derive(Clone)]
pub struct OidcLogin {
    client: Client,
    transport: GuardedHttp,
    owner_subject: String,
    provider_issuer: String,
    client_id: String,
    inner: Arc<Mutex<Inner>>,
    mock: bool,
    secure_cookies: bool,
    session_db: Option<Arc<Mutex<crate::oauth_db::AuthDb>>>,
    session_binding: Hash,
    session_storage_failed: Arc<AtomicBool>,
}
fn getenv(name: &str) -> Result<String> {
    let v = std::env::var(name).with_context(|| format!("missing {name}"))?;
    ensure!(!v.is_empty() && v.len() < 4096, "invalid {name}");
    Ok(v)
}
fn cookie(h: &HeaderMap, name: &str) -> Option<String> {
    let mut found = None;
    for raw in h.get_all(header::COOKIE).iter() {
        for entry in raw.to_str().ok()?.split(';') {
            if let Some((k, v)) = entry.trim().split_once('=') {
                if k == name {
                    if found.is_some()
                        || v.len() != 43
                        || !v
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                    {
                        return None;
                    }
                    found = Some(v.to_string());
                }
            }
        }
    }
    found
}
fn new_cookie(name: &str, value: &str, path: &str, seconds: u32, secure: bool) -> String {
    format!(
        "{name}={value}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={seconds}{}",
        if secure { "; Secure" } else { "" }
    )
}

impl OidcLogin {
    pub(crate) async fn from_env(
        local_issuer: &str,
        session_db: Option<Arc<Mutex<crate::oauth_db::AuthDb>>>,
    ) -> Result<Option<Self>> {
        let issuer = match std::env::var("AIC_OIDC_ISSUER") {
            Ok(v) => v,
            Err(std::env::VarError::NotPresent) => {
                for key in [
                    "AIC_OIDC_CLIENT_ID",
                    "AIC_OIDC_CLIENT_SECRET",
                    "AIC_OIDC_OWNER_SUBJECT",
                    "AIC_OIDC_MOCK_LOOPBACK",
                ] {
                    ensure!(
                        std::env::var_os(key).is_none(),
                        "partial OIDC configuration"
                    )
                }
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        let mock = match std::env::var("AIC_OIDC_MOCK_LOOPBACK") {
            Ok(v) => {
                ensure!(v == "1", "invalid OIDC mock setting");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        let u = Url::parse(&issuer)?;
        ensure!(
            u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none(),
            "invalid OIDC issuer URL"
        );
        let mock_origin = if mock {
            let host = u.host_str().unwrap_or("").trim_matches(['[', ']']);
            ensure!(
                u.scheme() == "http" && host.parse::<IpAddr>().is_ok_and(|p| p.is_loopback()),
                "mock OIDC issuer must be literal loopback"
            );
            Some(u.origin().ascii_serialization())
        } else {
            // Only the original Google identity provider is currently approved in
            // this configuration. No arbitrary issuer or insecure HTTP fallback.
            ensure!(
                issuer == "https://accounts.google.com",
                "only Google OIDC or explicit isolated mock is implemented"
            );
            None
        };
        let client_id = getenv("AIC_OIDC_CLIENT_ID")?;
        let client_secret = getenv("AIC_OIDC_CLIENT_SECRET")?;
        let owner_subject = getenv("AIC_OIDC_OWNER_SUBJECT")?;
        let transport = GuardedHttp {
            mock_origin,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(8))
                .build()?,
        };
        let meta =
            CoreProviderMetadata::discover_async(IssuerUrl::new(issuer.clone())?, &transport)
                .await
                .map_err(|_| anyhow::anyhow!("OIDC discovery failed"))?;
        ensure!(
            meta.issuer().as_str() == issuer
                && transport.allowed(meta.authorization_endpoint().url())
                && meta
                    .token_endpoint()
                    .is_some_and(|u| transport.allowed(u.url())),
            "OIDC endpoint mismatch"
        );
        if !mock {
            ensure!(
                meta.authorization_endpoint().as_str()
                    == "https://accounts.google.com/o/oauth2/v2/auth"
                    && meta
                        .token_endpoint()
                        .is_some_and(|u| u.as_str() == "https://oauth2.googleapis.com/token"),
                "unexpected Google authorization endpoints"
            )
        }
        // Bind durable sessions to the complete configured OIDC identity and local issuer.
        // The client secret is never stored; the only persisted value is a binding digest.
        let session_binding = digest(&serde_json::to_string(&[
            local_issuer,
            &issuer,
            &client_id,
            &owner_subject,
            &client_secret,
            if mock { "mock" } else { "google" },
        ])?);
        let client = CoreClient::from_provider_metadata(
            meta,
            ClientId::new(client_id.clone()),
            Some(ClientSecret::new(client_secret)),
        )
        .set_redirect_uri(RedirectUrl::new(format!("{local_issuer}/signin/callback"))?);
        let client = if mock {
            client
        } else {
            client.set_auth_type(openidconnect::AuthType::RequestBody)
        };
        if let Some(db) = &session_db {
            let mut db = db
                .lock()
                .map_err(|_| anyhow::anyhow!("browser session storage unavailable"))?;
            if db.tenant_ready().is_some() {
                db.prune_tenant_browser_sessions(
                    &session_binding,
                    chrono::Utc::now().timestamp(),
                    MAX,
                )?;
            } else {
                db.prune_browser_sessions(&session_binding, chrono::Utc::now().timestamp(), MAX)?;
            }
        }
        Ok(Some(Self {
            client,
            transport,
            owner_subject,
            provider_issuer: issuer,
            client_id,
            inner: Default::default(),
            mock,
            secure_cookies: local_issuer.starts_with("https://"),
            session_db,
            session_binding,
            session_storage_failed: Default::default(),
        }))
    }
    fn flow_cookie(&self) -> &'static str {
        if self.secure_cookies {
            "__Secure-aic_oidc_flow"
        } else {
            FLOW_COOKIE
        }
    }
    fn session_cookie(&self) -> &'static str {
        if self.secure_cookies {
            "__Host-aic_oidc_session"
        } else {
            SESSION_COOKIE
        }
    }
    pub fn is_mock(&self) -> bool {
        self.mock
    }
    pub fn start(&self, consent: &str, h: &HeaderMap) -> Result<(String, String)> {
        self.start_inner(consent, h, None)
    }

    pub(crate) fn start_link(
        &self,
        h: &HeaderMap,
        raw_session: &str,
        proof: crate::account_auth::LoginProof,
    ) -> Result<(String, String)> {
        self.start_inner(
            "__account_link__",
            h,
            Some(LinkFlow {
                account: proof.account(),
                session: digest(raw_session),
                proof,
            }),
        )
    }

    fn start_inner(
        &self,
        consent: &str,
        h: &HeaderMap,
        link: Option<LinkFlow>,
    ) -> Result<(String, String)> {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = self
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(challenge)
            .url();
        let browser = secret();
        let mut i = self.inner.lock().unwrap();
        i.flows.retain(|_, f| f.deadline > Instant::now());
        if let Some(previous) = cookie(h, self.flow_cookie()) {
            let b = digest(&previous);
            i.flows.retain(|_, f| f.browser != b);
        }
        ensure!(i.flows.len() < MAX, "too many OIDC transactions");
        i.flows.insert(
            digest(state.secret()),
            LoginFlow {
                browser: digest(&browser),
                consent: consent.into(),
                link,
                nonce,
                verifier,
                deadline: Instant::now() + Duration::from_secs(300),
            },
        );
        Ok((
            url.to_string(),
            new_cookie(
                self.flow_cookie(),
                &browser,
                "/signin",
                300,
                self.secure_cookies,
            ),
        ))
    }
    pub async fn finish(&self, h: &HeaderMap, state: &str, code: &str) -> Result<(String, String)> {
        let browser = cookie(h, self.flow_cookie()).context("missing login cookie")?;
        let key = digest(state);
        let flow = {
            let mut i = self.inner.lock().unwrap();
            let f = i.flows.get(&key).context("unknown login transaction")?;
            ensure!(
                f.deadline > Instant::now() && bool::from(f.browser.ct_eq(&digest(&browser))),
                "login state mismatch"
            );
            i.flows.remove(&key).unwrap()
        };
        ensure!(!code.is_empty() && code.len() < 4096, "missing login code");
        let response = self
            .client
            .exchange_code(AuthorizationCode::new(code.into()))
            .map_err(|_| anyhow::anyhow!("OIDC token endpoint unavailable"))?
            .set_pkce_verifier(flow.verifier)
            .request_async(&self.transport)
            .await
            .map_err(|_| anyhow::anyhow!("OIDC code exchange failed"))?;
        let token = response.id_token().context("missing ID token")?;
        let verifier = self
            .client
            .id_token_verifier()
            .set_allowed_algs([CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256]);
        let claims = token
            .claims(&verifier, &flow.nonce)
            .map_err(|_| anyhow::anyhow!("ID token rejected"))?;
        ensure!(
            claims.audiences().len() == 1 && claims.audiences()[0].as_str() == self.client_id,
            "identity not authorized"
        );
        let now = chrono::Utc::now();
        ensure!(
            claims.issue_time() <= now + chrono::Duration::seconds(60)
                && claims.issue_time() >= now - chrono::Duration::minutes(10),
            "stale ID token"
        );
        if let Some(expected) = claims.access_token_hash() {
            let actual = AccessTokenHash::from_token(
                response.access_token(),
                token.signing_alg()?,
                token.signing_key(&verifier)?,
            )?;
            ensure!(actual == *expected, "access token hash mismatch")
        }
        let subject = claims.subject().as_str();
        let tenant_account = if let Some(db) = &self.session_db {
            let mut db = db
                .lock()
                .map_err(|_| anyhow::anyhow!("browser session storage unavailable"))?;
            if db.tenant_ready().is_some() {
                ensure!(
                    !self.session_storage_failed.load(Ordering::Acquire),
                    "browser session storage unavailable"
                );
                let (google, local) = crate::account_http::session_cookies(h)?;
                if let Some(link) = flow.link {
                    let local = local.context("missing linking browser credential")?;
                    ensure!(
                        google.is_none() && bool::from(link.session.ct_eq(&digest(&local))),
                        "linking browser session changed"
                    );
                    let principal = db
                        .account_browser_principal(&local, chrono::Utc::now().timestamp())?
                        .context("invalid linking browser session")?;
                    ensure!(
                        principal.account_id() == link.account
                            && link.proof.account() == link.account,
                        "linking account changed"
                    );
                    ensure!(
                        db.with_accounts(|store| store.verify_login_proof(&link.proof))?,
                        "linking credential changed"
                    );
                    ensure!(
                        db.link_oidc_account(&principal, &self.provider_issuer, subject)?,
                        "identity already linked or unavailable"
                    );
                    return Ok(("__account_link__".into(), self.clear_flow_cookie()));
                }
                // Never silently change an authenticated local email account
                // into a Google account in the same browser.
                if let Some(local) = local {
                    ensure!(
                        db.account_browser_principal(&local, chrono::Utc::now().timestamp())?
                            .is_none(),
                        "logout before switching account"
                    );
                }
                let account = db
                    .resolve_oidc_account(&self.provider_issuer, subject)?
                    .context("Google identity is not linked")?;
                if let Some(google) = google {
                    if let Some(principal) =
                        db.browser_principal(&google, chrono::Utc::now().timestamp())?
                    {
                        ensure!(
                            !principal.is_local() && principal.account_id() == account,
                            "logout before switching account"
                        );
                    }
                }
                Some(account)
            } else {
                ensure!(
                    flow.link.is_none() && subject == self.owner_subject,
                    "identity not authorized"
                );
                None
            }
        } else {
            ensure!(
                flow.link.is_none() && subject == self.owner_subject,
                "identity not authorized"
            );
            None
        };
        let session = secret();
        let csrf = secret();
        let max_age = if let Some(db) = &self.session_db {
            ensure!(
                !self.session_storage_failed.load(Ordering::Acquire),
                "browser session storage unavailable"
            );
            let now = chrono::Utc::now().timestamp();
            let old = cookie(h, self.session_cookie()).map(|old| digest(&old));
            let inserted = self.session_result(
                db.lock()
                    .map_err(|_| anyhow::anyhow!("browser session storage unavailable"))
                    .and_then(|mut db| {
                        if let Some(account) = tenant_account {
                            db.insert_tenant_browser_session(
                                account,
                                &digest(&session),
                                &self.session_binding,
                                &csrf,
                                old,
                                now,
                                now + PERSISTENT_SESSION_SECONDS,
                                MAX,
                            )
                        } else {
                            db.insert_browser_session(
                                &digest(&session),
                                &self.session_binding,
                                &csrf,
                                old,
                                now,
                                now + PERSISTENT_SESSION_SECONDS,
                                MAX,
                            )
                        }
                    }),
            )?;
            ensure!(inserted, "too many sessions");
            PERSISTENT_SESSION_SECONDS as u32
        } else {
            let mut i = self.inner.lock().unwrap();
            i.sessions.retain(|_, s| s.deadline > Instant::now());
            if let Some(old) = cookie(h, self.session_cookie()) {
                i.sessions.remove(&digest(&old));
            }
            ensure!(i.sessions.len() < MAX, "too many sessions");
            i.sessions.insert(
                digest(&session),
                Session {
                    csrf,
                    deadline: Instant::now() + Duration::from_secs(MEMORY_SESSION_SECONDS),
                },
            );
            MEMORY_SESSION_SECONDS as u32
        };
        Ok((
            flow.consent,
            new_cookie(
                self.session_cookie(),
                &session,
                "/",
                max_age,
                self.secure_cookies,
            ),
        ))
    }
    // Storage errors fail closed; an unsuccessful logout is never reported as
    // success. No memory-only fallback after a persistent storage failure.
    fn session_result<T>(&self, result: Result<T>) -> Result<T> {
        if result.is_err() {
            self.session_storage_failed.store(true, Ordering::Release);
            eprintln!(
                "browser session storage failed; denying browser sessions until operator checks storage"
            );
        }
        result
    }
    pub(crate) fn is_browser_token(&self, token: &str) -> bool {
        if let Some(db) = &self.session_db {
            if self.session_storage_failed.load(Ordering::Acquire) {
                return true;
            }
            return self
                .session_result(
                    db.lock()
                        .map_err(|_| anyhow::anyhow!("browser session storage unavailable"))
                        .and_then(|db| {
                            if db.tenant_ready().is_some() {
                                db.tenant_has_browser_session(&digest(token))
                            } else {
                                db.has_browser_session(&digest(token))
                            }
                        }),
                )
                .unwrap_or(true);
        }
        self.inner
            .lock()
            .unwrap()
            .sessions
            .contains_key(&digest(token))
    }
    pub fn csrf(&self, h: &HeaderMap) -> Option<String> {
        let token = cookie(h, self.session_cookie())?;
        if let Some(db) = &self.session_db {
            if self.session_storage_failed.load(Ordering::Acquire) {
                return None;
            }
            return self
                .session_result(
                    db.lock()
                        .map_err(|_| anyhow::anyhow!("browser session storage unavailable"))
                        .and_then(|db| {
                            if db.tenant_ready().is_some() {
                                Ok(db
                                    .tenant_browser_session(
                                        &digest(&token),
                                        &self.session_binding,
                                        chrono::Utc::now().timestamp(),
                                    )?
                                    .map(|(_, csrf)| csrf))
                            } else {
                                db.browser_session_csrf(
                                    &digest(&token),
                                    &self.session_binding,
                                    chrono::Utc::now().timestamp(),
                                )
                            }
                        }),
                )
                .ok()
                .flatten();
        }
        let i = self.inner.lock().unwrap();
        i.sessions
            .get(&digest(&token))
            .filter(|s| s.deadline > Instant::now())
            .map(|s| s.csrf.clone())
    }
    pub fn valid_csrf(&self, h: &HeaderMap, value: &str) -> bool {
        self.csrf(h)
            .is_some_and(|expected| bool::from(digest(&expected).ct_eq(&digest(value))))
    }
    pub fn logout(&self, h: &HeaderMap, csrf: &str) -> bool {
        let Some(token) = cookie(h, self.session_cookie()) else {
            return false;
        };
        if let Some(db) = &self.session_db {
            if self.session_storage_failed.load(Ordering::Acquire) {
                return false;
            }
            return self
                .session_result(
                    db.lock()
                        .map_err(|_| anyhow::anyhow!("browser session storage unavailable"))
                        .and_then(|mut db| {
                            let now = chrono::Utc::now().timestamp();
                            if db.tenant_ready().is_some() {
                                let Some((account, _)) = db.tenant_browser_session(
                                    &digest(&token),
                                    &self.session_binding,
                                    now,
                                )?
                                else {
                                    return Ok(false);
                                };
                                db.revoke_tenant_browser_session(
                                    account,
                                    &digest(&token),
                                    &self.session_binding,
                                    csrf,
                                    now,
                                )
                            } else {
                                db.revoke_browser_session(
                                    &digest(&token),
                                    &self.session_binding,
                                    csrf,
                                    now,
                                )
                            }
                        }),
                )
                .unwrap_or(false);
        }
        let mut i = self.inner.lock().unwrap();
        let key = digest(&token);
        if !i.sessions.get(&key).is_some_and(|s| {
            s.deadline > Instant::now() && bool::from(digest(&s.csrf).ct_eq(&digest(csrf)))
        }) {
            return false;
        }
        i.sessions.remove(&key);
        true
    }
    pub fn clear_flow_cookie(&self) -> String {
        new_cookie(self.flow_cookie(), "", "/signin", 0, self.secure_cookies)
    }
    pub fn clear_session_cookie(&self) -> String {
        new_cookie(self.session_cookie(), "", "/", 0, self.secure_cookies)
    }
}
