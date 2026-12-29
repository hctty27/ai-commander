//! Tenant-only browser account HTTP boundary. Existing device and MCP
//! credentials never enter these handlers. Verification/reset GET serves the
//! dashboard; only an explicit same-origin POST consumes the fragment token.
use crate::{
    account_auth::{EmailAddress, LoginProof, PasswordEngine, Purpose, valid_password},
    account_mail::{self, Locale, MailRequest, ResendMailer},
    oauth_issuer::AuthorizationServer,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fs, path::PathBuf, sync::Arc};
use tokio::sync::Semaphore;

const LOCAL_COOKIE: &str = "__Host-aic_account_session";
const GOOGLE_COOKIE: &str = "__Host-aic_oidc_session";
const SESSION_AGE: u32 = 7 * 24 * 60 * 60;

enum MailDelivery {
    Resend(ResendMailer),
    // Only an isolated named HTTPS fixture may capture synthetic mail.
    Fixture(PathBuf),
}
pub(crate) struct AccountHttp {
    passwords: PasswordEngine,
    delivery: Option<MailDelivery>,
    mail_slots: Arc<Semaphore>,
}
impl AccountHttp {
    pub(crate) fn from_named(named: &crate::named_server::NamedServer) -> Result<Self> {
        let enabled = match std::env::var("AIC_ACCOUNT_REGISTRATION") {
            Ok(v) => {
                ensure!(v == "1", "invalid account registration setting");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        let fixture_dir = std::env::var_os("AIC_ACCOUNT_TEST_MAIL_DIR");
        ensure!(
            fixture_dir.is_none() || (named.fixture && enabled),
            "synthetic account mail is fixture-only"
        );
        let delivery = if !enabled {
            None
        } else if named.fixture {
            ensure!(
                std::env::var_os("AIC_RESEND_API_KEY").is_none(),
                "fixture cannot use live email provider"
            );
            let path = PathBuf::from(
                fixture_dir.context("named fixture requires private synthetic mail directory")?,
            );
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let m = fs::symlink_metadata(&path)?;
            ensure!(
                path.is_absolute()
                    && path.canonicalize()? == path
                    && m.is_dir()
                    && m.uid() == unsafe { libc::geteuid() }
                    && m.permissions().mode() & 0o077 == 0,
                "private synthetic mail directory required"
            );
            Some(MailDelivery::Fixture(path))
        } else {
            let key = std::env::var("AIC_RESEND_API_KEY")
                .context("transactional email credential missing")?;
            let sender = EmailAddress::parse(
                &std::env::var("AIC_ACCOUNT_MAIL_FROM").context("transactional sender missing")?,
            )?;
            let reply_to = std::env::var("AIC_ACCOUNT_MAIL_REPLY_TO")
                .ok()
                .map(|v| EmailAddress::parse(&v))
                .transpose()?;
            Some(MailDelivery::Resend(ResendMailer::new(
                key, sender, reply_to,
            )?))
        };
        Ok(Self {
            passwords: PasswordEngine::new()?,
            delivery,
            mail_slots: Arc::new(Semaphore::new(8)),
        })
    }

    pub(crate) fn registration_enabled(&self) -> bool {
        self.delivery.is_some()
    }

    async fn authenticate(
        &self,
        issuer: &AuthorizationServer,
        email: EmailAddress,
        password: String,
    ) -> std::result::Result<LoginProof, Response> {
        let db = issuer.auth_db().ok_or_else(unavailable)?;
        let attempt = {
            let mut db = db.lock().map_err(|_| unavailable())?;
            db.with_accounts(|store| store.login_attempt(&email, Utc::now().timestamp()))
                .map_err(|_| unavailable())?
                .ok_or_else(|| {
                    problem(
                        StatusCode::TOO_MANY_REQUESTS,
                        "authentication_temporarily_limited",
                    )
                })?
        };
        self.passwords
            .authenticate(attempt, password)
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(|| problem(StatusCode::UNAUTHORIZED, "invalid_credentials"))
    }
}

pub(crate) fn session_cookies(h: &HeaderMap) -> Result<(Option<String>, Option<String>)> {
    let (mut google, mut local) = (None, None);
    for raw in h.get_all(header::COOKIE).iter() {
        for entry in raw.to_str()?.split(';') {
            let Some((key, value)) = entry.trim().split_once('=') else {
                continue;
            };
            let slot = match key {
                GOOGLE_COOKIE => &mut google,
                LOCAL_COOKIE => &mut local,
                _ => continue,
            };
            ensure!(
                slot.is_none() && crate::wire::canonical_device_secret(value),
                "invalid account session cookie"
            );
            *slot = Some(value.to_owned());
        }
    }
    Ok((google, local))
}
fn cookie(name: &str, token: &str, age: u32) -> String {
    format!("{name}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={age}; Secure")
}
pub(crate) fn clear_local_cookie() -> String {
    cookie(LOCAL_COOKIE, "", 0)
}
fn clear_google_cookie() -> String {
    cookie(GOOGLE_COOKIE, "", 0)
}
fn same_origin(issuer: &AuthorizationServer, h: &HeaderMap) -> bool {
    let mut values = h.get_all(header::ORIGIN).iter();
    values.next().and_then(|v| v.to_str().ok()) == Some(issuer.origin()) && values.next().is_none()
}
fn response(status: StatusCode, value: Value) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Json(value),
    )
        .into_response()
}
fn problem(status: StatusCode, error: &'static str) -> Response {
    response(status, json!({"error":error}))
}
fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "account_service_unavailable",
    )
}
fn cookies_response(status: StatusCode, value: Value, cookies: &[String]) -> Response {
    let mut r = response(status, value);
    for cookie in cookies {
        r.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_str(cookie).expect("validated fixed cookie"),
        );
    }
    r
}
fn ready(
    issuer: &AuthorizationServer,
    h: &HeaderMap,
) -> std::result::Result<Arc<AccountHttp>, Response> {
    if !same_origin(issuer, h) {
        return Err(problem(StatusCode::FORBIDDEN, "invalid_origin"));
    }
    if !issuer.tenant_enabled() {
        return Err(problem(StatusCode::NOT_FOUND, "account_login_unavailable"));
    }
    if !issuer.account_auth_ready() {
        return Err(unavailable());
    }
    issuer.account_http().ok_or_else(unavailable)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MailForm {
    email: String,
    locale: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordForm {
    token: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginForm {
    email: String,
    password: String,
}
fn locale(value: &str) -> Option<Locale> {
    match value {
        "en" => Some(Locale::En),
        "zh-CN" => Some(Locale::ZhCn),
        _ => None,
    }
}
fn generic_mail() -> Response {
    response(StatusCode::ACCEPTED, json!({"accepted":true}))
}
async fn start_mail(
    issuer: AuthorizationServer,
    h: HeaderMap,
    p: MailForm,
    purpose: Purpose,
) -> Response {
    let http = match ready(&issuer, &h) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !http.registration_enabled() {
        return problem(StatusCode::NOT_FOUND, "account_registration_unavailable");
    }
    let Ok(email) = EmailAddress::parse(&p.email) else {
        return problem(StatusCode::BAD_REQUEST, "invalid_email");
    };
    let Some(locale) = locale(&p.locale) else {
        return problem(StatusCode::BAD_REQUEST, "invalid_locale");
    };
    // Bounded background queue. Do not reveal account existence, delivery
    // provider outcome, rate-limit bucket or whether a mail was queued.
    let Ok(permit) = http.mail_slots.clone().try_acquire_owned() else {
        return generic_mail();
    };
    let Some(db) = issuer.auth_db() else {
        return unavailable();
    };
    let pending = {
        let Ok(mut db) = db.lock() else {
            return unavailable();
        };
        match db.with_accounts(|store| store.begin_mail(&email, purpose, Utc::now().timestamp())) {
            Ok(v) => v,
            Err(_) => return unavailable(),
        }
    };
    if let Some(pending) = pending {
        let origin = issuer.origin().to_owned();
        tokio::spawn(async move {
            let _permit = permit;
            let remaining = pending.expires() - Utc::now().timestamp();
            if remaining <= 0 {
                return;
            }
            match http.delivery.as_ref() {
                Some(MailDelivery::Resend(mailer)) => {
                    if let Ok(mail) = MailRequest::render(&origin, &pending, locale) {
                        let _ = account_mail::send_bounded(mailer, &mail, remaining).await;
                    }
                }
                Some(MailDelivery::Fixture(path)) => {
                    use std::io::Write;
                    use std::os::unix::fs::OpenOptionsExt;
                    // Private isolated fixture only. No output, network,
                    // provider key or real recipient in this branch.
                    let mut opts = fs::OpenOptions::new();
                    opts.write(true)
                        .create_new(true)
                        .mode(0o600)
                        .custom_flags(libc::O_NOFOLLOW);
                    if let Ok(mut f) = opts.open(path.join(format!("{}.json", pending.id()))) {
                        let purpose = match pending.purpose() {
                            Purpose::Signup => "signup",
                            Purpose::Reset => "reset",
                        };
                        let value = json!({"purpose":purpose,"email":pending.email().as_str(),"token":pending.token(),"expires":pending.expires()});
                        if let Ok(bytes) = serde_json::to_vec(&value) {
                            let _ = f.write_all(&bytes);
                        }
                    }
                }
                None => {}
            }
        });
    }
    generic_mail()
}
async fn register(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<MailForm>,
) -> Response {
    start_mail(s, h, p, Purpose::Signup).await
}
async fn request_reset(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<MailForm>,
) -> Response {
    start_mail(s, h, p, Purpose::Reset).await
}
async fn finish_password(
    issuer: AuthorizationServer,
    h: HeaderMap,
    p: PasswordForm,
    purpose: Purpose,
) -> Response {
    let http = match ready(&issuer, &h) {
        Ok(v) => v,
        Err(r) => return r,
    };
    // Previously delivered valid challenge may be completed even if new
    // mail issuance has been disabled. No GET consumes a token.
    if !crate::wire::canonical_device_secret(&p.token) {
        return problem(StatusCode::BAD_REQUEST, "invalid_or_expired_link");
    }
    if !valid_password(&p.password) {
        return problem(StatusCode::BAD_REQUEST, "invalid_password");
    }
    let Some(db) = issuer.auth_db() else {
        return unavailable();
    };
    let proof = {
        let Ok(mut db) = db.lock() else {
            return unavailable();
        };
        match db.with_accounts(|store| store.challenge(purpose, &p.token, Utc::now().timestamp())) {
            Ok(Some(proof)) => proof,
            Ok(None) => return problem(StatusCode::BAD_REQUEST, "invalid_or_expired_link"),
            Err(_) => return unavailable(),
        }
    };
    let Ok(password) = http.passwords.hash_new(p.password).await else {
        return unavailable();
    };
    let finished = match purpose {
        Purpose::Signup => {
            let Ok(mut db) = db.lock() else {
                return unavailable();
            };
            db.with_accounts(|store| store.finish_signup(proof, password, Utc::now().timestamp()))
                .map(|id| id.is_some())
        }
        Purpose::Reset => issuer.finish_account_reset(proof, password),
    };
    match finished {
        Ok(true) => response(StatusCode::OK, json!({"completed":true})),
        Ok(false) => problem(StatusCode::BAD_REQUEST, "invalid_or_expired_link"),
        Err(_) => unavailable(),
    }
}
async fn verify(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<PasswordForm>,
) -> Response {
    finish_password(s, h, p, Purpose::Signup).await
}
async fn reset(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<PasswordForm>,
) -> Response {
    finish_password(s, h, p, Purpose::Reset).await
}
async fn login(
    State(issuer): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<LoginForm>,
) -> Response {
    let http = match ready(&issuer, &h) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !issuer.browser_login_available(&h) {
        return problem(StatusCode::CONFLICT, "logout_before_account_switch");
    }
    let Ok(email) = EmailAddress::parse(&p.email) else {
        return problem(StatusCode::UNAUTHORIZED, "invalid_credentials");
    };
    let proof = match http.authenticate(&issuer, email, p.password).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !issuer.browser_login_available(&h) {
        return problem(StatusCode::CONFLICT, "logout_before_account_switch");
    }
    let Ok((_, old)) = session_cookies(&h) else {
        return problem(StatusCode::FORBIDDEN, "invalid_session");
    };
    let Some(db) = issuer.auth_db() else {
        return unavailable();
    };
    let session = {
        let Ok(mut db) = db.lock() else {
            return unavailable();
        };
        match db.with_accounts(|store| {
            store.create_session(proof, old.as_deref(), Utc::now().timestamp())
        }) {
            Ok(Some(s)) => s,
            Ok(None) => return problem(StatusCode::UNAUTHORIZED, "invalid_credentials"),
            Err(_) => return unavailable(),
        }
    };
    cookies_response(
        StatusCode::OK,
        json!({"authenticated":true,"csrf":session.csrf()}),
        &[
            cookie(LOCAL_COOKIE, session.token(), SESSION_AGE),
            clear_google_cookie(),
        ],
    )
}
async fn link_google(
    State(issuer): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<LoginForm>,
) -> Response {
    let http = match ready(&issuer, &h) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(principal) = issuer.browser_post_principal(&h).filter(|p| p.is_local()) else {
        return problem(StatusCode::FORBIDDEN, "verified_local_session_required");
    };
    let Ok(email) = EmailAddress::parse(&p.email) else {
        return problem(StatusCode::UNAUTHORIZED, "invalid_credentials");
    };
    let proof = match http.authenticate(&issuer, email, p.password).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if proof.account() != principal.account_id() {
        return problem(StatusCode::UNAUTHORIZED, "invalid_credentials");
    }
    match issuer.start_google_link(&h, proof) {
        Ok((url, cookie)) => cookies_response(StatusCode::OK, json!({"url":url}), &[cookie]),
        Err(_) => problem(StatusCode::FORBIDDEN, "identity_link_unavailable"),
    }
}
async fn authorized_clients(State(issuer): State<AuthorizationServer>, h: HeaderMap) -> Response {
    if !issuer.account_auth_ready() {
        return unavailable();
    }
    match issuer.account_authorized_clients(&h) {
        Ok(Some(clients)) => response(StatusCode::OK, json!({"clients":clients})),
        Ok(None) => problem(StatusCode::UNAUTHORIZED, "browser_session_required"),
        Err(_) => unavailable(),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeClientForm {
    client_id: String,
}
async fn revoke_client(
    State(issuer): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<RevokeClientForm>,
) -> Response {
    if let Err(r) = ready(&issuer, &h) {
        return r;
    }
    if issuer.browser_principal(&h).is_none() {
        return problem(StatusCode::UNAUTHORIZED, "browser_session_required");
    }
    match issuer.revoke_account_client(&h, &p.client_id) {
        Ok(Some(true)) => response(StatusCode::OK, json!({"revoked":true})),
        Ok(Some(false)) => problem(StatusCode::NOT_FOUND, "client_authorization_not_found"),
        Ok(None) => problem(StatusCode::FORBIDDEN, "invalid_session"),
        Err(_) => unavailable(),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtendClientForm {
    client_id: String,
    family_id: String,
    expected_expires_at: i64,
    days: u32,
}
async fn extend_client(
    State(issuer): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<ExtendClientForm>,
) -> Response {
    if let Err(r) = ready(&issuer, &h) {
        return r;
    }
    if issuer.browser_principal(&h).is_none() {
        return problem(StatusCode::UNAUTHORIZED, "browser_session_required");
    }
    if !matches!(p.days, 7 | 30 | 90) {
        return problem(StatusCode::BAD_REQUEST, "invalid_extension_days");
    }
    match issuer.extend_account_client(
        &h,
        &p.client_id,
        &p.family_id,
        p.expected_expires_at,
        p.days,
    ) {
        Ok(Some(Some(expires))) => response(StatusCode::OK, json!({"expires_at":expires})),
        Ok(Some(None)) => problem(StatusCode::CONFLICT, "client_authorization_changed"),
        Ok(None) => problem(StatusCode::FORBIDDEN, "invalid_session"),
        Err(_) => unavailable(),
    }
}
pub(crate) fn routes() -> Router<AuthorizationServer> {
    Router::new()
        .route("/account/register", post(register))
        .route("/account/reset/request", post(request_reset))
        .route("/account/login", get(crate::relay::dashboard).post(login))
        .route("/account/verify", get(crate::relay::dashboard).post(verify))
        .route("/account/reset", get(crate::relay::dashboard).post(reset))
        .route("/account/link/google", post(link_google))
        .route("/account/clients", get(authorized_clients))
        .route("/account/clients/revoke", post(revoke_client))
        .route("/account/clients/extend", post(extend_client))
}
