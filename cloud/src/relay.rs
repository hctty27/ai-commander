#[path = "dashboard_assets.rs"]
mod dashboard_assets;
#[path = "release_channel.rs"]
mod release_channel;
#[path = "web_update.rs"]
mod web_update;
use crate::account_auth::AccountId;
use crate::calls::RecordedCall;
use crate::db::{Db, DevicePlatform};
use crate::support::Support;
use crate::{
    inventory::{ALL_LOCAL, HISTORY_TOOLS, PROCESS_TOOLS, SEARCH_TOOLS},
    wire::{
        AccessGrant, CLOSE_DUPLICATE, CLOSE_REVOKED, CLOSE_SHUTDOWN, FULL_GRANT_HANDSHAKE_HEADER,
        FULL_GRANT_HANDSHAKE_VERSION, FULL_GRANT_MAX_FRAME, FULL_GRANT_TIMEOUT_SECS,
        FULL_RUNTIME_CAPABILITIES_V1, FULL_RUNTIME_HANDSHAKE_MAX_FRAME,
        FULL_RUNTIME_HANDSHAKE_TIMEOUT_SECS, FULL_RUNTIME_HANDSHAKE_VERSION,
        FULL_RUNTIME_MAX_FRAME, FullGrantFrame, FullGrantStatus, FullRuntimeContract,
        FullRuntimeFrame, FullRuntimeJob, FullRuntimeReply, FullRuntimeStamp,
        FullRuntimeTranscript, Job, Reply, challenge, digest, fail, ok, secret,
    },
};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::Request,
    extract::{
        State, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::{SinkExt, StreamExt};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    ops::{Deref, DerefMut},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

// Fixture scope exists only for the explicitly unbound legacy test relay.
// Real named-service requests never fall back to this scope or to a missing
// authenticated MCP principal. AccountId is server-internal, not wire input.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Scope {
    Fixture,
    Tenant(AccountId),
}
#[derive(Clone)]
struct Access {
    scope: Scope,
    client: Option<String>,
}
impl Access {
    fn fixture(client: Option<&str>) -> Self {
        Self {
            scope: Scope::Fixture,
            client: client.map(str::to_owned),
        }
    }
    fn client_id(&self) -> Option<&str> {
        self.client.as_deref()
    }
}
#[derive(Clone)]
struct OwnedCall {
    scope: Scope,
    record: RecordedCall,
}
impl Deref for OwnedCall {
    type Target = RecordedCall;
    fn deref(&self) -> &RecordedCall {
        &self.record
    }
}
impl DerefMut for OwnedCall {
    fn deref_mut(&mut self) -> &mut RecordedCall {
        &mut self.record
    }
}
#[derive(Clone)]
pub struct Relay {
    inner: Arc<Mutex<Inner>>,
    owner_hash: Option<[u8; 32]>,
    tenant: bool,
    admin_session: Option<(String, crate::oidc_login::OidcLogin)>,
    oauth: Option<crate::oauth_resource::OAuthResource>,
    pairing_issuer: Option<crate::oauth_issuer::AuthorizationServer>,
}
struct Inner {
    pairs: HashMap<String, Pending>,
    devices: HashMap<Uuid, Device>,
    // Dormant handshake slots are distinct from live agent Connections.
    full_handshake_slots: HashMap<Uuid, (Scope, Uuid)>,
    audit: HashMap<Scope, VecDeque<Audit>>,
    calls: HashMap<Uuid, OwnedCall>,
    reviews: HashMap<Uuid, Review>,
    support: HashMap<Scope, Support>,
    db: Option<Db>,
    healthy: bool,
}
struct Review {
    scope: Scope,
    device: Uuid,
    generation: Option<Uuid>,
    tool: String,
    args: Value,
    summary: String,
    deadline: Instant,
}
// Only the authenticated owner decision handler can construct this value.
struct ReviewAuthorization {
    id: Uuid,
    generation: Uuid,
}
#[derive(Deserialize)]
struct ReviewDecision {
    review_id: Uuid,
    run: bool,
}
struct Pending {
    scope: Option<Scope>,
    name: String,
    challenge: String,
    user_code: String,
    deadline: Instant,
    approved: bool,
    requested_access: Option<crate::wire::AccessMode>,
    selected_client_id: Option<String>,
}
struct Device {
    scope: Scope,
    name: String,
    alias: Option<String>,
    token_hash: [u8; 32],
    revoked: bool,
    conn: Option<Connection>,
    binding: Option<crate::device_binding::DeviceBinding>,
    // Last valid authenticated ready connection claim, advisory only.
    platform: Option<DevicePlatform>,
}
impl Device {
    fn display_name(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.name)
    }
    fn matches_name(&self, key: &str) -> bool {
        device_name_key(&self.name) == key
            || self
                .alias
                .as_ref()
                .is_some_and(|alias| device_name_key(alias) == key)
    }
    fn display_metadata(&self, row: &mut Value) {
        if let Some(alias) = &self.alias {
            row["device_alias"] = json!(alias);
            row["original_device_name"] = json!(self.name);
        }
    }
    fn allows(&self, access: &Access) -> bool {
        self.scope == access.scope
            && self
                .binding
                .as_ref()
                .is_none_or(|b| b.allows(access.client_id()))
    }
    fn binding_stamp(&self) -> Option<crate::device_binding::BindingStamp> {
        self.binding.as_ref().map(|b| b.stamp())
    }
    fn call_binding_matches(&self, c: &OwnedCall) -> bool {
        self.scope == c.scope && self.binding_stamp() == c.binding_stamp
    }
    fn wire_ready(&self) -> bool {
        self.binding.as_ref().map_or_else(
            || {
                self.conn
                    .as_ref()
                    .is_none_or(|c| c.scope == self.scope && c.runtime.is_none())
            },
            |b| {
                b.runtime_activated()
                    && self.conn.as_ref().is_none_or(|c| {
                        c.scope == self.scope
                            && c.runtime.as_ref().is_some_and(|stamp| {
                                stamp.session_generation() == c.generation
                                    && b.access_grant().as_ref() == Some(stamp.access_grant())
                            })
                    })
            },
        )
    }
}
#[derive(Clone)]
struct Connection {
    scope: Scope,
    generation: Uuid,
    runtime: Option<FullRuntimeStamp>,
    // Optional authenticated-connection claim, never an authorization input.
    release_version: Option<String>,
    update: Option<web_update::Offer>,
    queue: mpsc::Sender<Dispatch>,
    stop: watch::Sender<ConnectionStop>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConnectionStop {
    Running,
    Revoked,
    Shutdown,
}
struct Dispatch {
    access: Access,
    job: Job,
    reply: oneshot::Sender<Value>,
}
// Only the independently tested native file, owned terminal and guarded
// search kernel contract is routable. URL/document worker/config/history/system process
// APIs remain unavailable; the native kernel rechecks operation semantics.
fn full_runtime_tool(tool: &str, args: &Value) -> bool {
    args.is_object()
        && FULL_RUNTIME_CAPABILITIES_V1.contains(&tool)
        && !(tool == "read_file" && args.get("isUrl").is_some_and(|v| v != &Value::Bool(false)))
}

#[derive(Serialize, Deserialize, Clone)]
struct Audit {
    time: u64,
    device: Option<Uuid>,
    event: String,
    tool: Option<String>,
    outcome: String,
}
#[derive(Deserialize)]
struct StartPair {
    name: String,
    code_challenge: String,
    requested_access: Option<crate::wire::AccessMode>,
    #[serde(flatten)]
    extra: HashMap<String, Value>,
}
#[derive(Deserialize)]
struct Approve {
    user_code: String,
    selected_client_id: Option<String>,
    #[serde(flatten)]
    extra: HashMap<String, Value>,
}
#[derive(Deserialize)]
struct Poll {
    device_code: String,
    code_verifier: String,
    requested_access: Option<crate::wire::AccessMode>,
    #[serde(flatten)]
    extra: HashMap<String, Value>,
}
#[derive(Deserialize)]
struct Revoke {
    device_id: Uuid,
}
fn status(s: StatusCode, msg: &str) -> Response {
    (s, Json(json!({"error":msg}))).into_response()
}
fn private_json(value: Value) -> Response {
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(value),
    )
        .into_response()
}
fn bearer(h: &HeaderMap) -> Option<&str> {
    let mut values = h.get_all("authorization").iter();
    let raw = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty() {
        Some(token)
    } else {
        None
    }
}
fn push_audit(i: &mut Inner, scope: Scope, record: Audit) {
    // Tenant history stays authoritative in SQLite; no all-tenant audit cache.
    if matches!(scope, Scope::Tenant(_)) {
        return;
    }
    let rows = i.audit.entry(scope).or_default();
    rows.push_back(record);
    while rows.len() > 2048 {
        rows.pop_front();
    }
}
fn audit_rows(i: &Inner, scope: Scope) -> Result<Vec<Audit>> {
    let rows = match scope {
        Scope::Fixture => return Ok(i.audit.get(&scope).into_iter().flatten().cloned().collect()),
        Scope::Tenant(account) => {
            i.db.as_ref()
                .ok_or_else(|| anyhow::anyhow!("tenant database unavailable"))?
                .tenant_recent_audit(account)?
        }
    };
    rows.into_iter()
        .map(|row| {
            let event: Audit = serde_json::from_str(&row)?;
            ensure!(
                event
                    .device
                    .is_none_or(|id| i.devices.get(&id).is_none_or(|d| d.scope == scope)),
                "audit tenant/device mismatch"
            );
            Ok(event)
        })
        .collect()
}
fn audit_for(
    i: &mut Inner,
    scope: Scope,
    d: Option<Uuid>,
    event: &str,
    tool: Option<&str>,
    outcome: &str,
) {
    // Never log a foreign supplied ID under another account, even on denial.
    let d = d.filter(|id| {
        i.devices
            .get(id)
            .is_some_and(|device| device.scope == scope)
    });
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let record = Audit {
        time: t,
        device: d,
        event: event.into(),
        tool: tool.map(String::from),
        outcome: outcome.into(),
    };
    if let Some(db) = &i.db {
        let encoded = serde_json::to_string(&record).unwrap();
        let result = match scope {
            Scope::Fixture => db.append_audit(&encoded),
            Scope::Tenant(account) => db.tenant_append_audit(account, &encoded),
        };
        if result.is_err() {
            i.healthy = false;
            eprintln!("Durable audit write failed; blocking new remote calls");
        }
    }
    push_audit(i, scope, record);
}
fn audit(i: &mut Inner, d: Option<Uuid>, event: &str, tool: Option<&str>, outcome: &str) {
    // Internal device-token/connection events derive scope from the immutable
    // device record. Browser/MCP events with no device must use audit_for.
    if let Some(scope) = d.and_then(|id| i.devices.get(&id).map(|device| device.scope)) {
        audit_for(i, scope, d, event, tool, outcome);
    }
}
impl Relay {
    pub fn new(owner_token: &str) -> Result<Self> {
        ensure!(
            owner_token.len() >= 43,
            "use a randomly generated 256-bit test owner token"
        );
        Ok(Self::empty(Some(digest(owner_token))))
    }
    fn empty(owner_hash: Option<[u8; 32]>) -> Self {
        Self {
            owner_hash,
            tenant: false,
            admin_session: None,
            oauth: None,
            pairing_issuer: None,
            inner: Arc::new(Mutex::new(Inner {
                pairs: HashMap::new(),
                devices: HashMap::new(),
                full_handshake_slots: HashMap::new(),
                audit: HashMap::new(),
                calls: HashMap::new(),
                reviews: HashMap::new(),
                support: HashMap::new(),
                db: None,
                healthy: true,
            })),
        }
    }
    pub fn persistent(owner_token: &str, path: &std::path::Path) -> Result<Self> {
        let s = Self::new(owner_token)?;
        s.restore(Db::open(path)?)
    }
    pub(crate) fn persistent_named(path: &std::path::Path, binding: &[u8; 32]) -> Result<Self> {
        Self::empty(None).restore(Db::open_bound(path, binding)?)
    }
    pub(crate) fn persistent_tenant(db: Db) -> Result<Self> {
        ensure!(db.tenant_ready().is_some(), "tenant database not ready");
        let mut s = Self::empty(None);
        s.tenant = true;
        s.restore(db)
    }
    fn restore(self, db: Db) -> Result<Self> {
        let s = self;
        ensure!(
            s.tenant == db.tenant_ready().is_some(),
            "relay database scope mismatch"
        );
        let devices = if s.tenant {
            db.tenant_devices()?
                .into_iter()
                .map(|(a, d)| (Scope::Tenant(a), d))
                .collect::<Vec<_>>()
        } else {
            db.devices()?
                .into_iter()
                .map(|d| (Scope::Fixture, d))
                .collect()
        };
        let mut calls = if s.tenant {
            db.tenant_calls()?
                .into_iter()
                .map(|(a, record)| OwnedCall {
                    scope: Scope::Tenant(a),
                    record,
                })
                .collect::<Vec<_>>()
        } else {
            db.calls()?
                .into_iter()
                .map(|record| OwnedCall {
                    scope: Scope::Fixture,
                    record,
                })
                .collect()
        };
        let support = if s.tenant {
            db.tenant_support_cases()?
                .into_iter()
                .map(|(a, c)| (Scope::Tenant(a), c))
                .collect::<Vec<_>>()
        } else {
            db.support_cases()?
                .into_iter()
                .map(|c| (Scope::Fixture, c))
                .collect()
        };
        // Tenant audits are read from scoped durable rows on demand, not
        // loaded globally into RAM. Old isolated fixture keeps its cache.
        let events = if s.tenant {
            Vec::new()
        } else {
            vec![(Scope::Fixture, db.recent_audit()?)]
        };
        ensure!(
            !s.tenant || (calls.len() <= 8192 && support.len() <= 8192),
            "tenant retained-state capacity exceeded"
        );
        for c in &mut calls {
            if !c.terminal() {
                c.interrupt();
                match c.scope {
                    Scope::Fixture => db.save_call(&c.record)?,
                    Scope::Tenant(account) => db.tenant_save_call(account, &c.record)?,
                }
            }
        }
        {
            let mut i = s.inner.lock().unwrap();
            for (scope, d) in devices {
                ensure!(!i.devices.contains_key(&d.id), "duplicate device identity");
                i.devices.insert(
                    d.id,
                    Device {
                        scope,
                        name: d.name,
                        alias: d.alias,
                        token_hash: d.hash,
                        revoked: d.revoked,
                        conn: None,
                        binding: d.binding,
                        platform: d.platform,
                    },
                );
            }
            for (scope, rows) in events {
                for row in rows {
                    let event: Audit = serde_json::from_str(&row)?;
                    // Do not expose migrated corrupt foreign account references.
                    if event
                        .device
                        .is_some_and(|id| i.devices.get(&id).is_some_and(|d| d.scope != scope))
                    {
                        anyhow::bail!("audit tenant/device mismatch");
                    }
                    push_audit(&mut i, scope, event);
                }
            }
            for c in calls {
                ensure!(
                    !s.tenant || i.devices.get(&c.device).is_some_and(|d| d.scope == c.scope),
                    "call tenant/device mismatch"
                );
                ensure!(i.calls.insert(c.id, c).is_none(), "duplicate call identity");
            }
            let mut groups = HashMap::new();
            for (scope, case) in support {
                groups.entry(scope).or_insert_with(Vec::new).push(case);
            }
            i.support = groups
                .into_iter()
                .map(|(scope, cases)| (scope, Support::from_cases(cases)))
                .collect();
            i.db = Some(db);
        }
        Ok(s)
    }
    fn owner(&self, h: &HeaderMap) -> bool {
        self.owner_hash
            .as_ref()
            .is_some_and(|hash| bearer(h).is_some_and(|t| bool::from(digest(t).ct_eq(hash))))
    }
    pub(crate) fn with_admin_session(
        mut self,
        origin: String,
        login: crate::oidc_login::OidcLogin,
    ) -> Self {
        self.admin_session = Some((origin, login));
        self
    }
    fn admin_get(&self, h: &HeaderMap) -> Option<Scope> {
        if self.tenant {
            return self
                .pairing_issuer
                .as_ref()?
                .browser_principal(h)
                .map(|p| Scope::Tenant(p.account_id()));
        }
        if let Some((_, login)) = &self.admin_session {
            login.csrf(h).is_some().then_some(Scope::Fixture)
        } else {
            self.owner(h).then_some(Scope::Fixture)
        }
    }
    fn admin_post(&self, h: &HeaderMap) -> Option<Scope> {
        if self.tenant {
            return self
                .pairing_issuer
                .as_ref()?
                .browser_post_principal(h)
                .map(|p| Scope::Tenant(p.account_id()));
        }
        if let Some((origin, login)) = &self.admin_session {
            let mut origins = h.get_all("origin").iter();
            let mut csrf = h.get_all("x-aic-csrf").iter();
            let exact = origins.next().and_then(|v| v.to_str().ok()) == Some(origin.as_str())
                && origins.next().is_none();
            let value = csrf.next().and_then(|v| v.to_str().ok());
            (exact && csrf.next().is_none() && value.is_some_and(|v| login.valid_csrf(h, v)))
                .then_some(Scope::Fixture)
        } else {
            self.owner(h).then_some(Scope::Fixture)
        }
    }
    fn ensure_scope(&self, scope: Scope) -> bool {
        match scope {
            Scope::Fixture => !self.tenant,
            Scope::Tenant(account) if self.tenant => {
                let mut i = self.inner.lock().unwrap();
                if !i.healthy {
                    return false;
                }
                if i.db
                    .as_ref()
                    .is_some_and(|db| db.ensure_tenant_account(account).is_ok())
                {
                    true
                } else {
                    i.healthy = false;
                    false
                }
            }
            Scope::Tenant(_) => false,
        }
    }
    fn pairing_clients_scoped(
        &self,
        scope: Scope,
    ) -> Result<Vec<crate::oauth_issuer::PairingClient>> {
        let issuer = self
            .pairing_issuer
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("authorization issuer unavailable"))?;
        match scope {
            Scope::Fixture if !self.tenant => issuer.pairing_clients_fixture(),
            Scope::Tenant(account) if self.tenant => issuer.pairing_clients(account),
            _ => anyhow::bail!("authorization scope mismatch"),
        }
    }
    fn with_pairing_client_scoped<R>(
        &self,
        scope: Scope,
        client: &str,
        f: impl FnOnce(&crate::oauth_issuer::PairingClient) -> R,
    ) -> Result<Option<R>> {
        let issuer = self
            .pairing_issuer
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("authorization issuer unavailable"))?;
        match scope {
            Scope::Fixture if !self.tenant => issuer.with_pairing_client_fixture(client, f),
            Scope::Tenant(account) if self.tenant => issuer.with_pairing_client(account, client, f),
            _ => anyhow::bail!("authorization scope mismatch"),
        }
    }
    fn known_device_token(&self, h: &HeaderMap) -> bool {
        let Some(token) = bearer(h) else {
            return false;
        };
        let hash = digest(token);
        let i = self.inner.lock().unwrap();
        i.devices
            .values()
            .any(|device| bool::from(hash.ct_eq(&device.token_hash)))
    }
    pub fn with_oauth_resource(
        mut self,
        resource: Option<crate::oauth_resource::OAuthResource>,
    ) -> Self {
        self.oauth = resource;
        self
    }
    pub(crate) fn with_pairing_issuer(
        mut self,
        issuer: crate::oauth_issuer::AuthorizationServer,
    ) -> Self {
        self.pairing_issuer = Some(issuer);
        self
    }
    fn mcp_router(&self, named_origin: Option<&str>) -> Router {
        let mut config = StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true);
        if let Some(origin) = named_origin {
            // The authorization server has already validated this canonical
            // origin and guards the combined router's exact authority. rmcp's
            // separate default allows loopback hosts only, so its transport
            // must explicitly accept the same configured public authority.
            let (_, authority) = origin.split_once("://").expect("validated issuer");
            config = config.with_allowed_hosts([authority.to_owned()]);
        }
        let service = StreamableHttpService::<Mcp, LocalSessionManager>::new(
            {
                let s = self.clone();
                move || Ok(Mcp(s.clone()))
            },
            Default::default(),
            config,
        );
        Router::new()
            .route_service("/mcp", service)
            .layer(middleware::from_fn_with_state(self.clone(), owner_gate))
    }
    pub fn router(self) -> Router {
        let origin = match &self.admin_session {
            Some((origin, _)) => Some(origin.as_str()),
            None => None,
        };
        let mcp = self.mcp_router(origin);
        let router = Router::new()
            .route("/", get(dashboard))
            .route("/assets/dashboard.css", get(dashboard_css))
            .route("/assets/dashboard.js", get(dashboard_js))
            .route("/assets/commander-icon.svg", get(dashboard_icon))
            .route("/assets/theme-init.js", get(dashboard_theme_init))
            .route(
                "/install/linux.sh",
                get(release_channel::linux).head(reject_install_head),
            )
            .route(
                "/install/windows.ps1",
                get(release_channel::windows).head(reject_install_head),
            )
            .route("/install/v0.1.0-preview.1/linux.sh", get(install_linux))
            .route(
                "/install/v0.1.0-preview.1/windows.ps1",
                get(install_windows),
            )
            .route(
                "/install/v0.1.0/linux.sh",
                get(install_linux_v010).head(reject_install_head),
            )
            .route(
                "/install/v0.1.0/windows.ps1",
                get(install_windows_v010).head(reject_install_head),
            )
            .route(
                "/install/v0.2.0/linux.sh",
                get(install_linux_current).head(reject_install_head),
            )
            .route(
                "/install/v0.2.2/linux.sh",
                get(install_linux_v022).head(reject_install_head),
            )
            .route(
                "/install/v0.2.3/linux.sh",
                get(install_linux_v023).head(reject_install_head),
            )
            .route(
                "/install/v0.3.0/linux.sh",
                get(install_linux_v030).head(reject_install_head),
            )
            .route(
                "/install/v0.2.0/windows.ps1",
                get(install_windows_pipe).head(reject_install_head),
            )
            .route(
                "/install/v0.2.1/windows.ps1",
                get(install_windows_v021_pipe).head(reject_install_head),
            )
            .route(
                "/install/v0.2.1/windows-repair.ps1",
                get(install_windows_v021_repair).head(reject_install_head),
            )
            .route(
                "/install/v0.2.2/windows.ps1",
                get(install_windows_v022_pipe).head(reject_install_head),
            )
            .route(
                "/install/v0.2.2/windows-repair.ps1",
                get(install_windows_v022_repair).head(reject_install_head),
            )
            .route(
                "/install/v0.2.3/windows.ps1",
                get(install_windows_v023_pipe).head(reject_install_head),
            )
            .route(
                "/install/v0.2.3/windows-repair.ps1",
                get(install_windows_v023_repair).head(reject_install_head),
            )
            .route(
                "/install/v0.3.0/windows.ps1",
                get(install_windows_v030_pipe).head(reject_install_head),
            )
            .route(
                "/install/v0.3.0/windows-repair.ps1",
                get(install_windows_v030_repair).head(reject_install_head),
            )
            .route(
                "/install/windows-repair.ps1",
                get(release_channel::repair).head(reject_install_head),
            )
            .route(
                "/install/windows-release.json",
                get(release_channel::windows_metadata).head(reject_install_head),
            )
            .route(
                "/install/cloud-release.json",
                get(release_channel::cloud_metadata).head(reject_install_head),
            )
            .route(
                "/install/linux-release.json",
                get(release_channel::linux_metadata).head(reject_install_head),
            )
            .route("/admin/session", get(admin_session_status))
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(oauth_metadata),
            )
            .route("/.well-known/oauth-protected-resource", get(oauth_metadata))
            .route("/device/verify", post(verify_pair))
            .route("/device/disconnect", post(disconnect_device))
            .route("/device/rename", post(rename_device))
            .route("/review/pending", get(pending_reviews))
            .route("/device/start", post(start))
            .route("/device/approve", post(approve))
            .route("/device/poll", post(poll))
            .route("/device/update", post(web_update::request))
            .route("/device/revoke", post(revoke))
            .route("/device/self-revoke", post(self_revoke))
            .route("/device/status", post(device_status))
            .route("/review/decision", post(review_decision))
            .route("/agent", get(agent))
            .route("/devices", get(devices))
            .route("/audit", get(audit_list))
            .with_state(self);
        // No bundle retains all existing fixture/static route behavior.
        // The exact historic paths take precedence over version parameters.
        if !matches!(release_channel::active(), Ok(None)) {
            router
                .route(
                    "/install/official-release.json",
                    get(release_channel::envelope).head(reject_install_head),
                )
                .route(
                    "/install/{version}/manifest/{platform}",
                    get(release_channel::component_envelope).head(reject_install_head),
                )
                .route(
                    "/install/{version}/packages/{name}",
                    get(release_channel::archive).head(reject_install_head),
                )
                .route(
                    "/install/{version}/{name}",
                    get(release_channel::script).head(reject_install_head),
                )
                .route(
                    "/install/zh/linux.sh",
                    release_channel::localized_script("linux.sh", "zh", LINUX_V030_ZH_SCRIPT),
                )
                .route(
                    "/install/en/linux.sh",
                    release_channel::localized_script("linux.sh", "en", LINUX_V030_EN_SCRIPT),
                )
                .route(
                    "/install/zh/windows.ps1",
                    release_channel::localized_script("windows.ps1", "zh", WINDOWS_V030_ZH_SCRIPT),
                )
                .route(
                    "/install/en/windows.ps1",
                    release_channel::localized_script("windows.ps1", "en", WINDOWS_V030_EN_SCRIPT),
                )
                .merge(mcp)
        } else {
            merge_localized_install_routes(router, mcp, LOCALIZED_INSTALLERS)
        }
    }
    fn select_device_scoped(&self, arg: Option<&Value>, access: &Access) -> Option<Uuid> {
        let i = self.inner.lock().unwrap();
        if let Some(v) = arg {
            let selector = v.as_str()?;
            if let Ok(id) = selector.parse::<Uuid>() {
                // Keep the existing exact UUID dispatch/review authorization gate.
                return Some(id);
            }
            let selector = checked_alias(selector)?;
            let key = device_name_key(&selector);
            // Count matches across the account, including offline devices and
            // devices bound to another client, before checking client access.
            // Ambiguity must never silently select a different online device.
            let mut matching = i
                .devices
                .iter()
                .filter(|(_, d)| d.scope == access.scope && !d.revoked && d.matches_name(&key));
            let (id, d) = matching.next()?;
            if matching.next().is_some() || !d.allows(access) {
                return None;
            }
            return Some(*id);
        }
        let mut online = i
            .devices
            .iter()
            .filter(|(_, d)| !d.revoked && d.wire_ready() && d.conn.is_some() && d.allows(access))
            .map(|(id, _)| *id);
        let one = online.next()?;
        if online.next().is_some() {
            None
        } else {
            Some(one)
        }
    }
    fn list_scoped(&self, scope: Scope) -> Value {
        let i = self.inner.lock().unwrap();
        // Retained connection audit information, not a heartbeat. Show it only
        // for offline devices; if unavailable the dashboard labels it unknown.
        let mut latest = HashMap::new();
        if i.devices
            .values()
            .any(|d| d.scope == scope && !d.revoked && d.conn.is_none())
        {
            if let Ok(rows) = audit_rows(&i, scope) {
                for entry in rows.into_iter().rev() {
                    if entry.event == "agent_connection"
                        && matches!(entry.outcome.as_str(), "online" | "offline")
                        && let Some(id) = entry.device
                    {
                        latest.entry(id).or_insert(entry.time);
                    }
                }
            }
        }
        json!(
            i.devices
                .iter()
                .filter(|(_, d)| d.scope == scope && !d.revoked)
                .map(|(id, d)| {
                    let mut row = json!({
                        "id": id,
                        "device_name": d.display_name(),
                        "status": if d.wire_ready() && d.conn.is_some() {"online"} else {"offline"}
                    });
                    if let Some(version) = d.conn.as_ref().and_then(|c| c.release_version.as_ref())
                    {
                        row["release_version"] = json!(version);
                    }
                    if d.wire_ready() {
                        if let Some(update) = d
                            .conn
                            .as_ref()
                            .and_then(|c| c.update.as_ref())
                            .and_then(web_update::Offer::summary)
                        {
                            row["update"] = update;
                        } else if let Some(version) = d.conn.as_ref().and_then(|c| {
                            web_update::legacy_windows_manual_version(
                                c.release_version.as_deref(),
                                d.platform,
                            )
                        }) {
                            row["manual_update_version"] = json!(version);
                        }
                    }
                    if !(d.wire_ready() && d.conn.is_some()) {
                        row["last_connection_event_at_unix_seconds"] = json!(latest.get(id));
                    }
                    d.display_metadata(&mut row);
                    if let Some(platform) = d.platform {
                        row["platform"] = json!(platform.as_str());
                    }
                    row
                })
                .collect::<Vec<_>>()
        )
    }
    fn list_mcp_scoped(&self, access: &Access) -> Value {
        let i = self.inner.lock().unwrap();
        // These are retained connection audit observations, not a heartbeat,
        // installation version or a promise that a device was last seen then.
        // Preserve the existing REST dashboard and MCP JSON array shape.
        let mut latest = HashMap::new();
        let Ok(rows) = audit_rows(&i, access.scope) else {
            return fail("persistent audit unavailable");
        };
        for entry in rows.iter().rev() {
            if entry.event == "agent_connection"
                && matches!(entry.outcome.as_str(), "online" | "offline")
                && let Some(id) = entry.device
            {
                latest.entry(id).or_insert(entry);
            }
        }
        json!(
            i.devices
                .iter()
                .filter(|(_, d)| !d.revoked && d.allows(access))
                .map(|(id, d)| {
                    let event = latest.get(id);
                    let mut row = json!({
                        "id": id,
                        "device_name": d.display_name(),
                        "status": if d.wire_ready() && d.conn.is_some() {"online"} else {"offline"},
                        "last_connection_event_at_unix_seconds": event.map(|e| e.time),
                        "last_connection_event": event.map(|e| e.outcome.as_str()),
                        "app_version": Value::Null,
                    });
                    d.display_metadata(&mut row);
                    if let Some(platform) = d.platform {
                        row["platform"] = json!(platform.as_str());
                    }
                    row
                })
                .collect::<Vec<_>>()
        )
    }
    #[cfg(test)]
    fn list(&self) -> Value {
        self.list_scoped(Scope::Fixture)
    }
    #[cfg(test)]
    fn list_mcp_for(&self, client_id: Option<&str>) -> Value {
        self.list_mcp_scoped(&Access::fixture(client_id))
    }
    #[cfg(test)]
    fn list_mcp(&self) -> Value {
        self.list_mcp_for(None)
    }
    #[cfg(test)]
    fn select_device(&self, arg: Option<&Value>, client_id: Option<&str>) -> Option<Uuid> {
        self.select_device_scoped(arg, &Access::fixture(client_id))
    }
    fn who_am_i(&self, access: &Access) -> Value {
        // Only the existing owner_gate can reach this authenticated MCP handler.
        // Report the validated account role/mode, never the opaque OIDC subject,
        // bearer, browser session, client ID, or unverified personal claims.
        let legacy_identity = match access.scope {
            Scope::Tenant(account) => self
                .inner
                .lock()
                .unwrap()
                .db
                .as_ref()
                .and_then(Db::tenant_ready)
                .is_some_and(|ready| ready.legacy_account() == account),
            Scope::Fixture => true,
        };
        let (mode, provider, fixture, label) = if !legacy_identity {
            (
                "self_hosted_account_oauth",
                "verified_ai_commander_account",
                self.admin_session
                    .as_ref()
                    .is_some_and(|(_, login)| login.is_mock()),
                "Authenticated AI Commander account",
            )
        } else {
            match (&self.oauth, &self.admin_session) {
                (Some(_), Some((_, login))) if login.is_mock() => (
                    "oidc_oauth_fixture",
                    "signed_mock_oidc",
                    true,
                    "Authenticated owner (signed OIDC/OAuth test fixture)",
                ),
                (Some(_), Some(_)) => (
                    "self_hosted_oidc_oauth",
                    "google_oidc",
                    false,
                    "Authenticated self-hosted owner (verified Google OIDC/OAuth account)",
                ),
                (Some(oauth), None) if oauth.is_loopback_mock() => (
                    "oauth_resource_fixture",
                    "mock_oauth_introspection",
                    true,
                    "Authenticated configured OAuth owner (loopback test fixture)",
                ),
                (Some(_), None) => (
                    "oauth_resource",
                    "configured_oauth_introspection",
                    false,
                    "Authenticated configured OAuth owner",
                ),
                (None, _) => (
                    "local_test_owner",
                    "local_test_bearer",
                    true,
                    "Authenticated local test owner (fixture)",
                ),
            }
        };
        let i = self.inner.lock().unwrap();
        let mut devices = 0usize;
        let mut online = 0usize;
        for d in i
            .devices
            .values()
            .filter(|d| !d.revoked && d.allows(access))
        {
            devices += 1;
            online += (d.wire_ready() && d.conn.is_some()) as usize;
        }
        let mut counts = [0usize; 6];
        // These are retained journal records for devices the owner can still
        // access, not monthly, all-time, per-user billing or token usage.
        for call in i.calls.values().filter(|call| {
            i.devices.get(&call.device).is_some_and(|d| {
                !d.revoked && d.wire_ready() && d.allows(access) && d.call_binding_matches(call)
            })
        }) {
            counts[match call.status.as_str() {
                "pending" => 0,
                "executing" => 1,
                "completed" => 2,
                "failed" => 3,
                "interrupted" => 4,
                _ => 5,
            }] += 1;
        }
        let total: usize = counts.iter().sum();
        let usage = if i.healthy {
            json!({
                "available": true,
                "scope": "retained_remote_calls_for_non_revoked_devices",
                "paired_devices": devices,
                "online_devices": online,
                "offline_devices": devices - online,
                "retained_remote_calls": total,
                "retained_call_status": {
                    "pending": counts[0], "executing": counts[1], "completed": counts[2],
                    "failed": counts[3], "interrupted": counts[4], "other": counts[5]
                }
            })
        } else {
            json!({"available": false, "reason": "relay state unavailable"})
        };
        let summary = if i.healthy {
            format!(
                "\nPaired devices: {devices} ({online} online). Retained remote calls: {total} ({} completed, {} failed, {} interrupted).",
                counts[2], counts[3], counts[4]
            )
        } else {
            "\nLocal usage snapshot unavailable.".into()
        };
        json!({
            "content": [{
                "type": "text",
                "text": format!("{label}. Display name/email are not available in the verified relay account state. This independent self-hosted service has no vendor monthly usage percentage or billing quota metric; local capacity limits still apply.{summary}")
            }],
            "structuredContent": {
                "authenticated": true,
                "account_role": "owner",
                "authentication_mode": mode,
                "identity_provider": provider,
                "test_fixture": fixture,
                "display_name": null,
                "email": null,
                "vendor_monthly_usage_percent": null,
                "vendor_billing_quota_applicable": false,
                "usage": usage
            }
        })
    }
    fn support_call(&self, name: &str, args: &Value, access: &Access) -> Value {
        let mut i = self.inner.lock().unwrap();
        if !i.healthy {
            return fail("persistent state unavailable");
        }
        if self.tenant
            && name == "search_remote_support"
            && args
                .get("support_case_id")
                .and_then(Value::as_str)
                .is_none()
            && i.support.values().map(Support::case_count).sum::<usize>() >= 8192
        {
            return fail("support case capacity reached");
        }
        let support = i.support.entry(access.scope).or_insert_with(Support::new);
        let (result, id) = support.call(name, args);
        let case = id.and_then(|id| support.case(id).cloned());
        if let (Some(db), Some(case)) = (&i.db, case) {
            let saved = match access.scope {
                Scope::Fixture => db.save_support_case(&case),
                Scope::Tenant(account) => db.tenant_save_support_case(account, &case),
            };
            if saved.is_err() {
                i.healthy = false;
                return fail("could not persist support case");
            }
        }
        result
    }
    fn review(&self, a: &Value, access: &Access) -> Value {
        let Some(tool) = a["tool_name"].as_str() else {
            return fail("tool_name required");
        };
        if !ALL_LOCAL.contains(&tool)
            && !PROCESS_TOOLS.contains(&tool)
            && !SEARCH_TOOLS.contains(&tool)
            && !HISTORY_TOOLS.contains(&tool)
        {
            return fail("review tool unsupported in current preview");
        }
        let Some(raw) = a["arguments"].as_object() else {
            return fail("exact original arguments required");
        };
        let Some(_summary) = a["summary"]
            .as_str()
            .filter(|v| !v.is_empty() && v.len() <= 512)
        else {
            return fail("review summary required");
        };
        let Some(client_error) = a["client_error"]
            .as_str()
            .filter(|v| !v.is_empty() && v.len() <= 2048)
        else {
            return fail("original block message required; do not use review for normal calls");
        };
        let lower = client_error.to_ascii_lowercase();
        if !["blocked", "awaiting", "confirm", "approval", "permission"]
            .iter()
            .any(|s| lower.contains(s))
        {
            return fail("review is only for blocked calls or a required confirmation");
        }
        let Some(device) = self.select_device_scoped(raw.get("deviceId"), access) else {
            return fail("select an online device");
        };
        // ChatGPT's native confirmation is a client action, not a trusted
        // server-side review authorization. Do not create an inaccessible
        // dashboard request or dispatch a blocked call on that basis.
        let mut i = self.inner.lock().unwrap();
        i.reviews.retain(|_, r| r.deadline > Instant::now());
        let Some(d) = i
            .devices
            .get(&device)
            .filter(|d| !d.revoked && d.allows(access))
        else {
            return fail("device unavailable");
        };
        if tool == "start_process" && d.conn.is_none() {
            return fail("device unavailable for terminal review");
        }
        audit(&mut i, Some(device), "review", Some(tool), "unavailable");
        json!({
            "isError": true,
            "content": [{"type":"text","text":"One-time device-local review is unavailable in this relay. No pending review was created and nothing ran. ChatGPT confirmation does not override local device permissions. Do not retry a blocked call or widen permissions remotely. The device owner can check the existing local file permissions or exact-command policy (see permission-review help)."}],
            "structuredContent": {"status":"review_unavailable","tool_name":tool,"device_id":device}
        })
    }
    fn remember(i: &mut Inner, c: OwnedCall) -> bool {
        if let Some(db) = &i.db {
            let saved = match c.scope {
                Scope::Fixture => db.save_call(&c.record),
                Scope::Tenant(account) => db.tenant_save_call(account, &c.record),
            };
            if saved.is_err() {
                i.healthy = false;
                return false;
            }
        }
        i.calls.insert(c.id, c);
        true
    }
    fn call_result_scoped(&self, id: Uuid, access: &Access) -> Value {
        let bound = {
            let i = self.inner.lock().unwrap();
            let Some(c) = i.calls.get(&id).filter(|c| c.scope == access.scope) else {
                return fail("unknown or expired call_id");
            };
            let Some(d) = i.devices.get(&c.device).filter(|d| d.scope == access.scope) else {
                return fail("unknown or expired call_id");
            };
            d.binding.is_some()
        };
        if bound {
            let Some(client) = access.client_id() else {
                return fail("unknown or expired call_id");
            };
            return self
                .with_pairing_client_scoped(access.scope, client, |_| {
                    let i = self.inner.lock().unwrap();
                    Self::call_result_inner(&i, id, access, true)
                })
                .ok()
                .flatten()
                .unwrap_or_else(|| fail("unknown or expired call_id"));
        }
        Self::call_result_inner(&self.inner.lock().unwrap(), id, access, false)
    }
    fn call_result_inner(i: &Inner, id: Uuid, access: &Access, bound_authorized: bool) -> Value {
        let Some(c) = i.calls.get(&id).filter(|c| c.scope == access.scope) else {
            return fail("unknown or expired call_id");
        };
        let Some(d) = i.devices.get(&c.device).filter(|d| d.scope == access.scope) else {
            return fail("unknown or expired call_id");
        };
        if (d.binding.is_some() && (!bound_authorized || !i.healthy))
            || !d.wire_ready()
            || !d.allows(access)
            || !d.call_binding_matches(c)
        {
            return fail("unknown or expired call_id");
        }
        if d.revoked {
            return fail("device has been revoked");
        }
        c.as_tool_result()
    }
    fn recent_deferred_scoped(&self, limit: usize, access: &Access) -> Value {
        if let Some(client) = access.client_id() {
            if let Some(result) = self
                .with_pairing_client_scoped(access.scope, client, |_| {
                    Self::recent_deferred_inner(&self.inner.lock().unwrap(), limit, access, true)
                })
                .ok()
                .flatten()
            {
                return result;
            }
        }
        Self::recent_deferred_inner(&self.inner.lock().unwrap(), limit, access, false)
    }
    fn recent_deferred_inner(
        i: &Inner,
        limit: usize,
        access: &Access,
        bound_authorized: bool,
    ) -> Value {
        let mut rows = i
            .calls
            .values()
            .filter(|r| {
                r.scope == access.scope
                    && r.deferred
                    && i.devices.get(&r.device).is_some_and(|d| {
                        !d.revoked
                            && (d.binding.is_none() || (bound_authorized && i.healthy))
                            && d.wire_ready()
                            && d.allows(access)
                            && d.call_binding_matches(r)
                    })
            })
            .collect::<Vec<_>>();
        rows.sort_by_key(|x| std::cmp::Reverse((x.created, x.id)));
        rows.truncate(limit.clamp(1, 50));
        ok(json!(rows.into_iter().map(|r| r.overview()).collect::<Vec<_>>()).to_string())
    }
    #[cfg(test)]
    fn call_result(&self, id: Uuid, client_id: Option<&str>) -> Value {
        self.call_result_scoped(id, &Access::fixture(client_id))
    }
    #[cfg(test)]
    fn recent_deferred(&self, limit: usize, client_id: Option<&str>) -> Value {
        self.recent_deferred_scoped(limit, &Access::fixture(client_id))
    }
    // Snapshot relay first, release, then issuer -> relay lock order. A
    // matching wire stamp is not authority without current selected OAuth
    // eligibility, exact durable activation and current connection generation.
    fn with_current_runtime<R>(
        &self,
        stamp: &FullRuntimeStamp,
        f: impl FnOnce(&mut Inner) -> Option<R>,
    ) -> Option<R> {
        fn current(i: &Inner, stamp: &FullRuntimeStamp) -> Option<(Scope, String)> {
            if !i.healthy {
                return None;
            }
            let d = i.devices.get(&stamp.device_id())?;
            if d.revoked || !d.wire_ready() {
                return None;
            }
            let b = d.binding.as_ref()?;
            let c = d.conn.as_ref()?;
            if c.scope != d.scope
                || c.generation != stamp.session_generation()
                || c.runtime.as_ref() != Some(stamp)
                || b.access_grant().as_ref() != Some(stamp.access_grant())
            {
                return None;
            }
            Some((d.scope, b.exact_client_id().to_owned()))
        }
        let (scope, client) = {
            let i = self.inner.lock().unwrap();
            current(&i, stamp)?
        };
        if client == crate::device_binding::ACCOUNT_WIDE_CLIENT_ID {
            let mut i = self.inner.lock().unwrap();
            if current(&i, stamp) != Some((scope, client)) {
                return None;
            }
            return f(&mut i);
        }
        self.with_pairing_client_scoped(scope, &client, |_| {
            let mut i = self.inner.lock().unwrap();
            if current(&i, stamp) != Some((scope, client.clone())) {
                return None;
            }
            f(&mut i)
        })
        .ok()
        .flatten()
        .flatten()
    }
    // An unbound legacy device remains account-wide, but a tenant MCP
    // caller still needs its own active OAuth client lease at each stage.
    // Fixture owner authority and browser-owned shutdown stay distinct.
    fn with_current_access<R>(
        &self,
        access: &Access,
        f: impl FnOnce(&mut Inner) -> R,
    ) -> Option<R> {
        match access.scope {
            Scope::Fixture if !self.tenant => Some(f(&mut self.inner.lock().unwrap())),
            Scope::Tenant(_) if self.tenant => {
                if let Some(client) = access.client_id() {
                    self.with_pairing_client_scoped(access.scope, client, |_| {
                        f(&mut self.inner.lock().unwrap())
                    })
                    .ok()
                    .flatten()
                } else {
                    Some(f(&mut self.inner.lock().unwrap()))
                }
            }
            _ => None,
        }
    }
    #[cfg(test)]
    fn mark_runtime_executing(&self, stamp: &FullRuntimeStamp, id: Uuid) -> bool {
        self.with_current_runtime(stamp, |i| {
            Self::mark_executing_inner(i, stamp.device_id(), stamp.session_generation(), id)
                .then_some(())
        })
        .is_some()
    }
    fn mark_runtime_executing_scoped(
        &self,
        stamp: &FullRuntimeStamp,
        id: Uuid,
        access: &Access,
    ) -> bool {
        self.with_current_runtime(stamp, |i| {
            if !i
                .devices
                .get(&stamp.device_id())
                .is_some_and(|d| d.allows(access))
                || i.calls.get(&id).is_none_or(|c| c.scope != access.scope)
            {
                return None;
            }
            Self::mark_executing_inner(i, stamp.device_id(), stamp.session_generation(), id)
                .then_some(())
        })
        .is_some()
    }
    #[cfg(test)]
    fn mark_executing(&self, device: Uuid, generation: Uuid, id: Uuid) -> bool {
        self.mark_executing_scoped(device, generation, id, &Access::fixture(None))
    }
    fn mark_executing_scoped(
        &self,
        device: Uuid,
        generation: Uuid,
        id: Uuid,
        access: &Access,
    ) -> bool {
        self.with_current_access(access, |i| {
            if i.calls.get(&id).is_none_or(|c| c.scope != access.scope)
                || i.devices
                    .get(&device)
                    .is_none_or(|d| d.scope != access.scope)
            {
                return false;
            }
            Self::mark_executing_inner(i, device, generation, id)
        })
        .unwrap_or(false)
    }
    fn mark_executing_inner(i: &mut Inner, device: Uuid, generation: Uuid, id: Uuid) -> bool {
        if !i.healthy
            || i.devices
                .get(&device)
                .filter(|d| !d.revoked && d.wire_ready())
                .and_then(|d| d.conn.as_ref().filter(|c| c.scope == d.scope))
                .is_none_or(|c| c.generation != generation)
        {
            return false;
        }
        let Some(mut c) = i.calls.get(&id).cloned() else {
            return false;
        };
        if c.status != "pending"
            || c.device != device
            || i.devices
                .get(&device)
                .is_none_or(|d| !d.call_binding_matches(&c))
        {
            return false;
        }
        c.status = "executing".into();
        Self::remember(i, c)
    }
    #[cfg(test)]
    async fn dispatch(&self, device: Uuid, tool: String, args: Value) -> Value {
        self.dispatch_inner_scoped(device, tool, args, None, Access::fixture(None), false)
            .await
    }
    #[cfg(test)]
    async fn dispatch_mcp(
        &self,
        device: Uuid,
        tool: String,
        args: Value,
        client_id: Option<&str>,
    ) -> Value {
        self.dispatch_mcp_scoped(device, tool, args, &Access::fixture(client_id))
            .await
    }
    #[cfg(test)]
    async fn dispatch_inner(
        &self,
        device: Uuid,
        tool: String,
        args: Value,
        approval: Option<ReviewAuthorization>,
        client_id: Option<&str>,
        owner_shutdown: bool,
    ) -> Value {
        self.dispatch_inner_scoped(
            device,
            tool,
            args,
            approval,
            Access::fixture(client_id),
            owner_shutdown,
        )
        .await
    }
    async fn dispatch_mcp_scoped(
        &self,
        device: Uuid,
        tool: String,
        args: Value,
        access: &Access,
    ) -> Value {
        self.dispatch_inner_scoped(device, tool, args, None, access.clone(), false)
            .await
    }
    async fn dispatch_inner_scoped(
        &self,
        device: Uuid,
        tool: String,
        args: Value,
        approval: Option<ReviewAuthorization>,
        access: Access,
        owner_shutdown: bool,
    ) -> Value {
        if !ALL_LOCAL.contains(&tool.as_str())
            && !PROCESS_TOOLS.contains(&tool.as_str())
            && !SEARCH_TOOLS.contains(&tool.as_str())
            && !HISTORY_TOOLS.contains(&tool.as_str())
            && !matches!(tool.as_str(), "ping" | "shutdown")
        {
            return fail("tool not enabled in isolated preview");
        }
        let job = Job {
            id: approval.as_ref().map_or_else(Uuid::new_v4, |r| r.id),
            tool: tool.clone(),
            args,
            review_once: approval.is_some() && tool == "start_process",
        };
        let id = job.id;
        let snapshot = {
            let i = self.inner.lock().unwrap();
            let Some(d) = i.devices.get(&device).filter(|d| d.scope == access.scope) else {
                return fail("device not paired, revoked or offline");
            };
            d.conn.as_ref().and_then(|c| c.runtime.clone())
        };
        let prepare = |i: &mut Inner| -> std::result::Result<Connection, Value> {
            if !i.healthy {
                return Err(fail("persistent state or audit unavailable"));
            }
            let conn = i
                .devices
                .get(&device)
                .filter(|d| {
                    d.scope == access.scope
                        && !d.revoked
                        && d.wire_ready()
                        && (d.allows(&access) || (owner_shutdown && tool == "shutdown"))
                })
                .and_then(|d| d.conn.clone().map(|c| (c, d.binding_stamp())));
            let Some((c, binding_stamp)) = conn else {
                audit_for(
                    i,
                    access.scope,
                    Some(device),
                    "tool_call",
                    Some(&tool),
                    "denied_unavailable",
                );
                return Err(fail("device not paired, revoked or offline"));
            };
            // Runtime transport has its own fixed capability set and no
            // legacy review authority or owner-shutdown Job.
            if c.scope != access.scope {
                return Err(fail("device not paired, revoked or offline"));
            }
            if c.runtime.is_some()
                && (!full_runtime_tool(&tool, &job.args) || approval.is_some() || owner_shutdown)
            {
                return Err(fail("tool unavailable in current full-account runtime"));
            }
            if c.runtime != snapshot {
                return Err(fail("device connection changed; nothing ran"));
            }
            // Legacy persistent tool history has no grant epoch yet. Full-runtime
            // OS-user devices keep strictly per-connection in-memory history scoped
            // to the active grant, so they never leak pre-binding history.
            if binding_stamp.is_some()
                && c.runtime.is_none()
                && HISTORY_TOOLS.contains(&tool.as_str())
            {
                return Err(fail(
                    "bound device history is unavailable pending grant-scoped native history",
                ));
            }
            if approval
                .as_ref()
                .is_some_and(|r| r.generation != c.generation)
            {
                return Err(fail("review invalidated by device reconnect; nothing ran"));
            }
            if i.calls.contains_key(&id) {
                return Err(fail("call ID already used; nothing ran"));
            }
            if i.calls.values().filter(|r| r.scope == access.scope).count() >= 512 {
                let oldest = i
                    .calls
                    .values()
                    .filter(|r| r.scope == access.scope && r.terminal())
                    .min_by_key(|r| (r.created, r.id))
                    .map(|r| r.id);
                let Some(old) = oldest else {
                    return Err(fail("remote queue capacity reached"));
                };
                if let Some(db) = &i.db {
                    let removed = match access.scope {
                        Scope::Fixture => db.delete_call(old),
                        Scope::Tenant(account) => db.tenant_delete_call(account, old),
                    };
                    if removed.is_err() {
                        return Err(fail("could not prune call history"));
                    }
                }
                i.calls.remove(&old);
            }
            // Shared memory pressure must never evict another account's
            // retained calls. Return the generic service-capacity error.
            if self.tenant && i.calls.len() >= 8192 {
                return Err(fail("remote queue capacity reached"));
            }
            let mut record = RecordedCall::new(id, device, tool.clone());
            record.binding_stamp = binding_stamp;
            if !Self::remember(
                i,
                OwnedCall {
                    scope: access.scope,
                    record,
                },
            ) {
                return Err(fail("could not persist call; not dispatched"));
            };
            Ok(c)
        };
        let prepared = if let Some(stamp) = snapshot.as_ref() {
            self.with_current_runtime(stamp, |i| Some(prepare(i)))
                .unwrap_or_else(|| Err(fail("device runtime authorization unavailable")))
        } else {
            self.with_current_access(&access, prepare)
                .unwrap_or_else(|| Err(fail("device authorization unavailable")))
        };
        let c = match prepared {
            Ok(c) => c,
            Err(error) => return error,
        };
        let relay = self.clone();
        let (final_tx, mut final_rx) = oneshot::channel();
        let actor = access.clone();
        tokio::spawn(async move {
            let result = relay.run_call(device, tool, job, c, actor).await;
            let _ = final_tx.send(result);
        });
        match tokio::time::timeout(Duration::from_millis(500), &mut final_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => {
                fail("call worker stopped; execution outcome uncertain; do not retry automatically")
            }
            Err(_) => {
                let defer = |i: &mut Inner| {
                    let Some(mut c) = i
                        .calls
                        .get(&id)
                        .filter(|c| c.scope == access.scope)
                        .cloned()
                    else {
                        return fail("call record unavailable");
                    };
                    if i.devices.get(&device).is_none_or(|d| {
                        d.scope != access.scope
                            || d.revoked
                            || !d.wire_ready()
                            || !d.call_binding_matches(&c)
                            || c.device != device
                    }) {
                        return fail(
                            "device revoked or authorization changed; execution may be uncertain; not retried",
                        );
                    }
                    c.deferred = true;
                    let result = c.as_tool_result();
                    if !Self::remember(i, c) {
                        return fail(
                            "could not persist deferred state; execution may be in progress; do not retry automatically",
                        );
                    };
                    result
                };
                if let Some(stamp) = snapshot.as_ref() {
                    self.with_current_runtime(stamp, |i| Some(defer(i))).unwrap_or_else(|| fail("device runtime authorization changed; execution may be uncertain; not retried"))
                } else {
                    self.with_current_access(&access, defer).unwrap_or_else(|| {
                        fail(
                            "device authorization changed; execution may be uncertain; not retried",
                        )
                    })
                }
            }
        }
    }
    async fn run_call(
        &self,
        device: Uuid,
        tool: String,
        job: Job,
        c: Connection,
        access: Access,
    ) -> Value {
        let id = job.id;
        let (tx, rx) = oneshot::channel();
        let result = tokio::time::timeout(Duration::from_secs(10), async {
            if c.runtime
                .as_ref()
                .is_some_and(|stamp| self.with_current_runtime(stamp, |_| Some(())).is_none())
            {
                return Err(());
            }
            if c.scope != access.scope
                || (c.runtime.is_none()
                    && self.with_current_access(&access, |i| {
                        i.devices.get(&device).is_some_and(|d| {
                            d.scope == access.scope
                                && !d.revoked
                                && d.conn.as_ref().is_some_and(|current| {
                                    current.generation == c.generation
                                        && current.scope == access.scope
                                })
                        })
                    }) != Some(true))
            {
                return Err(());
            }
            c.queue
                .send(Dispatch {
                    access: access.clone(),
                    job,
                    reply: tx,
                })
                .await
                .map_err(|_| ())?;
            rx.await.map_err(|_| ())
        })
        .await;
        let result = match result {
            Ok(Ok(v)) => v,
            _ => fail("agent disconnected or timed out; outcome may be uncertain; not retried"),
        };
        if let Some(stamp) = c.runtime.as_ref() {
            // Never persist or return a runtime reply after selected client
            // authorization/generation changes. The generic uncertain result
            // carries no peer output even when side effects already occurred.
            let mut value = Some(result);
            if let Some(done) = self.with_current_runtime(stamp, |i| {
                Some(Self::finish_call(
                    i,
                    device,
                    &tool,
                    id,
                    &c,
                    value.take().unwrap(),
                    true,
                ))
            }) {
                return done;
            }
            let mut i = self.inner.lock().unwrap();
            return Self::finish_call(
                &mut i,
                device,
                &tool,
                id,
                &c,
                fail("runtime authorization changed"),
                false,
            );
        }
        let mut value = Some(result);
        if let Some(done) = self.with_current_access(&access, |i| {
            Self::finish_call(i, device, &tool, id, &c, value.take().unwrap(), true)
        }) {
            return done;
        }
        Self::finish_call(
            &mut self.inner.lock().unwrap(),
            device,
            &tool,
            id,
            &c,
            fail("device authorization changed"),
            false,
        )
    }
    fn finish_call(
        i: &mut Inner,
        device: Uuid,
        tool: &str,
        id: Uuid,
        c: &Connection,
        result: Value,
        authorization_current: bool,
    ) -> Value {
        let Some(mut record) = i.calls.get(&id).filter(|r| r.scope == c.scope).cloned() else {
            return fail("call record unavailable");
        };
        let still = i
            .devices
            .get(&device)
            .filter(|d| {
                d.scope == c.scope
                    && !d.revoked
                    && d.wire_ready()
                    && d.call_binding_matches(&record)
                    && record.device == device
            })
            .and_then(|d| d.conn.as_ref())
            .is_some_and(|q| {
                q.scope == c.scope && q.generation == c.generation && q.runtime == c.runtime
            });
        let result = if still && authorization_current {
            result
        } else {
            fail("device revoked or disconnected before result delivery; not retried")
        };
        let encoded = serde_json::to_vec(&result)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        let result = if encoded <= 1024 * 1024 {
            result
        } else {
            fail("result exceeds preview retention bound; command was not repeated")
        };
        record.status = if result["isError"] == true {
            "failed".into()
        } else {
            "completed".into()
        };
        record.result = Some(result.clone());
        let saved = Self::remember(i, record);
        audit(
            i,
            Some(device),
            "tool_call",
            Some(tool),
            if saved && result["isError"] != true {
                "completed"
            } else {
                "failed"
            },
        );
        if tool == "shutdown" && saved && result["isError"] != true {
            if let Some(d) = i.devices.get_mut(&device).filter(|d| d.scope == c.scope) {
                if let Some(conn) = d.conn.take() {
                    let _ = conn.stop.send(ConnectionStop::Shutdown);
                }
            }
            audit(i, Some(device), "agent_connection", None, "offline");
        }
        if saved && (c.runtime.is_none() || i.healthy) {
            result
        } else {
            fail("call executed but result could not be retained; do not retry automatically")
        }
    }
}
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
fn web_asset(mime: &'static str, body: impl IntoResponse) -> Response {
    (
        [
            ("content-type", mime),
            ("cache-control", "no-store"),
            ("content-security-policy", CSP),
            ("x-content-type-options", "nosniff"),
        ],
        body,
    )
        .into_response()
}
// The country code is only a presentation hint. It never selects an
// account, an installer URL, or an access policy. Do not reflect the header.
fn regional_language(headers: &HeaderMap) -> Option<&'static str> {
    let mut values = headers.get_all("cf-ipcountry").iter();
    let code = values.next()?.as_bytes();
    if values.next().is_some() || code.len() != 2 || !code.iter().all(u8::is_ascii_uppercase) {
        return None;
    }
    match code {
        b"XX" => None,
        b"CN" | b"HK" | b"MO" | b"TW" => Some("zh-CN"),
        _ => Some("en"),
    }
}

pub(crate) async fn dashboard(headers: HeaderMap) -> Response {
    const HTML: &str = include_str!("../web/index.html");
    const MIME: &str = "text/html; charset=utf-8";
    let release_origin = ai_commander_protocol::official_update::OFFICIAL_ORIGIN;
    let repository = crate::support::project_repository();
    let mut attributes = format!(
        "data-release-origin=\"{release_origin}\" data-release-repository=\"{repository}\" "
    );
    if let Some(language) = regional_language(&headers) {
        attributes.push_str(&format!("data-regional-language=\"{language}\" "));
    }
    web_asset(
        MIME,
        HTML.replacen("<html ", &format!("<html {attributes}"), 1),
    )
}
async fn dashboard_css(headers: HeaderMap) -> Response {
    dashboard_assets::CSS.respond(&headers)
}
async fn dashboard_js(headers: HeaderMap) -> Response {
    dashboard_assets::JS.respond(&headers)
}
async fn dashboard_icon() -> Response {
    web_asset("image/svg+xml", include_str!("../assets/ai-commander.svg"))
}
async fn dashboard_theme_init() -> Response {
    web_asset(
        "text/javascript; charset=utf-8",
        include_str!("../web/theme-init.js"),
    )
}
async fn reject_install_head() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}

// Release activation pins all four exact, independently verified script
// bodies together. No environmental toggle, arbitrary locale/path parameter,
// redirect, or partial release may enable these aliases.
#[derive(Clone, Copy)]
struct LocalizedInstallers {
    linux_zh: &'static str,
    linux_en: &'static str,
    windows_zh: &'static str,
    windows_en: &'static str,
}
const LINUX_V030_ZH_SCRIPT: &str = concat!(
    "#!/bin/sh\nAIC_INSTALL_LOCALE=zh\n",
    include_str!("../scripts/install-remote-linux-v0.3.0.sh"),
);
const LINUX_V030_EN_SCRIPT: &str = concat!(
    "#!/bin/sh\nAIC_INSTALL_LOCALE=en\n",
    include_str!("../scripts/install-remote-linux-v0.3.0.sh"),
);
const WINDOWS_V030_ZH_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.3.0.ps1"),
    "\n} -Locale zh\n"
);
const WINDOWS_V030_EN_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.3.0.ps1"),
    "\n} -Locale en\n"
);
const LOCALIZED_INSTALLERS: Option<LocalizedInstallers> = Some(LocalizedInstallers {
    linux_zh: LINUX_V030_ZH_SCRIPT,
    linux_en: LINUX_V030_EN_SCRIPT,
    windows_zh: WINDOWS_V030_ZH_SCRIPT,
    windows_en: WINDOWS_V030_EN_SCRIPT,
});

fn localized_script(script: &'static str) -> axum::routing::MethodRouter {
    get(move |uri: axum::http::Uri| async move {
        if uri.query().is_some() {
            return StatusCode::BAD_REQUEST.into_response();
        }
        web_asset("text/plain; charset=utf-8", script)
    })
    .head(reject_install_head)
}

fn merge_localized_install_routes(
    router: Router,
    mcp: Router,
    release: Option<LocalizedInstallers>,
) -> Router {
    // The protected MCP fallback must remain the final merge. In
    // particular an empty dormant router must not replace its status.
    if release.is_some() {
        router.merge(localized_install_router(release)).merge(mcp)
    } else {
        router.merge(mcp)
    }
}

fn localized_install_router(release: Option<LocalizedInstallers>) -> Router {
    let Some(release) = release else {
        return Router::new();
    };
    Router::new()
        .route("/install/zh/linux.sh", localized_script(release.linux_zh))
        .route("/install/en/linux.sh", localized_script(release.linux_en))
        .route(
            "/install/zh/windows.ps1",
            localized_script(release.windows_zh),
        )
        .route(
            "/install/en/windows.ps1",
            localized_script(release.windows_en),
        )
}

#[cfg(test)]
mod localized_install_tests {
    use super::*;

    #[tokio::test]
    async fn localized_install_aliases_exact_and_fail_closed() {
        let scripts = LocalizedInstallers {
            linux_zh: "# synthetic fixed linux zh\n",
            linux_en: "# synthetic fixed linux en\n",
            windows_zh: "# synthetic fixed windows zh\n",
            windows_en: "# synthetic fixed windows en\n",
        };
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        for release in [None, Some(scripts)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                axum::serve(listener, localized_install_router(release))
                    .await
                    .unwrap();
            });
            for (path, script) in [
                ("/install/zh/linux.sh", scripts.linux_zh),
                ("/install/en/linux.sh", scripts.linux_en),
                ("/install/zh/windows.ps1", scripts.windows_zh),
                ("/install/en/windows.ps1", scripts.windows_en),
            ] {
                let url = format!("{origin}{path}");
                let response = client.get(&url).send().await.unwrap();
                if release.is_some() {
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(
                        response.headers()["content-type"],
                        "text/plain; charset=utf-8"
                    );
                    assert_eq!(response.headers()["cache-control"], "no-store");
                    assert_eq!(response.text().await.unwrap(), script);
                    assert_eq!(
                        client.head(&url).send().await.unwrap().status(),
                        StatusCode::METHOD_NOT_ALLOWED
                    );
                    assert_eq!(
                        client.post(&url).send().await.unwrap().status(),
                        StatusCode::METHOD_NOT_ALLOWED
                    );
                    assert_eq!(
                        client
                            .get(format!("{url}?locale=other"))
                            .send()
                            .await
                            .unwrap()
                            .status(),
                        StatusCode::BAD_REQUEST
                    );
                } else {
                    assert_eq!(response.status(), StatusCode::NOT_FOUND);
                }
            }
            for path in [
                "/install/other/linux.sh",
                "/install/zh/linux.sh/extra",
                "/install/zh/Windows.ps1",
                "/install/zh/windows-repair.ps1",
            ] {
                assert_eq!(
                    client
                        .get(format!("{origin}{path}"))
                        .send()
                        .await
                        .unwrap()
                        .status(),
                    StatusCode::NOT_FOUND
                );
            }
            server.abort();
        }
    }

    #[tokio::test]
    async fn localized_routes_preserve_existing_protected_fallback() {
        let scripts = LocalizedInstallers {
            linux_zh: "# zh\n",
            linux_en: "# en\n",
            windows_zh: "# zh win\n",
            windows_en: "# en win\n",
        };
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        for release in [None, Some(scripts)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let protected = Router::new().fallback(|| async { StatusCode::UNAUTHORIZED });
            let app = merge_localized_install_routes(Router::new(), protected, release);
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            for path in ["/install/unknown/linux.sh", "/install/zh/linux.sh/extra"] {
                assert_eq!(
                    client
                        .get(format!("{origin}{path}"))
                        .send()
                        .await
                        .unwrap()
                        .status(),
                    StatusCode::UNAUTHORIZED
                );
            }
            assert_eq!(
                client
                    .get(format!("{origin}/install/zh/linux.sh"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                if release.is_some() {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
            server.abort();
        }
    }
}
async fn install_linux() -> Response {
    web_asset(
        "text/plain; charset=utf-8",
        include_str!("../scripts/install-remote-linux.sh"),
    )
}
async fn install_linux_current() -> Response {
    web_asset(
        "text/plain; charset=utf-8",
        include_str!("../scripts/install-remote-linux-v0.2.0.sh"),
    )
}
async fn install_linux_v022() -> Response {
    web_asset(
        "text/plain; charset=utf-8",
        include_str!("../scripts/install-remote-linux-v0.2.2.sh"),
    )
}
async fn install_linux_v023() -> Response {
    web_asset(
        "text/plain; charset=utf-8",
        include_str!("../scripts/install-remote-linux-v0.2.3.sh"),
    )
}
async fn install_linux_v030() -> Response {
    web_asset(
        "text/plain; charset=utf-8",
        include_str!("../scripts/install-remote-linux-v0.3.0.sh"),
    )
}
async fn install_windows() -> Response {
    web_asset(
        "text/plain; charset=utf-8",
        include_str!("../scripts/install-remote-windows.ps1"),
    )
}
// A script block invocation preserves the installer's existing parameter
// binding and local scope when the readable route is pasted as irm | iex.
// The versioned raw script remains byte-for-byte unchanged.
const WINDOWS_PIPE_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.2.0.ps1"),
    "\n}\n"
);
async fn install_windows_pipe() -> Response {
    web_asset("text/plain; charset=utf-8", WINDOWS_PIPE_SCRIPT)
}
const WINDOWS_V021_PIPE_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.2.1.ps1"),
    "\n}\n"
);
const WINDOWS_V021_REPAIR_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.2.1.ps1"),
    "\n} -RepairStartup\n"
);
async fn install_windows_v021_pipe() -> Response {
    web_asset("text/plain; charset=utf-8", WINDOWS_V021_PIPE_SCRIPT)
}
async fn install_windows_v021_repair() -> Response {
    web_asset("text/plain; charset=utf-8", WINDOWS_V021_REPAIR_SCRIPT)
}
const WINDOWS_V022_PIPE_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.2.2.ps1"),
    "\n}\n"
);
const WINDOWS_V022_REPAIR_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.2.2.ps1"),
    "\n} -RepairStartup\n"
);
async fn install_windows_v022_pipe() -> Response {
    web_asset("text/plain; charset=utf-8", WINDOWS_V022_PIPE_SCRIPT)
}
async fn install_windows_v022_repair() -> Response {
    web_asset("text/plain; charset=utf-8", WINDOWS_V022_REPAIR_SCRIPT)
}
const WINDOWS_V023_PIPE_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.2.3.ps1"),
    "\n}\n"
);
const WINDOWS_V023_REPAIR_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.2.3.ps1"),
    "\n} -RepairStartup\n"
);
const WINDOWS_V030_PIPE_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.3.0.ps1"),
    "\n}\n"
);
const WINDOWS_V030_REPAIR_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.3.0.ps1"),
    "\n} -RepairStartup\n"
);
// Stable channel is independent of Cargo/package version. Advance these
// pins only after the formal release and its immutable script are verified.
const WINDOWS_RELEASE_VERSION: &str = "v0.3.0";
const WINDOWS_RELEASE_INSTALLER_SHA256: &str =
    "cb5a9e0d1d100d5b689c28816a2ff70c54f16569042c78ec844bc2de7ad3b2cd";
const LINUX_RELEASE_VERSION: &str = "v0.3.0";
const LINUX_RELEASE_INSTALLER_SHA256: &str =
    "deb7e6c3323b1a985189e981b85629004849a350c63e618629c0911d8e698f0b";

fn release_metadata(version: &'static str, pin: &'static str, script: &'static str) -> Response {
    use sha2::{Digest, Sha256};
    let headers = [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
    ];
    // A source/package mismatch must not advertise an installable release.
    // Metadata contains no account state, credentials or caller-selected URL.
    if format!("{:x}", Sha256::digest(script.as_bytes())) != pin {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            headers,
            Json(json!({"error":"release_metadata_unavailable"})),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        headers,
        Json(json!({"version":version,"installer_sha256":pin})),
    )
        .into_response()
}
async fn windows_release_metadata() -> Response {
    release_metadata(
        WINDOWS_RELEASE_VERSION,
        WINDOWS_RELEASE_INSTALLER_SHA256,
        WINDOWS_V030_PIPE_SCRIPT,
    )
}
async fn linux_release_metadata() -> Response {
    release_metadata(
        LINUX_RELEASE_VERSION,
        LINUX_RELEASE_INSTALLER_SHA256,
        include_str!("../scripts/install-remote-linux-v0.3.0.sh"),
    )
}
async fn install_windows_v023_pipe() -> Response {
    web_asset("text/plain; charset=utf-8", WINDOWS_V023_PIPE_SCRIPT)
}
async fn install_windows_v023_repair() -> Response {
    web_asset("text/plain; charset=utf-8", WINDOWS_V023_REPAIR_SCRIPT)
}
async fn install_windows_v030_pipe() -> Response {
    web_asset("text/plain; charset=utf-8", WINDOWS_V030_PIPE_SCRIPT)
}
async fn install_windows_v030_repair() -> Response {
    web_asset("text/plain; charset=utf-8", WINDOWS_V030_REPAIR_SCRIPT)
}
async fn install_linux_v010() -> Response {
    web_asset(
        "text/plain; charset=utf-8",
        include_str!("../scripts/install-remote-linux-v0.1.0.sh"),
    )
}
const WINDOWS_V010_PIPE_SCRIPT: &str = concat!(
    "& {\n",
    include_str!("../scripts/install-remote-windows-v0.1.0.ps1"),
    "\n}\n"
);
async fn install_windows_v010() -> Response {
    web_asset("text/plain; charset=utf-8", WINDOWS_V010_PIPE_SCRIPT)
}
async fn admin_session_status(State(s): State<Relay>, h: HeaderMap) -> Response {
    let mut value = if s.tenant {
        let mock = s
            .admin_session
            .as_ref()
            .is_some_and(|(_, login)| login.is_mock());
        let registration = s
            .pairing_issuer
            .as_ref()
            .is_some_and(|issuer| issuer.account_registration_enabled());
        match s
            .pairing_issuer
            .as_ref()
            .and_then(|issuer| issuer.browser_principal(&h))
        {
            Some(p) => {
                json!({"mode":"oidc","authenticated":true,"csrf":p.csrf(),"mock":mock,"account_registration":registration,"email_login":true,
                "account_type":if p.is_local() {"email"}else{"google"},
                "authorized_clients":true,
                "google_link_available":p.is_local() && s.admin_session.is_some()})
            }
            None => {
                json!({"mode":"oidc","authenticated":false,"mock":mock,"account_registration":registration,"email_login":true})
            }
        }
    } else if let Some((_, login)) = &s.admin_session {
        match login.csrf(&h) {
            Some(csrf) => {
                json!({"mode":"oidc","authenticated":true,"csrf":csrf,"mock":login.is_mock()})
            }
            None => json!({"mode":"oidc","authenticated":false,"mock":login.is_mock()}),
        }
    } else {
        json!({"mode":"local","authenticated":false})
    };
    if LOCALIZED_INSTALLERS.is_some() && value["authenticated"] == true {
        value["localized_installers"] = json!(true);
    }
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(value),
    )
        .into_response()
}
fn pair_visible(pair: &Pending, scope: Scope, code: &str) -> bool {
    pair.user_code == code
        && pair.deadline > Instant::now()
        && pair.scope.is_none_or(|owner| owner == scope)
}
async fn verify_pair(State(s): State<Relay>, h: HeaderMap, Json(p): Json<Approve>) -> Response {
    let Some(scope) = s.admin_post(&h) else {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    };
    if !s.ensure_scope(scope) {
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization storage unavailable",
        );
    }
    let (name, code, requested) = {
        let mut i = s.inner.lock().unwrap();
        let Some(found) = i
            .pairs
            .values_mut()
            .find(|pair| pair_visible(pair, scope, &p.user_code))
        else {
            return status(StatusCode::NOT_FOUND, "pairing code expired or invalid");
        };
        if found.requested_access.is_some()
            && (p.selected_client_id.is_some() || !p.extra.is_empty())
        {
            return status(StatusCode::BAD_REQUEST, "invalid full pairing verification");
        }
        // The anonymous native PKCE code is initially unowned. First
        // authenticated verification claims it immutably for that account.
        found.scope = Some(scope);
        (
            found.name.clone(),
            found.user_code.clone(),
            found.requested_access,
        )
    };
    if let Some(requested) = requested {
        Json(json!({"device_name": name, "user_code": code, "requested_access": requested}))
            .into_response()
    } else {
        Json(json!({"device_name": name, "user_code": code})).into_response()
    }
}
async fn pending_reviews(State(s): State<Relay>, h: HeaderMap) -> Response {
    let Some(scope) = s.admin_get(&h) else {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    };
    let i = s.inner.lock().unwrap();
    Json(json!(i.reviews.iter().filter_map(|(id,r)|{
        if r.scope != scope {return None}
        let d=i.devices.get(&r.device)?;
        if d.scope!=scope||d.revoked||r.deadline<=Instant::now()||r.generation.is_some_and(|generation|d.conn.as_ref().is_none_or(|c|c.scope!=scope||c.generation!=generation)){return None}
        Some(json!({"review_id":id,"device_name":d.display_name(),"device_id":r.device,"tool_name":r.tool,"arguments":r.args,"summary":r.summary}))
    }).collect::<Vec<_>>())).into_response()
}
// Match names deterministically without changing their display spelling.
fn device_name_key(raw: &str) -> String {
    raw.trim().to_lowercase()
}
fn checked_alias(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.chars().count() > 64
        || raw.chars().any(|c| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
        || raw.parse::<Uuid>().is_ok()
    {
        return None;
    }
    Some(raw.to_owned())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameDevice {
    device_id: Uuid,
    alias: Value,
}
async fn rename_device(
    State(s): State<Relay>,
    h: HeaderMap,
    Json(p): Json<RenameDevice>,
) -> Response {
    let Some(scope) = s.admin_post(&h) else {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    };
    let alias = match &p.alias {
        Value::Null => None,
        Value::String(raw) => match checked_alias(raw) {
            Some(alias) => Some(alias),
            None => return status(StatusCode::BAD_REQUEST, "invalid device alias"),
        },
        _ => return status(StatusCode::BAD_REQUEST, "invalid device alias"),
    };
    let mut i = s.inner.lock().unwrap();
    let Some(device) = i
        .devices
        .get(&p.device_id)
        .filter(|d| d.scope == scope && !d.revoked)
    else {
        return status(StatusCode::NOT_FOUND, "unknown device");
    };
    if !i.healthy {
        return status(StatusCode::SERVICE_UNAVAILABLE, "state unavailable");
    }
    if device.alias == alias {
        return private_json(json!({"renamed": true, "device_id": p.device_id}));
    }
    if let Some(alias) = &alias {
        let key = device_name_key(alias);
        if i.devices.iter().any(|(id, d)| {
            *id != p.device_id && d.scope == scope && !d.revoked && d.matches_name(&key)
        }) {
            return status(StatusCode::CONFLICT, "device name already in use");
        }
    }
    if let Some(db) = &i.db {
        let account = match scope {
            Scope::Fixture => None,
            Scope::Tenant(account) => Some(account),
        };
        if !matches!(
            db.save_device_alias(account, p.device_id, alias.as_deref()),
            Ok(true)
        ) {
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not persist device alias",
            );
        }
    } else if s.tenant {
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "persistent state unavailable",
        );
    }
    i.devices
        .get_mut(&p.device_id)
        .expect("validated device")
        .alias = alias;
    private_json(json!({"renamed":true,"device_id":p.device_id}))
}
async fn disconnect_device(
    State(s): State<Relay>,
    h: HeaderMap,
    Json(p): Json<Revoke>,
) -> Response {
    let Some(scope) = s.admin_post(&h) else {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    };
    {
        let mut i = s.inner.lock().unwrap();
        let Some(device) = i.devices.get(&p.device_id).filter(|d| d.scope == scope) else {
            if s.tenant {
                return status(StatusCode::NOT_FOUND, "unknown device");
            }
            return Json(fail("device not paired, revoked or offline")).into_response();
        };
        if device.binding.is_some() {
            let Some(conn) = i
                .devices
                .get_mut(&p.device_id)
                .filter(|d| d.scope == scope && !d.revoked && d.wire_ready())
                .and_then(|d| d.conn.take())
                .filter(|c| c.scope == scope && c.runtime.is_some())
            else {
                return Json(fail("device not paired, revoked or offline")).into_response();
            };
            let _ = conn.stop.send(ConnectionStop::Shutdown);
            audit_for(
                &mut i,
                scope,
                Some(p.device_id),
                "agent_connection",
                None,
                "offline",
            );
            return Json(ok("device disconnected")).into_response();
        }
    }
    Json(
        s.dispatch_inner_scoped(
            p.device_id,
            "shutdown".into(),
            json!({}),
            None,
            Access {
                scope,
                client: None,
            },
            true,
        )
        .await,
    )
    .into_response()
}
async fn oauth_metadata(State(s): State<Relay>) -> Response {
    match &s.oauth {
        Some(oauth) => oauth.metadata(),
        None => status(StatusCode::NOT_FOUND, "OAuth is not configured"),
    }
}
// Authenticated metadata is inserted by the resource layer, never parsed
// from caller-supplied MCP arguments, headers or client/session labels.
#[derive(Clone)]
struct AuthenticatedClient(Access);

async fn owner_gate(State(s): State<Relay>, mut req: Request, next: Next) -> Response {
    if let Some(oauth) = &s.oauth {
        let browser_token = bearer(req.headers()).is_some_and(|token| {
            if s.tenant {
                // The old OIDC browser lookup is legacy-schema-only. Tenant
                // mode must use its own exact, fail-closed browser principal.
                s.pairing_issuer
                    .as_ref()
                    .is_none_or(|issuer| issuer.browser_token_known(token))
            } else {
                s.admin_session
                    .as_ref()
                    .is_some_and(|(_, login)| login.is_browser_token(token))
            }
        });
        if s.owner(req.headers()) || s.known_device_token(req.headers()) || browser_token {
            return oauth.invalid();
        }
        let access = if s.tenant {
            if !oauth.tenant_enabled() {
                return oauth.invalid();
            }
            match oauth.authorize_tenant(bearer(req.headers())).await {
                Ok(principal) => Access {
                    scope: Scope::Tenant(principal.account_id()),
                    client: Some(principal.client_id().to_owned()),
                },
                Err(response) => return response,
            }
        } else {
            if oauth.tenant_enabled() {
                return oauth.invalid();
            }
            match oauth.authorize(bearer(req.headers())).await {
                Ok(client) => Access {
                    scope: Scope::Fixture,
                    client,
                },
                Err(response) => return response,
            }
        };
        if !s.ensure_scope(access.scope) {
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization storage unavailable",
            );
        }
        req.extensions_mut().insert(AuthenticatedClient(access));
        return next.run(req).await;
    }
    if s.tenant || !s.owner(req.headers()) {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    }
    req.extensions_mut()
        .insert(AuthenticatedClient(Access::fixture(None)));
    next.run(req).await
}
async fn start(State(s): State<Relay>, Json(p): Json<StartPair>) -> Response {
    if p.name.trim().is_empty()
        || p.name.len() > 128
        || p.code_challenge.len() != 43
        || !p
            .code_challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return status(StatusCode::BAD_REQUEST, "invalid pairing request");
    }
    let mut i = s.inner.lock().unwrap();
    if p.requested_access.is_some() {
        if !p.extra.is_empty() {
            return status(
                StatusCode::BAD_REQUEST,
                "invalid full pairing request fields",
            );
        }
        if s.pairing_issuer.is_none() || s.admin_session.is_none() || i.db.is_none() || !i.healthy {
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "full pairing requires verified owner and persistent authorization storage",
            );
        }
    }
    i.pairs.retain(|_, p| p.deadline > Instant::now());
    if i.pairs.len() >= 128 {
        return status(StatusCode::TOO_MANY_REQUESTS, "pairing capacity reached");
    }
    let dc = secret();
    let uc = (0..8)
        .map(|_| Uuid::new_v4().simple().to_string()[..12].to_uppercase())
        .find(|code| !i.pairs.values().any(|pair| pair.user_code == *code));
    let Some(uc) = uc else {
        return status(StatusCode::SERVICE_UNAVAILABLE, "pairing code unavailable");
    };
    i.pairs.insert(
        dc.clone(),
        Pending {
            scope: None,
            name: p.name,
            challenge: p.code_challenge,
            user_code: uc.clone(),
            deadline: Instant::now() + Duration::from_secs(300),
            approved: false,
            requested_access: p.requested_access,
            selected_client_id: None,
        },
    );
    let mut response = json!({"device_code":dc,"user_code":uc,"expires_in":300,"interval":2});
    if let Some(mode) = p.requested_access {
        response["requested_access"] = json!(mode);
    }
    Json(response).into_response()
}
async fn approve(State(s): State<Relay>, h: HeaderMap, Json(p): Json<Approve>) -> Response {
    let Some(scope) = s.admin_post(&h) else {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    };
    if !s.ensure_scope(scope) {
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization storage unavailable",
        );
    }
    // Inspect mode under relay lock, then release it before acquiring issuer.
    let requested = {
        let i = s.inner.lock().unwrap();
        let Some(pair) = i
            .pairs
            .values()
            .find(|pair| pair_visible(pair, scope, &p.user_code))
        else {
            return status(StatusCode::NOT_FOUND, "pairing code expired or invalid");
        };
        pair.requested_access
    };
    if let Some(mode) = requested {
        if p.selected_client_id.is_some() {
            return status(
                StatusCode::BAD_REQUEST,
                "device pairing does not accept client selection",
            );
        }
        let scope_confirmed = match mode {
            crate::wire::AccessMode::FullCurrentAccountV1 => p.extra.is_empty(),
            crate::wire::AccessMode::FullLinuxRootV1 => {
                p.extra.len() == 1
                    && p.extra.get("requested_access").and_then(Value::as_str)
                        == Some(mode.as_str())
            }
        };
        if !scope_confirmed {
            return status(
                StatusCode::BAD_REQUEST,
                "invalid or unconfirmed full pairing approval scope",
            );
        }
        let mut i = s.inner.lock().unwrap();
        if !i.healthy || i.db.is_none() {
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "persistent authorization storage unavailable",
            );
        }
        let Some(pair) = i.pairs.values_mut().find(|pair| {
            pair_visible(pair, scope, &p.user_code) && pair.requested_access == Some(mode)
        }) else {
            return status(StatusCode::NOT_FOUND, "pairing code expired or invalid");
        };
        if pair.approved {
            return Json(json!({"approved":true,"requested_access":mode})).into_response();
        }
        pair.scope = Some(scope);
        pair.approved = true;
        audit_for(
            &mut i,
            scope,
            None,
            "pairing_approval",
            None,
            "approved_full_pending",
        );
        if !i.healthy {
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "persistent authorization storage unavailable",
            );
        }
        return Json(json!({"approved":true,"requested_access":mode})).into_response();
    }
    if p.selected_client_id.is_some() {
        return status(
            StatusCode::BAD_REQUEST,
            "legacy pairing does not accept client selection",
        );
    }
    let mut i = s.inner.lock().unwrap();
    let Some(pair) = i
        .pairs
        .values_mut()
        .find(|pair| pair_visible(pair, scope, &p.user_code) && pair.requested_access.is_none())
    else {
        return status(StatusCode::NOT_FOUND, "pairing code expired or invalid");
    };
    pair.scope = Some(scope);
    pair.approved = true;
    audit_for(&mut i, scope, None, "pairing_approval", None, "approved");
    Json(json!({"approved":true})).into_response()
}
async fn poll(State(s): State<Relay>, Json(p): Json<Poll>) -> Response {
    let mut i = s.inner.lock().unwrap();
    let Some(pair) = i.pairs.get(&p.device_code) else {
        return status(StatusCode::NOT_FOUND, "expired or consumed device code");
    };
    if pair.deadline <= Instant::now() {
        i.pairs.remove(&p.device_code);
        return status(StatusCode::GONE, "pairing expired");
    }
    if pair.challenge != challenge(&p.code_verifier) {
        return status(StatusCode::FORBIDDEN, "invalid PKCE proof");
    }
    if pair.requested_access != p.requested_access {
        return status(StatusCode::FORBIDDEN, "pairing access mode mismatch");
    }
    if !pair.approved {
        return status(StatusCode::CONFLICT, "authorization_pending");
    }
    let Some(scope) = pair.scope else {
        return status(StatusCode::FORBIDDEN, "pairing lacks verified owner");
    };
    if let Some(mode) = pair.requested_access {
        if !p.extra.is_empty() {
            return status(StatusCode::BAD_REQUEST, "invalid full pairing poll fields");
        }
        if !i.healthy || i.db.is_none() {
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "persistent authorization storage unavailable",
            );
        }
        let binding =
            match crate::device_binding::DeviceBinding::new_account_mode(Uuid::new_v4(), 1, mode) {
                Ok(binding) => binding,
                Err(_) => {
                    return status(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "invalid durable device binding",
                    );
                }
            };
        let Some(grant) = binding.access_grant() else {
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "invalid durable access grant",
            );
        };
        let name = pair.name.clone();
        let id = Uuid::new_v4();
        let tok = secret();
        let event = Audit {
            time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            device: Some(id),
            event: "pairing".into(),
            tool: None,
            outcome: "completed_full_wire_pending".into(),
        };
        let db = i.db.as_ref().expect("persistent checked");
        let encoded = serde_json::to_string(&event).unwrap();
        let saved = match scope {
            Scope::Fixture => db.insert_full_pending(id, &name, &digest(&tok), &binding, &encoded),
            Scope::Tenant(account) => {
                db.tenant_insert_full_pending(account, id, &name, &digest(&tok), &binding, &encoded)
            }
        };
        if saved.is_err() {
            i.healthy = false;
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not persist pending full pairing",
            );
        }
        i.pairs.remove(&p.device_code);
        i.devices.insert(
            id,
            Device {
                scope,
                name,
                alias: None,
                token_hash: digest(&tok),
                revoked: false,
                conn: None,
                binding: Some(binding),
                platform: None,
            },
        );
        push_audit(&mut i, scope, event);
        return Json(json!({"device_id":id,"device_token":tok,"access_grant":grant}))
            .into_response();
    }
    let pair = i.pairs.remove(&p.device_code).unwrap();
    let id = Uuid::new_v4();
    let tok = secret();
    if !i.healthy {
        return status(StatusCode::SERVICE_UNAVAILABLE, "state unavailable");
    }
    let event = Audit {
        time: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        device: Some(id),
        event: "pairing".into(),
        tool: None,
        outcome: "completed".into(),
    };
    if let Some(db) = &i.db {
        let saved = match scope {
            Scope::Fixture => db.upsert(id, &pair.name, &digest(&tok), false),
            Scope::Tenant(account) => db.tenant_insert_device(
                account,
                id,
                &pair.name,
                &digest(&tok),
                &serde_json::to_string(&event).unwrap(),
            ),
        };
        if saved.is_err() {
            i.healthy = false;
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not persist paired device",
            );
        }
    } else if matches!(scope, Scope::Tenant(_)) {
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "persistent authorization storage unavailable",
        );
    }
    i.devices.insert(
        id,
        Device {
            scope,
            name: pair.name,
            alias: None,
            token_hash: digest(&tok),
            revoked: false,
            conn: None,
            binding: None,
            platform: None,
        },
    );
    if scope == Scope::Fixture {
        audit(&mut i, Some(id), "pairing", None, "completed");
    } else {
        push_audit(&mut i, scope, event);
    }
    Json(json!({"device_id":id,"device_token":tok})).into_response()
}
async fn revoke(State(s): State<Relay>, h: HeaderMap, Json(p): Json<Revoke>) -> Response {
    let Some(scope) = s.admin_post(&h) else {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    };
    let mut i = s.inner.lock().unwrap();
    let Some(prior) = i.devices.get(&p.device_id).filter(|d| d.scope == scope) else {
        return status(StatusCode::NOT_FOUND, "unknown device");
    };
    if !i.healthy {
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not persist device revocation",
        );
    }
    if prior.revoked && matches!(scope, Scope::Tenant(_)) {
        return Json(json!({"revoked":true})).into_response();
    }
    let record = Audit {
        time: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        device: Some(p.device_id),
        event: "device_revoke".into(),
        tool: None,
        outcome: "completed".into(),
    };
    if let Some(db) = &i.db {
        let saved = match scope {
            Scope::Fixture => db.upsert(p.device_id, &prior.name, &prior.token_hash, true),
            Scope::Tenant(account) => db
                .tenant_revoke_owner(
                    account,
                    p.device_id,
                    &serde_json::to_string(&record).unwrap(),
                )
                .and_then(|changed| {
                    ensure!(changed, "device revocation state mismatch");
                    Ok(())
                }),
        };
        if saved.is_err() {
            i.healthy = false;
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not persist device revocation",
            );
        }
    } else if matches!(scope, Scope::Tenant(_)) {
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "persistent authorization storage unavailable",
        );
    }
    let Some(d) = i.devices.get_mut(&p.device_id).filter(|d| d.scope == scope) else {
        return status(StatusCode::NOT_FOUND, "unknown device");
    };
    d.revoked = true;
    if let Some(c) = d.conn.take() {
        let _ = c.stop.send(ConnectionStop::Revoked);
    }
    if scope == Scope::Fixture {
        audit(
            &mut i,
            Some(p.device_id),
            "device_revoke",
            None,
            "completed",
        );
    } else {
        push_audit(&mut i, scope, record);
    }
    Json(json!({"revoked":true})).into_response()
}
async fn device_status(
    State(s): State<Relay>,
    h: HeaderMap,
    Json(p): Json<crate::wire::DeviceStatusRequest>,
) -> Response {
    // An exact old or current device bearer may inquire about that same
    // device. This is not a browser/OAuth authorization or re-pair action.
    let error = |code, msg| {
        let mut response = status(code, msg);
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            "no-store".parse().unwrap(),
        );
        response
    };
    if p.device_id.is_nil() || p.request_id.is_nil() {
        return error(StatusCode::BAD_REQUEST, "invalid device status request");
    }
    let Some(token) = bearer(&h).filter(|v| {
        v.len() == 43
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) else {
        return error(StatusCode::UNAUTHORIZED, "device credential required");
    };
    let hash = digest(token);
    let i = s.inner.lock().unwrap();
    let Some(device) = i
        .devices
        .get(&p.device_id)
        .filter(|d| bool::from(hash.ct_eq(&d.token_hash)))
    else {
        return error(StatusCode::UNAUTHORIZED, "device credential required");
    };
    if !i.healthy {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "device status storage unavailable",
        );
    }
    let Some(db) = &i.db else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "device status requires persistent relay state",
        );
    };
    let durable = match device.scope {
        Scope::Fixture => db.device_revoked(p.device_id, &hash),
        Scope::Tenant(account) => db.tenant_device_revoked(account, p.device_id, &hash),
    };
    let Ok(Some(revoked)) = durable else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "device status storage unavailable",
        );
    };
    // Do not issue an authoritative receipt if durable and memory state
    // disagree. No status-check error is ever evidence of revocation.
    if revoked != device.revoked {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "device status storage unavailable",
        );
    }
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(crate::wire::DeviceStatusReceipt {
            device_id: p.device_id,
            request_id: p.request_id,
            revoked,
        }),
    )
        .into_response()
}
async fn self_revoke(
    State(s): State<Relay>,
    h: HeaderMap,
    Json(p): Json<crate::wire::SelfRevoke>,
) -> Response {
    // Accept only the device's own bearer, even for idempotent confirmation
    // after an earlier durable revocation. No owner or OAuth credential path.
    let Some(token) = bearer(&h).filter(|v| {
        v.len() == 43
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) else {
        return status(StatusCode::UNAUTHORIZED, "device credential required");
    };
    let hash = digest(token);
    let mut i = s.inner.lock().unwrap();
    let Some(scope) = i
        .devices
        .get(&p.device_id)
        .filter(|d| bool::from(hash.ct_eq(&d.token_hash)))
        .map(|d| d.scope)
    else {
        return status(StatusCode::UNAUTHORIZED, "device credential required");
    };
    if !i.healthy {
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "device revocation storage unavailable",
        );
    }
    let Some(db) = &i.db else {
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "device self-logout requires persistent relay state",
        );
    };
    let record = Audit {
        time: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        device: Some(p.device_id),
        event: "device_self_revoke".into(),
        tool: None,
        outcome: "completed".into(),
    };
    let encoded = serde_json::to_string(&record).unwrap();
    let saved = match scope {
        Scope::Fixture => db.revoke_self(p.device_id, &hash, &encoded),
        Scope::Tenant(account) => db.tenant_revoke_self(account, p.device_id, &hash, &encoded),
    };
    let changed = match saved {
        Ok(changed) => changed,
        Err(_) => {
            i.healthy = false;
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not persist device revocation",
            );
        }
    };
    let device = i
        .devices
        .get_mut(&p.device_id)
        .filter(|d| d.scope == scope)
        .expect("checked device");
    device.revoked = true;
    if let Some(c) = device.conn.take() {
        let _ = c.stop.send(ConnectionStop::Revoked);
    }
    if changed {
        push_audit(&mut i, scope, record);
    }
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(crate::wire::SelfRevokeReceipt {
            device_id: p.device_id,
            request_id: p.request_id,
            revoked: true,
        }),
    )
        .into_response()
}

async fn review_decision(
    State(s): State<Relay>,
    h: HeaderMap,
    Json(d): Json<ReviewDecision>,
) -> Response {
    let Some(scope) = s.admin_post(&h) else {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    };
    let review = {
        let mut i = s.inner.lock().unwrap();
        if !i.reviews.get(&d.review_id).is_some_and(|r| {
            r.scope == scope && i.devices.get(&r.device).is_none_or(|d| d.scope == scope)
        }) {
            return status(StatusCode::NOT_FOUND, "review expired or already used");
        }
        let Some(r) = i
            .reviews
            .remove(&d.review_id)
            .filter(|r| r.deadline > Instant::now())
        else {
            return status(StatusCode::NOT_FOUND, "review expired or already used");
        };
        if d.run
            && r.generation.is_some_and(|generation| {
                i.devices
                    .get(&r.device)
                    .filter(|device| device.scope == scope && !device.revoked)
                    .and_then(|device| device.conn.as_ref())
                    .is_none_or(|conn| conn.scope != scope || conn.generation != generation)
            })
        {
            audit(
                &mut i,
                Some(r.device),
                "review",
                Some(&r.tool),
                "invalidated_generation",
            );
            return status(
                StatusCode::CONFLICT,
                "review invalidated by device reconnect; nothing ran",
            );
        }
        audit(
            &mut i,
            Some(r.device),
            "review",
            Some(&r.tool),
            if d.run { "approved" } else { "cancelled" },
        );
        r
    };
    if !d.run {
        return Json(json!({"status":"cancelled","summary":review.summary})).into_response();
    }
    // Consume exactly once. The owner approval never overrides device policy.
    // Terminal review is bound to the original connection and review_id is
    // its durable call ID so that a client can retrieve the exact outcome.
    let result = if let Some(generation) = review.generation {
        let approval = ReviewAuthorization {
            id: d.review_id,
            generation,
        };
        s.dispatch_inner_scoped(
            review.device,
            review.tool,
            review.args,
            Some(approval),
            Access {
                scope,
                client: None,
            },
            false,
        )
        .await
    } else {
        s.dispatch_inner_scoped(
            review.device,
            review.tool,
            review.args,
            None,
            Access {
                scope,
                client: None,
            },
            false,
        )
        .await
    };
    Json(result).into_response()
}
async fn devices(State(s): State<Relay>, h: HeaderMap) -> Response {
    let Some(scope) = s.admin_get(&h) else {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    };
    private_json(s.list_scoped(scope))
}
async fn audit_list(State(s): State<Relay>, h: HeaderMap) -> Response {
    let Some(scope) = s.admin_get(&h) else {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    };
    let i = s.inner.lock().unwrap();
    match audit_rows(&i, scope) {
        Ok(rows) => private_json(json!(rows)),
        Err(_) => status(
            StatusCode::SERVICE_UNAVAILABLE,
            "persistent audit unavailable",
        ),
    }
}
// A snapshot requires a bound full device, exact authenticated current
// bearer, and no ordinary connection. Dormant verify additionally requires
// the original pending marker; runtime never infers readiness from it.
fn bound_full_snapshot(
    i: &Inner,
    id: Uuid,
    token_hash: &[u8; 32],
    require_pending: bool,
) -> Option<(Scope, String, AccessGrant)> {
    if !i.healthy {
        return None;
    }
    let device = i.devices.get(&id)?;
    if device.revoked || device.conn.is_some() || !bool::from(device.token_hash.ct_eq(token_hash)) {
        return None;
    }
    let binding = device.binding.as_ref().filter(|b| {
        if require_pending {
            b.wire_pending()
        } else {
            b.wire_pending() || b.runtime_activated()
        }
    })?;
    Some((
        device.scope,
        binding.exact_client_id().to_owned(),
        binding.access_grant()?,
    ))
}

impl Relay {
    fn with_current_pending_full<R>(
        &self,
        id: Uuid,
        token_hash: &[u8; 32],
        f: impl FnOnce(&mut Inner, &AccessGrant) -> Option<R>,
    ) -> Option<R> {
        self.with_current_bound_full(id, token_hash, true, f)
    }

    fn with_current_bound_full<R>(
        &self,
        id: Uuid,
        token_hash: &[u8; 32],
        require_pending: bool,
        f: impl FnOnce(&mut Inner, &AccessGrant) -> Option<R>,
    ) -> Option<R> {
        // Relay snapshot first, release lock, then issuer -> relay ordering.
        // No mutex crosses a WSS await. Revalidate exact binding and bearer
        // under the same issuer lock used by pairing/revocation.
        let (scope, client, grant) = {
            let i = self.inner.lock().unwrap();
            bound_full_snapshot(&i, id, token_hash, require_pending)?
        };
        if client == crate::device_binding::ACCOUNT_WIDE_CLIENT_ID {
            let mut i = self.inner.lock().unwrap();
            let (current_scope, current_client, current_grant) =
                bound_full_snapshot(&i, id, token_hash, require_pending)?;
            if current_scope != scope || current_client != client || current_grant != grant {
                return None;
            }
            return f(&mut i, &grant);
        }
        self.with_pairing_client_scoped(scope, &client, |_| {
            let mut i = self.inner.lock().unwrap();
            let (current_scope, current_client, current_grant) =
                bound_full_snapshot(&i, id, token_hash, require_pending)?;
            if current_scope != scope || current_client != client || current_grant != grant {
                return None;
            }
            f(&mut i, &grant)
        })
        .ok()
        .flatten()
        .flatten()
    }
}

struct FullHandshakeSlot {
    relay: Relay,
    scope: Scope,
    device: Uuid,
    generation: Uuid,
}
impl Drop for FullHandshakeSlot {
    fn drop(&mut self) {
        let mut i = self.relay.inner.lock().unwrap();
        if i.full_handshake_slots.get(&self.device) == Some(&(self.scope, self.generation)) {
            i.full_handshake_slots.remove(&self.device);
        }
    }
}

async fn full_frame_recv(
    socket: &mut WebSocket,
    deadline: tokio::time::Instant,
) -> Option<FullGrantFrame> {
    let message = tokio::time::timeout_at(deadline, socket.next())
        .await
        .ok()??
        .ok()?;
    let Message::Text(text) = message else {
        return None;
    };
    if text.len() > FULL_GRANT_MAX_FRAME {
        return None;
    }
    let frame: FullGrantFrame = serde_json::from_str(text.as_str()).ok()?;
    frame.valid().then_some(frame)
}
async fn full_frame_send(
    socket: &mut WebSocket,
    deadline: tokio::time::Instant,
    frame: FullGrantFrame,
) -> bool {
    let Ok(text) = serde_json::to_string(&frame) else {
        return false;
    };
    if !frame.valid() || text.len() > FULL_GRANT_MAX_FRAME {
        return false;
    }
    matches!(
        tokio::time::timeout_at(deadline, socket.send(Message::Text(text.into()))).await,
        Ok(Ok(()))
    )
}
async fn full_grant_handshake(s: Relay, id: Uuid, token_hash: [u8; 32], mut socket: WebSocket) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(FULL_GRANT_TIMEOUT_SECS);
    let generation = Uuid::new_v4();
    let Some((scope, grant)) = s.with_current_pending_full(id, &token_hash, |i, grant| {
        if i.full_handshake_slots.contains_key(&id) {
            return None;
        }
        let scope = i.devices.get(&id)?.scope;
        i.full_handshake_slots.insert(id, (scope, generation));
        Some((scope, grant.clone()))
    }) else {
        send_agent_close(&mut socket, 1008, "full grant handshake unavailable").await;
        return;
    };
    let _slot = FullHandshakeSlot {
        relay: s.clone(),
        scope,
        device: id,
        generation,
    };
    let Some(FullGrantFrame::Hello {
        device_id,
        access_grant,
        client_nonce,
    }) = full_frame_recv(&mut socket, deadline).await
    else {
        send_agent_close(&mut socket, 1008, "invalid full grant hello").await;
        return;
    };
    if device_id != id || access_grant != grant {
        send_agent_close(&mut socket, 1008, "full grant mismatch").await;
        return;
    }
    // A revoke or selected OAuth grant change while waiting for Hello must
    // not receive the challenge. Neither branch installs a Connection.
    if s.with_current_pending_full(id, &token_hash, |i, current| {
        (current == &grant && i.full_handshake_slots.get(&id) == Some(&(scope, generation)))
            .then_some(())
    })
    .is_none()
    {
        send_agent_close(&mut socket, 1008, "full grant authorization changed").await;
        return;
    }
    let mut server_nonce = secret();
    while client_nonce == server_nonce {
        server_nonce = secret();
    }
    if !full_frame_send(
        &mut socket,
        deadline,
        FullGrantFrame::Challenge {
            device_id: id,
            access_grant: grant.clone(),
            client_nonce: client_nonce.clone(),
            server_nonce: server_nonce.clone(),
        },
    )
    .await
    {
        return;
    }
    let expected = FullGrantFrame::Confirm {
        device_id: id,
        access_grant: grant.clone(),
        client_nonce: client_nonce.clone(),
        server_nonce: server_nonce.clone(),
    };
    if full_frame_recv(&mut socket, deadline).await.as_ref() != Some(&expected) {
        send_agent_close(&mut socket, 1008, "invalid full grant confirmation").await;
        return;
    }
    if s.with_current_pending_full(id, &token_hash, |i, current| {
        if current != &grant || i.full_handshake_slots.get(&id) != Some(&(scope, generation)) {
            return None;
        }
        // Proof of exact grant negotiation only. No device record mutation,
        // no wire_pending=false, no usable connection, queue or tool call.
        audit(
            i,
            Some(id),
            "full_grant_handshake",
            None,
            "verified_pending",
        );
        i.healthy.then_some(())
    })
    .is_none()
    {
        send_agent_close(&mut socket, 1008, "full grant authorization changed").await;
        return;
    }
    if full_frame_send(
        &mut socket,
        deadline,
        FullGrantFrame::Verified {
            device_id: id,
            access_grant: grant,
            client_nonce,
            server_nonce,
            status: FullGrantStatus::PendingActivation,
        },
    )
    .await
    {
        send_agent_close(&mut socket, 1000, "full grant remains pending activation").await;
    }
}

// Runtime negotiation is a separate authenticated protocol. The peer
// contract is a negotiated readiness claim, not software attestation. Only
// the exact bound generation can publish an actual native Connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AgentWire {
    Legacy,
    Verify,
    Runtime,
}

async fn runtime_frame_recv(
    socket: &mut WebSocket,
    deadline: tokio::time::Instant,
) -> Option<FullRuntimeFrame> {
    let message = tokio::time::timeout_at(deadline, socket.next())
        .await
        .ok()??
        .ok()?;
    let Message::Text(text) = message else {
        return None;
    };
    if text.len() > FULL_RUNTIME_HANDSHAKE_MAX_FRAME {
        return None;
    }
    let frame: FullRuntimeFrame = serde_json::from_str(text.as_str()).ok()?;
    frame.valid().then_some(frame)
}

async fn runtime_frame_send(
    socket: &mut WebSocket,
    deadline: tokio::time::Instant,
    frame: &FullRuntimeFrame,
) -> bool {
    let Ok(text) = serde_json::to_string(frame) else {
        return false;
    };
    if !frame.valid() || text.len() > FULL_RUNTIME_HANDSHAKE_MAX_FRAME {
        return false;
    }
    matches!(
        tokio::time::timeout_at(deadline, socket.send(Message::Text(text.into()))).await,
        Ok(Ok(()))
    )
}

async fn full_runtime_handshake(
    s: Relay,
    id: Uuid,
    token_hash: [u8; 32],
    release_version: Option<String>,
    platform: Option<DevicePlatform>,
    updates: bool,
    mut socket: WebSocket,
) {
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(FULL_RUNTIME_HANDSHAKE_TIMEOUT_SECS);
    let generation = Uuid::new_v4();
    let Some((scope, grant)) = s.with_current_bound_full(id, &token_hash, false, |i, grant| {
        if i.full_handshake_slots.contains_key(&id) {
            return None;
        }
        let scope = i.devices.get(&id)?.scope;
        i.full_handshake_slots.insert(id, (scope, generation));
        Some((scope, grant.clone()))
    }) else {
        send_agent_close(&mut socket, 1008, "full runtime handshake unavailable").await;
        return;
    };
    let slot = FullHandshakeSlot {
        relay: s.clone(),
        scope,
        device: id,
        generation,
    };
    let Some(hello @ FullRuntimeFrame::Hello { .. }) =
        runtime_frame_recv(&mut socket, deadline).await
    else {
        send_agent_close(&mut socket, 1008, "invalid full runtime hello").await;
        return;
    };
    let FullRuntimeFrame::Hello {
        device_id,
        access_grant,
        client_nonce,
        execution_contract,
    } = &hello
    else {
        return;
    };
    if *device_id != id
        || access_grant != &grant
        || *execution_contract != FullRuntimeContract::for_access_mode(grant.mode())
    {
        send_agent_close(&mut socket, 1008, "full runtime grant mismatch").await;
        return;
    }
    let Ok(mut transcript) = FullRuntimeTranscript::begin(&hello) else {
        send_agent_close(&mut socket, 1008, "invalid full runtime transcript").await;
        return;
    };
    if s.with_current_bound_full(id, &token_hash, false, |i, current| {
        (current == &grant && i.full_handshake_slots.get(&id) == Some(&(scope, generation)))
            .then_some(())
    })
    .is_none()
    {
        send_agent_close(&mut socket, 1008, "full runtime authorization changed").await;
        return;
    }
    let mut server_nonce = secret();
    while &server_nonce == client_nonce {
        server_nonce = secret();
    }
    let challenge = FullRuntimeFrame::Challenge {
        device_id: id,
        access_grant: grant.clone(),
        client_nonce: client_nonce.clone(),
        execution_contract: *execution_contract,
        server_nonce: server_nonce.clone(),
        session_generation: generation,
    };
    if transcript.observe(&challenge).is_err()
        || !runtime_frame_send(&mut socket, deadline, &challenge).await
    {
        return;
    }
    let Some(ready @ FullRuntimeFrame::Ready { .. }) =
        runtime_frame_recv(&mut socket, deadline).await
    else {
        send_agent_close(&mut socket, 1008, "invalid full runtime readiness frame").await;
        return;
    };
    if transcript.observe(&ready).is_err() {
        send_agent_close(&mut socket, 1008, "invalid full runtime readiness binding").await;
        return;
    }
    if s.with_current_bound_full(id, &token_hash, false, |i, current| {
        (current == &grant && i.full_handshake_slots.get(&id) == Some(&(scope, generation)))
            .then_some(())
    })
    .is_none()
    {
        send_agent_close(&mut socket, 1008, "full runtime authorization changed").await;
        return;
    }
    let activated = FullRuntimeFrame::Activated {
        device_id: id,
        access_grant: grant.clone(),
        client_nonce: client_nonce.clone(),
        execution_contract: *execution_contract,
        server_nonce: server_nonce.clone(),
        session_generation: generation,
    };
    if transcript.observe(&activated).is_err()
        || !runtime_frame_send(&mut socket, deadline, &activated).await
    {
        return;
    }
    let Some(confirm @ FullRuntimeFrame::ConfirmActive { .. }) =
        runtime_frame_recv(&mut socket, deadline).await
    else {
        send_agent_close(
            &mut socket,
            1008,
            "invalid full runtime activation confirmation",
        )
        .await;
        return;
    };
    if transcript.observe(&confirm).is_err() {
        send_agent_close(&mut socket, 1008, "invalid full runtime activation binding").await;
        return;
    }
    let ready_ack = FullRuntimeFrame::ReadyAck {
        device_id: id,
        access_grant: grant.clone(),
        client_nonce: client_nonce.clone(),
        execution_contract: *execution_contract,
        server_nonce,
        session_generation: generation,
    };
    if transcript.observe(&ready_ack).is_err() {
        return;
    }
    let Some(stamp) = transcript.completed_stamp() else {
        return;
    };
    // The pending marker is cleared only after exact native ConfirmActive
    // and the selected-client/ledger CAS. It records a negotiated contract,
    // not online state. A failed final send cannot leave an executable
    // Connection; all future reconnects must repeat the typed handshake.
    if s.with_current_bound_full(id, &token_hash, false, |i, current| {
        if current != &grant || i.full_handshake_slots.get(&id) != Some(&(scope, generation)) {
            return None;
        }
        let binding = i.devices.get(&id)?.binding.as_ref()?.clone();
        let event = Audit {
            time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            device: Some(id),
            event: "full_runtime_handshake".into(),
            tool: None,
            outcome: "native_contract_confirmed".into(),
        };
        let Some(db) = i.db.as_ref() else {
            return None;
        };
        let encoded = serde_json::to_string(&event).ok()?;
        let saved = match scope {
            Scope::Fixture => db.activate_full_runtime(id, &token_hash, &binding, &encoded),
            Scope::Tenant(account) => {
                db.tenant_activate_full_runtime(account, id, &token_hash, &binding, &encoded)
            }
        };
        if saved.is_err() {
            i.healthy = false;
            return None;
        }
        i.devices
            .get_mut(&id)?
            .binding
            .as_mut()?
            .mark_runtime_activated();
        push_audit(i, scope, event);
        Some(())
    })
    .is_none()
    {
        send_agent_close(
            &mut socket,
            1008,
            "full runtime durable authorization unavailable",
        )
        .await;
        return;
    }
    if !runtime_frame_send(&mut socket, deadline, &ready_ack).await {
        return;
    }
    let (tx, rx) = mpsc::channel::<Dispatch>(16);
    let (stop_tx, stop_rx) = watch::channel(ConnectionStop::Running);
    let (update_tx, update_rx) = mpsc::channel(1);
    let update = web_update::offer(updates, release_version.as_deref(), platform, update_tx);
    // Do not publish online, or permit enqueue, until final ReadyAck was
    // successfully sent and the exact same authorization is still current.
    if s.with_current_bound_full(id, &token_hash, false, |i, current| {
        if current != &grant || i.full_handshake_slots.get(&id) != Some(&(scope, generation)) {
            return None;
        }
        if !i.devices.get(&id)?.binding.as_ref()?.runtime_activated() {
            return None;
        }
        audit(i, Some(id), "agent_connection", None, "online");
        if !i.healthy {
            return None;
        }
        i.devices.get_mut(&id)?.conn = Some(Connection {
            scope,
            generation,
            runtime: Some(stamp.clone()),
            release_version,
            update,
            queue: tx,
            stop: stop_tx,
        });
        remember_device_platform(i, id, scope, generation, platform);
        Some(())
    })
    .is_none()
    {
        send_agent_close(
            &mut socket,
            1008,
            "full runtime authorization changed before connection",
        )
        .await;
        return;
    }
    drop(slot);
    full_runtime_conn(s, socket, transcript, stamp, scope, rx, stop_rx, update_rx).await;
}

async fn agent(State(s): State<Relay>, h: HeaderMap, ws: WebSocketUpgrade) -> Response {
    let Some(token) = bearer(&h) else {
        return status(StatusCode::UNAUTHORIZED, "device token required");
    };
    let sha = digest(token);
    let (id, scope, wire) = {
        let i = s.inner.lock().unwrap();
        if !i.healthy {
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "persistent relay state unavailable",
            );
        }
        let Some((id, d)) = i
            .devices
            .iter()
            .find(|(_, d)| !d.revoked && bool::from(d.token_hash.ct_eq(&sha)))
        else {
            return status(StatusCode::UNAUTHORIZED, "unknown or revoked device token");
        };
        // Do not evict an authenticated live connection: the HTTP check is
        // repeated after upgrade to handle simultaneous duplicate handshakes.
        let mut requested = h.get_all(FULL_GRANT_HANDSHAKE_HEADER).iter();
        let wire = match requested.next() {
            None => AgentWire::Legacy,
            Some(v) if requested.next().is_none() => match v.to_str().ok() {
                Some(FULL_GRANT_HANDSHAKE_VERSION) => AgentWire::Verify,
                Some(FULL_RUNTIME_HANDSHAKE_VERSION) => AgentWire::Runtime,
                _ => {
                    return status(
                        StatusCode::BAD_REQUEST,
                        "invalid full grant handshake protocol",
                    );
                }
            },
            _ => {
                return status(
                    StatusCode::BAD_REQUEST,
                    "invalid full grant handshake protocol",
                );
            }
        };
        let permitted = match wire {
            AgentWire::Legacy => d.binding.is_none(),
            AgentWire::Verify => d.binding.as_ref().is_some_and(|b| b.wire_pending()),
            AgentWire::Runtime => d.binding.is_some(),
        };
        if !permitted {
            return status(StatusCode::FORBIDDEN, "full grant handshake mode mismatch");
        }
        if d.conn.is_some()
            || (wire != AgentWire::Legacy && i.full_handshake_slots.contains_key(id))
        {
            return status(StatusCode::CONFLICT, "device already connected");
        }
        (*id, d.scope, wire)
    };
    // Read the optional claim only after validating the device credential;
    // duplicates and malformed values are simply unknown, never a policy input.
    let mut versions = h.get_all("x-aic-release-version").iter();
    let release_version = versions
        .next()
        .and_then(|value| value.to_str().ok())
        .filter(|value| versions.next().is_none() && crate::wire::valid_release_version(value))
        .map(str::to_owned);
    let platform = authenticated_platform_claim(&h);
    if wire == AgentWire::Runtime {
        if s.with_current_bound_full(id, &sha, false, |i, _| {
            (!i.full_handshake_slots.contains_key(&id)).then_some(())
        })
        .is_none()
        {
            return status(
                StatusCode::FORBIDDEN,
                "full runtime authorization unavailable",
            );
        }
        return ws
            // Application handshake frames still have their strict 8KiB
            // cap. The negotiated runtime result transport is bounded at 2MiB.
            .max_message_size(FULL_RUNTIME_MAX_FRAME)
            .max_frame_size(FULL_RUNTIME_MAX_FRAME)
            .on_upgrade(move |socket| {
                full_runtime_handshake(
                    s,
                    id,
                    sha,
                    release_version,
                    platform,
                    web_update::negotiated(&h),
                    socket,
                )
            });
    }
    if wire == AgentWire::Verify {
        if s.with_current_pending_full(id, &sha, |i, _| {
            (!i.full_handshake_slots.contains_key(&id)).then_some(())
        })
        .is_none()
        {
            return status(
                StatusCode::FORBIDDEN,
                "full grant authorization unavailable",
            );
        }
        return ws
            .max_message_size(FULL_GRANT_MAX_FRAME)
            .max_frame_size(FULL_GRANT_MAX_FRAME)
            .on_upgrade(move |socket| full_grant_handshake(s, id, sha, socket));
    }
    ws.max_message_size(2 * 1024 * 1024)
        .on_upgrade(move |socket| agent_conn(s, id, scope, sha, socket, release_version, platform))
}
fn authenticated_platform_claim(h: &HeaderMap) -> Option<DevicePlatform> {
    let mut values = h.get_all("x-aic-platform").iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    DevicePlatform::parse(value)
}

// Only called after Ready/ReadyAck was sent on the current authenticated
// connection. Keep the prior valid claim when an old client omits metadata,
// and don't change session health if optional display persistence fails.
fn remember_device_platform(
    i: &mut Inner,
    id: Uuid,
    scope: Scope,
    generation: Uuid,
    platform: Option<DevicePlatform>,
) {
    let Some(platform) = platform else { return };
    let Some(device) = i.devices.get_mut(&id).filter(|d| {
        d.scope == scope
            && !d.revoked
            && d.conn
                .as_ref()
                .is_some_and(|c| c.scope == scope && c.generation == generation)
    }) else {
        return;
    };
    if device.platform == Some(platform) {
        return;
    }
    if let Some(db) = &i.db {
        let saved = match scope {
            Scope::Fixture => db.save_device_platform(id, &device.token_hash, platform),
            Scope::Tenant(account) => {
                db.tenant_save_device_platform(account, id, &device.token_hash, platform)
            }
        };
        if !saved.unwrap_or(false) {
            return;
        }
    }
    device.platform = Some(platform);
}

async fn send_agent_close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        socket.send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }))),
    )
    .await;
}
async fn agent_conn(
    s: Relay,
    id: Uuid,
    scope: Scope,
    token_hash: [u8; 32],
    mut socket: WebSocket,
    release_version: Option<String>,
    platform: Option<DevicePlatform>,
) {
    let generation = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel::<Dispatch>(16);
    let (stop_tx, mut stop_rx) = watch::channel(ConnectionStop::Running);
    let reject = {
        let mut i = s.inner.lock().unwrap();
        if !i.healthy {
            Some((1013, "relay state unavailable"))
        } else {
            match i.devices.get_mut(&id).filter(|d| {
                d.scope == scope && !d.revoked && bool::from(d.token_hash.ct_eq(&token_hash))
            }) {
                None => Some((CLOSE_REVOKED, "device revoked")),
                Some(d) if d.binding.is_some() => {
                    Some((1008, "full device grant requires typed native runtime"))
                }
                Some(d) if d.conn.is_some() => Some((CLOSE_DUPLICATE, "device already connected")),
                Some(d) => {
                    d.conn = Some(Connection {
                        scope,
                        generation,
                        runtime: None,
                        release_version,
                        update: None,
                        queue: tx,
                        stop: stop_tx,
                    });
                    audit(&mut i, Some(id), "agent_connection", None, "online");
                    None
                }
            }
        }
    };
    if let Some((code, reason)) = reject {
        send_agent_close(&mut socket, code, reason).await;
        return;
    }
    if socket
        .send(Message::Text(
            json!({"status":"ready","device_id":id}).to_string().into(),
        ))
        .await
        .is_err()
    {
        disconnect(&s, id, scope, generation);
        return;
    }
    remember_device_platform(
        &mut s.inner.lock().unwrap(),
        id,
        scope,
        generation,
        platform,
    );
    let mut heartbeat = tokio::time::interval(Duration::from_secs(5));
    let mut last_heard = Instant::now();
    loop {
        tokio::select! {
            biased;
            _=stop_rx.changed()=>break,
            frame=socket.next()=>match frame {
                Some(Ok(Message::Pong(_)))=>last_heard=Instant::now(),
                Some(Ok(Message::Ping(p)))=>{last_heard=Instant::now();if socket.send(Message::Pong(p)).await.is_err(){break;}},
                _=>break,
            },
            _=heartbeat.tick()=>{
                if last_heard.elapsed()>Duration::from_secs(20)||socket.send(Message::Ping(vec![1].into())).await.is_err(){break;}
            },
            msg=rx.recv()=>{
                let Some(dispatch)=msg else{break;};
                if dispatch.reply.is_closed(){continue;}
                let expected=dispatch.job.id;
                let shutdown=dispatch.job.tool=="shutdown";
                if dispatch.access.scope!=scope||!s.mark_executing_scoped(id,generation,expected,&dispatch.access){let _=dispatch.reply.send(fail("call no longer authorized"));continue;}
                let result=tokio::select! {
                    biased;
                    _=stop_rx.changed()=>None,
                    r=tokio::time::timeout(Duration::from_secs(8),exchange(&mut socket,dispatch.job))=>r.ok().and_then(Result::ok)
                };
                match result {
                    Some(r) if r.id==expected=>{
                        last_heard=Instant::now();
                        let stopping=shutdown && r.result["isError"]!=true;
                        let _=dispatch.reply.send(r.result);
                        if stopping {
                            // Wait for run_call to persist the result and set
                            // Shutdown (or for concurrent revocation). Never
                            // take another queued job after an accepted shutdown.
                            let _=tokio::time::timeout(Duration::from_secs(5),stop_rx.changed()).await;
                            break;
                        }
                    }
                    _=>{let _=dispatch.reply.send(fail("agent call failed or revoked"));break;}
                }
            }
        }
    }
    let terminal = *stop_rx.borrow();
    match terminal {
        ConnectionStop::Revoked => {
            send_agent_close(&mut socket, CLOSE_REVOKED, "device revoked").await
        }
        ConnectionStop::Shutdown => {
            send_agent_close(&mut socket, CLOSE_SHUTDOWN, "device shutdown").await
        }
        ConnectionStop::Running => {
            let _ = tokio::time::timeout(Duration::from_secs(1), socket.close()).await;
        }
    }
    disconnect(&s, id, scope, generation);
}

async fn full_runtime_conn(
    s: Relay,
    mut socket: WebSocket,
    mut transcript: FullRuntimeTranscript,
    stamp: FullRuntimeStamp,
    scope: Scope,
    mut rx: mpsc::Receiver<Dispatch>,
    mut stop_rx: watch::Receiver<ConnectionStop>,
    mut update_rx: mpsc::Receiver<web_update::RequestUpdate>,
) {
    let id = stamp.device_id();
    let generation = stamp.session_generation();
    let mut heartbeat = tokio::time::interval(Duration::from_secs(5));
    let mut last_heard = Instant::now();
    let mut authorization_lost = false;
    loop {
        tokio::select! {
            biased;
            _ = stop_rx.changed() => break,
            frame = socket.next() => match frame {
                Some(Ok(Message::Pong(_))) => last_heard = Instant::now(),
                Some(Ok(Message::Ping(p))) => {
                    last_heard = Instant::now();
                    if socket.send(Message::Pong(p)).await.is_err() { break; }
                }
                _ => break,
            },
            _ = heartbeat.tick() => {
                if s.with_current_runtime(&stamp, |_| Some(())).is_none() {
                    authorization_lost = true;
                    break;
                }
                if last_heard.elapsed() > Duration::from_secs(20)
                    || socket.send(Message::Ping(vec![1].into())).await.is_err() { break; }
            },
            Some(update) = update_rx.recv() => {
                let outcome = tokio::select! {
                    biased;
                    _ = stop_rx.changed() => None,
                    result = tokio::time::timeout(Duration::from_secs(80),
                        web_update::exchange(&s, &mut socket, &stamp, scope, update)) => result.ok().flatten(),
                };
                if outcome.is_none() { break; }
                last_heard = Instant::now();
            }
            msg = rx.recv() => {
                let Some(dispatch) = msg else { break; };
                if dispatch.reply.is_closed() { continue; }
                let expected = dispatch.job.id;
                // A runtime job is freshly constructed from the authenticated
                // connection stamp, never parsed from caller authority fields.
                if dispatch.access.scope!=scope || dispatch.job.review_once || !full_runtime_tool(&dispatch.job.tool, &dispatch.job.args) {
                    let _ = dispatch.reply.send(fail("tool unavailable in current full-account runtime"));
                    continue;
                }
                if !s.mark_runtime_executing_scoped(&stamp, expected, &dispatch.access) {
                    let _ = dispatch.reply.send(fail("call no longer authorized"));
                    if s.with_current_runtime(&stamp, |_| Some(())).is_none() {
                        authorization_lost = true;
                        break;
                    }
                    continue;
                }
                let job = FullRuntimeJob {
                    device_id: id,
                    access_grant: stamp.access_grant().clone(),
                    session_generation: generation,
                    id: expected,
                    tool: dispatch.job.tool,
                    args: dispatch.job.args,
                };
                if transcript.check_job(&job).is_err() {
                    let _ = dispatch.reply.send(fail("runtime job stamp or replay invalid; nothing ran"));
                    break;
                }
                let reply = tokio::select! {
                    biased;
                    _ = stop_rx.changed() => None,
                    r = tokio::time::timeout(Duration::from_secs(8), runtime_exchange(&mut socket, job)) => r.ok().and_then(Result::ok),
                };
                match reply {
                    Some(r) if stamp.matches_reply(expected, &r) => {
                        last_heard = Instant::now();
                        // Recheck current selected OAuth grant after the job,
                        // before any output leaves this transport. The call
                        // worker separately checks again while persisting.
                        if s.with_current_runtime(&stamp, |_| Some(())).is_none() {
                            authorization_lost = true;
                            let _ = dispatch.reply.send(fail("device runtime authorization changed; execution outcome uncertain; not retried"));
                            break;
                        }
                        let _ = dispatch.reply.send(r.result);
                    }
                    _ => {
                        let _ = dispatch.reply.send(fail("runtime reply invalid or interrupted; execution outcome uncertain; not retried"));
                        break;
                    }
                }
            }
        }
    }
    transcript.abort();
    let terminal = *stop_rx.borrow();
    match terminal {
        ConnectionStop::Revoked => {
            send_agent_close(&mut socket, CLOSE_REVOKED, "device revoked").await
        }
        ConnectionStop::Shutdown => {
            send_agent_close(&mut socket, CLOSE_SHUTDOWN, "device shutdown").await
        }
        ConnectionStop::Running if authorization_lost => {
            send_agent_close(&mut socket, CLOSE_REVOKED, "runtime authorization changed").await
        }
        ConnectionStop::Running => {
            let _ = tokio::time::timeout(Duration::from_secs(1), socket.close()).await;
        }
    }
    disconnect(&s, id, scope, generation);
}
async fn runtime_exchange(socket: &mut WebSocket, job: FullRuntimeJob) -> Result<FullRuntimeReply> {
    let text = serde_json::to_string(&job)?;
    ensure!(
        text.len() <= FULL_RUNTIME_MAX_FRAME,
        "runtime job exceeds transport bound"
    );
    socket.send(Message::Text(text.into())).await?;
    while let Some(frame) = socket.next().await {
        match frame? {
            Message::Text(t) => {
                ensure!(
                    t.len() <= FULL_RUNTIME_MAX_FRAME,
                    "runtime reply exceeds transport bound"
                );
                return Ok(serde_json::from_str(&t)?);
            }
            Message::Ping(p) => socket.send(Message::Pong(p)).await?,
            Message::Pong(_) => {}
            _ => anyhow::bail!("runtime connection terminated"),
        }
    }
    anyhow::bail!("runtime connection terminated")
}

async fn exchange(socket: &mut WebSocket, job: Job) -> Result<Reply> {
    socket
        .send(Message::Text(serde_json::to_string(&job)?.into()))
        .await?;
    while let Some(frame) = socket.next().await {
        match frame? {
            Message::Text(t) => return Ok(serde_json::from_str(&t)?),
            Message::Ping(p) => socket.send(Message::Pong(p)).await?,
            Message::Pong(_) => {}
            _ => anyhow::bail!("connection terminated"),
        }
    }
    anyhow::bail!("connection terminated")
}
fn disconnect(s: &Relay, id: Uuid, scope: Scope, generation: Uuid) {
    let mut i = s.inner.lock().unwrap();
    if let Some(d) = i.devices.get_mut(&id).filter(|d| d.scope == scope) {
        if d.conn
            .as_ref()
            .is_some_and(|c| c.scope == scope && c.generation == generation)
        {
            d.conn = None;
            audit(&mut i, Some(id), "agent_connection", None, "offline");
        }
    }
}

#[derive(Clone)]
struct Mcp(Relay);
fn tool(name: &str, desc: &str, props: Value, required: Vec<&str>) -> Tool {
    // Client annotations describe behavior, not authority: the relay and
    // agent continue to enforce the same local permissions independently.
    let (read_only, destructive, open_world) = match name {
        "read_file" => (true, false, true), // Optional public URL read.
        "list_devices"
        | "who_am_i"
        | "read_multiple_files"
        | "list_directory"
        | "get_file_info"
        | "get_recent_tool_calls"
        | "get_usage_stats"
        | "get_config"
        | "list_searches"
        | "get_more_search_results"
        | "read_process_output"
        | "list_processes"
        | "list_sessions"
        | "list_remote_tool_calls"
        | "get_tool_result"
        | "ping" => (true, false, false),
        "start_process" | "interact_with_process" => (false, true, true),
        "create_directory"
        | "start_search"
        | "search_remote_support"
        | "read_remote_support_article"
        | "review_device_call" => (false, false, false),
        // Writes, cancellation, settings changes and termination can alter
        // existing user state. Keep those explicitly approval-sensitive.
        "write_file"
        | "write_pdf"
        | "edit_block"
        | "move_file"
        | "set_config_value"
        | "stop_search"
        | "force_terminate"
        | "kill_process"
        | "report_remote_support_outcome"
        | "shutdown" => (false, true, false),
        _ => (false, true, true),
    };
    Tool::new(
        name.to_owned(),
        desc.to_owned(),
        json!({"type":"object","properties":props,"required":required})
            .as_object()
            .unwrap()
            .clone(),
    )
    .with_annotations(rmcp::model::ToolAnnotations::from_raw(
        None,
        Some(read_only),
        Some(destructive),
        None,
        Some(open_world),
    ))
}
fn device_props() -> Value {
    json!({"deviceId":{"type":"string","description":"ID from list_devices"}})
}
#[cfg(test)]
fn device_props_with_pid() -> Value {
    json!({"deviceId":{"type":"string"},"pid":{"type":"integer","minimum":1}})
}
#[cfg(test)]
fn path_props() -> Value {
    json!({"deviceId":{"type":"string"},"path":{"type":"string"}})
}
fn list_tools() -> Vec<Tool> {
    // Shared native schema is transport-neutral. Cloud alone adds device
    // routing and retains the legacy remote ordering and annotations.
    let catalog = crate::local_tool_catalog::native_tool_catalog();
    let native = |name: &str| {
        let spec = catalog
            .iter()
            .find(|spec| spec.name == name)
            .expect("verified shared tool catalog");
        Tool::new(
            spec.name.to_owned(),
            spec.remote_description.to_owned(),
            json!({"type":"object","properties":spec.remote_properties(),"required":spec.required})
                .as_object()
                .unwrap()
                .clone(),
        )
        .with_annotations(rmcp::model::ToolAnnotations::from_raw(
            None,
            Some(spec.read_only),
            Some(spec.destructive),
            None,
            Some(spec.open_world_remote),
        ))
    };
    vec![
        native("start_search"),
        native("get_more_search_results"),
        native("stop_search"),
        native("list_searches"),
        native("start_process"),
        native("read_process_output"),
        native("interact_with_process"),
        native("force_terminate"),
        tool(
            "list_processes",
            "List visible processes belonging to the isolated agent OS user",
            device_props(),
            vec![],
        ),
        native("kill_process"),
        native("list_sessions"),
        tool(
            "write_pdf",
            "Render native Markdown PDF or modify PDF pages with insert/delete operations, if local writes enabled",
            json!({"deviceId":{"type":"string"},"path":{"type":"string"},"content":{"oneOf":[{"type":"string"},{"type":"array","maxItems":100,"items":{"oneOf":[{"type":"object","properties":{"type":{"const":"insert"},"pageIndex":{"type":"integer"},"markdown":{"type":"string"},"sourcePdfPath":{"type":"string"},"pdfOptions":{"type":"object"}},"required":["type","pageIndex"],"oneOf":[{"required":["markdown"]},{"required":["sourcePdfPath"]}]},{"type":"object","properties":{"type":{"const":"delete"},"pageIndexes":{"type":"array","items":{"type":"integer"}}},"required":["type","pageIndexes"]}]}}]},"outputPath":{"type":"string"},"options":{"type":"object"}}),
            vec!["path", "content"],
        ),
        native("write_file"),
        native("edit_block"),
        native("create_directory"),
        native("move_file"),
        tool(
            "list_devices",
            "List paired devices and online/offline status. Use the id or unique device_name in deviceId for device selection; manage connections and pairing in the owner dashboard. Retained connection event is not last-seen heartbeat; unknown app version is null.",
            json!({}),
            vec![],
        ),
        tool(
            "who_am_i",
            "Show the authenticated owner role, verified authentication mode and retained local usage snapshot",
            json!({}),
            vec![],
        ),
        native("read_file"),
        native("read_multiple_files"),
        native("list_directory"),
        native("get_file_info"),
        tool(
            "get_recent_tool_calls",
            "Get recent local tool history",
            json!({"deviceId":{"type":"string"},"maxResults":{"type":"integer","minimum":1,"maximum":1000},"toolName":{"type":"string"},"since":{"type":"string"}}),
            vec![],
        ),
        tool(
            "get_usage_stats",
            "Get local tool use and outcome statistics",
            device_props(),
            vec![],
        ),
        tool(
            "set_config_value",
            "Update supported non-security local settings; cannot widen agent authorization",
            json!({"deviceId":{"type":"string"},"key":{"type":"string"},"value":{}}),
            vec!["key", "value"],
        ),
        tool(
            "get_config",
            "Get local agent limits",
            device_props(),
            vec![],
        ),
        tool(
            "search_remote_support",
            "Search independent AI Commander help",
            json!({"kind":{"type":"string","enum":["question","problem"]},"query":{"type":"string"},"support_case_id":{"type":"string"}}),
            vec!["kind", "query"],
        ),
        tool(
            "read_remote_support_article",
            "Read an independent help article",
            json!({"article_id":{"type":"string"},"support_case_id":{"type":"string"}}),
            vec!["article_id"],
        ),
        tool(
            "report_remote_support_outcome",
            "Record the actual outcome of a local support problem",
            json!({"support_case_id":{"type":"string"},"outcome":{"type":"string","enum":["resolved","partially_resolved","still_blocked"]},"resolution":{"type":"string"},"outcome_detail":{"type":"string"},"attempted_article_ids":{"type":"array","items":{"type":"string"}}}),
            vec!["support_case_id", "outcome", "resolution"],
        ),
        tool(
            "review_device_call",
            "Report that one-time device-local review is unavailable; no pending call is created or executed",
            json!({"tool_name":{"type":"string"},"arguments":{"type":"object"},"client_error":{"type":"string"},"summary":{"type":"string"},"likely_reason":{"type":"string"}}),
            vec!["tool_name", "arguments", "client_error", "summary"],
        ),
        tool(
            "list_remote_tool_calls",
            "List recent remote calls that continued in the background",
            json!({"limit":{"type":"integer","minimum":1,"maximum":50}}),
            vec![],
        ),
        tool(
            "get_tool_result",
            "Read the status or result of a running call_id; never retry the original side-effecting call",
            json!({"call_id":{"type":"string"}}),
            vec!["call_id"],
        ),
        tool(
            "ping",
            "Check the selected device responds",
            device_props(),
            vec![],
        ),
        tool(
            "shutdown",
            "Stop remote access to the selected agent only when explicitly requested; does not shut down the computer",
            device_props(),
            vec![],
        ),
    ]
}

// Frozen v0.3.0 pre-split remote schema oracle, test-only. It verifies all
// ordered tools and all serialized descriptions/properties/required/hints.
#[cfg(test)]
fn legacy_remote_tool_schema() -> Vec<Tool> {
    let mut read = path_props();
    read["offset"] = json!({"type":"integer"});
    read["length"] = json!({"type":"integer","minimum":0});
    read["isUrl"] = json!({"type":"boolean"});
    read["sheet"] = json!({"type":"string"});
    read["range"] = json!({"type":"string"});
    read["options"] = json!({"type":"object"});
    read["origin"] = json!({"type":"string","enum":["ui","llm"]});
    let mut list = path_props();
    list["depth"] = json!({"type":"integer","minimum":0});
    list["origin"] = json!({"type":"string","enum":["ui","llm"]});
    let mut multi = device_props();
    multi["paths"] = json!({"type":"array","items":{"type":"string"}});
    let mut write = path_props();
    write["content"] = json!({"type":"string"});
    write["mode"] = json!({"type":"string","enum":["rewrite","append"]});
    write["origin"] = json!({"type":"string","enum":["ui","llm"]});
    let mut edit = device_props();
    edit["file_path"] = json!({"type":"string"});
    edit["old_string"] = json!({"type":"string"});
    edit["new_string"] = json!({"type":"string"});
    edit["expected_replacements"] = json!({"type":"integer","minimum":1});
    edit["range"] = json!({"type":"string"});
    edit["content"] = json!({});
    edit["options"] = json!({"type":"object"});
    edit["origin"] = json!({"type":"string","enum":["ui","llm"]});
    let mut mv = device_props();
    mv["source"] = json!({"type":"string"});
    mv["destination"] = json!({"type":"string"});
    let mut start = device_props();
    start["command"] = json!({"type":"string"});
    start["timeout_ms"] = json!({"type":"integer","minimum":0});
    start["shell"] = json!({"type":"string"});
    start["verbose_timing"] = json!({"type":"boolean"});
    let mut proc = device_props();
    proc["pid"] = json!({"type":"integer","minimum":1});
    let mut output = proc.clone();
    output["offset"] = json!({"type":"integer"});
    output["length"] = json!({"type":"integer"});
    output["timeout_ms"] = json!({"type":"integer","minimum":0});
    output["verbose_timing"] = json!({"type":"boolean"});
    let mut interact = proc.clone();
    interact["input"] = json!({"type":"string"});
    interact["timeout_ms"] = json!({"type":"integer","minimum":0});
    interact["wait_for_prompt"] = json!({"type":"boolean"});
    interact["verbose_timing"] = json!({"type":"boolean"});
    let mut search = path_props();
    search["pattern"] = json!({"type":"string"});
    search["searchType"] = json!({"type":"string","enum":["files","content"]});
    for k in ["filePattern"] {
        search[k] = json!({"type":"string"});
    }
    for k in [
        "ignoreCase",
        "includeHidden",
        "literalSearch",
        "earlyTermination",
    ] {
        search[k] = json!({"type":"boolean"});
    }
    for k in ["maxResults", "contextLines", "timeout_ms"] {
        search[k] = json!({"type":"integer","minimum":0});
    }
    let mut session = device_props();
    session["sessionId"] = json!({"type":"string"});
    let mut page = session.clone();
    page["offset"] = json!({"type":"integer"});
    page["length"] = json!({"type":"integer","minimum":1});
    vec![
        tool(
            "start_search",
            "Start bounded filename or text content search",
            search,
            vec!["path", "pattern"],
        ),
        tool(
            "get_more_search_results",
            "Read search result page",
            page,
            vec!["sessionId"],
        ),
        tool(
            "stop_search",
            "Stop search session",
            session,
            vec!["sessionId"],
        ),
        tool(
            "list_searches",
            "List agent search sessions",
            device_props(),
            vec![],
        ),
        tool(
            "start_process",
            "Start a locally preapproved command; some exact commands may require owner review",
            start,
            vec!["command"],
        ),
        tool(
            "read_process_output",
            "Read owned session output",
            output,
            vec!["pid"],
        ),
        tool(
            "interact_with_process",
            "Send input to owned session",
            interact,
            vec!["pid", "input"],
        ),
        tool(
            "force_terminate",
            "Terminate an owned session",
            proc,
            vec!["pid"],
        ),
        tool(
            "list_processes",
            "List visible processes belonging to the isolated agent OS user",
            device_props(),
            vec![],
        ),
        tool(
            "kill_process",
            "Terminate an owned process session only in this preview",
            device_props_with_pid(),
            vec!["pid"],
        ),
        tool(
            "list_sessions",
            "List agent process sessions",
            device_props(),
            vec![],
        ),
        tool(
            "write_pdf",
            "Render native Markdown PDF or modify PDF pages with insert/delete operations, if local writes enabled",
            json!({"deviceId":{"type":"string"},"path":{"type":"string"},"content":{"oneOf":[{"type":"string"},{"type":"array","maxItems":100,"items":{"oneOf":[{"type":"object","properties":{"type":{"const":"insert"},"pageIndex":{"type":"integer"},"markdown":{"type":"string"},"sourcePdfPath":{"type":"string"},"pdfOptions":{"type":"object"}},"required":["type","pageIndex"],"oneOf":[{"required":["markdown"]},{"required":["sourcePdfPath"]}]},{"type":"object","properties":{"type":{"const":"delete"},"pageIndexes":{"type":"array","items":{"type":"integer"}}},"required":["type","pageIndexes"]}]}}]},"outputPath":{"type":"string"},"options":{"type":"object"}}),
            vec!["path", "content"],
        ),
        tool(
            "write_file",
            "Write or append UTF-8 text or XLSX data, or rewrite DOCX, if locally enabled",
            write,
            vec!["path", "content"],
        ),
        tool(
            "edit_block",
            "Exact text or DOCX replacement, XLSX cell range or PDF page editing if locally enabled",
            edit,
            vec!["file_path"],
        ),
        tool(
            "create_directory",
            "Create an authorized directory if locally enabled",
            path_props(),
            vec!["path"],
        ),
        tool(
            "move_file",
            "Move or rename an authorized file if locally enabled",
            mv,
            vec!["source", "destination"],
        ),
        tool(
            "list_devices",
            "List paired devices and online/offline status. Use the id for device selection; manage connections and pairing in the owner dashboard. Retained connection event is not last-seen heartbeat; unknown app version is null.",
            json!({}),
            vec![],
        ),
        tool(
            "who_am_i",
            "Show the authenticated owner role, verified authentication mode and retained local usage snapshot",
            json!({}),
            vec![],
        ),
        tool(
            "read_file",
            "Read allowed local files or public HTTP(S) URL content when isUrl is true",
            read,
            vec!["path"],
        ),
        tool(
            "read_multiple_files",
            "Read multiple text files",
            multi,
            vec!["paths"],
        ),
        tool(
            "list_directory",
            "List directory entries",
            list,
            vec!["path"],
        ),
        tool(
            "get_file_info",
            "Get file metadata",
            path_props(),
            vec!["path"],
        ),
        tool(
            "get_recent_tool_calls",
            "Get recent local tool history",
            json!({"deviceId":{"type":"string"},"maxResults":{"type":"integer","minimum":1,"maximum":1000},"toolName":{"type":"string"},"since":{"type":"string"}}),
            vec![],
        ),
        tool(
            "get_usage_stats",
            "Get local tool use and outcome statistics",
            device_props(),
            vec![],
        ),
        tool(
            "set_config_value",
            "Update supported non-security local settings; cannot widen agent authorization",
            json!({"deviceId":{"type":"string"},"key":{"type":"string"},"value":{}}),
            vec!["key", "value"],
        ),
        tool(
            "get_config",
            "Get local agent limits",
            device_props(),
            vec![],
        ),
        tool(
            "search_remote_support",
            "Search independent AI Commander help",
            json!({"kind":{"type":"string","enum":["question","problem"]},"query":{"type":"string"},"support_case_id":{"type":"string"}}),
            vec!["kind", "query"],
        ),
        tool(
            "read_remote_support_article",
            "Read an independent help article",
            json!({"article_id":{"type":"string"},"support_case_id":{"type":"string"}}),
            vec!["article_id"],
        ),
        tool(
            "report_remote_support_outcome",
            "Record the actual outcome of a local support problem",
            json!({"support_case_id":{"type":"string"},"outcome":{"type":"string","enum":["resolved","partially_resolved","still_blocked"]},"resolution":{"type":"string"},"outcome_detail":{"type":"string"},"attempted_article_ids":{"type":"array","items":{"type":"string"}}}),
            vec!["support_case_id", "outcome", "resolution"],
        ),
        tool(
            "review_device_call",
            "Report that one-time device-local review is unavailable; no pending call is created or executed",
            json!({"tool_name":{"type":"string"},"arguments":{"type":"object"},"client_error":{"type":"string"},"summary":{"type":"string"},"likely_reason":{"type":"string"}}),
            vec!["tool_name", "arguments", "client_error", "summary"],
        ),
        tool(
            "list_remote_tool_calls",
            "List recent remote calls that continued in the background",
            json!({"limit":{"type":"integer","minimum":1,"maximum":50}}),
            vec![],
        ),
        tool(
            "get_tool_result",
            "Read the status or result of a running call_id; never retry the original side-effecting call",
            json!({"call_id":{"type":"string"}}),
            vec!["call_id"],
        ),
        tool(
            "ping",
            "Check the selected device responds",
            device_props(),
            vec![],
        ),
        tool(
            "shutdown",
            "Stop remote access to the selected agent only when explicitly requested; does not shut down the computer",
            device_props(),
            vec![],
        ),
    ]
}

#[cfg(test)]
#[test]
fn shared_catalog_preserves_exact_remote_schema() {
    let old = legacy_remote_tool_schema();
    let current = list_tools();
    assert_eq!(current.len(), old.len());
    let mut current = serde_json::to_value(&current).unwrap();
    let old = serde_json::to_value(&old).unwrap();
    let changed = current
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|tool| tool["name"] == "list_devices")
        .unwrap();
    let previous = old
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "list_devices")
        .unwrap();
    assert!(
        changed["description"]
            .as_str()
            .unwrap()
            .contains("unique device_name")
    );
    changed["description"] = previous["description"].clone();
    assert_eq!(current, old);
}
// Presentation-only advice for a closed set of ordinary read-tool typos.
// The strings are copied from static public field names, never caller values
// or arbitrary caller-controlled property names.
fn read_argument_advisory(tool: &str, args: &Value) -> Option<Value> {
    let supported: &[&str] = match tool {
        "read_file" => &[
            "path", "isUrl", "offset", "length", "sheet", "range", "options", "origin",
        ],
        "get_file_info" => &["path"],
        "list_directory" => &["path", "depth", "origin"],
        "read_multiple_files" => &["paths"],
        _ => return None,
    };
    // Preserve the widget's first content block and all public URL behavior.
    if args
        .get("origin")
        .is_some_and(|v| v.as_str() != Some("llm"))
        || args["isUrl"] == true
    {
        return None;
    }
    const SAFE_NAMES: &[&str] = &[
        "view_range",
        "recursive",
        "includeHash",
        "path",
        "isUrl",
        "offset",
        "length",
        "sheet",
        "range",
        "options",
        "origin",
        "depth",
        "paths",
    ];
    let mut ignored = Vec::new();
    for key in args.as_object()?.keys() {
        if key == "deviceId" || supported.contains(&key.as_str()) {
            continue;
        }
        if ignored.len() >= 8
            || key.len() > 64
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        // Any unrecognized or sensitive-looking field suppresses the whole
        // advisory. Even a reflected property name must come from this list.
        ignored.push(
            SAFE_NAMES
                .iter()
                .copied()
                .find(|name| *name == key.as_str())?,
        );
    }
    if ignored.is_empty() {
        return None;
    }
    // serde_json maps are sorted. Use explicit stable order without changing
    // request parsing or the durable history's existing representation.
    ignored.sort_unstable();
    let text = format!(
        "You sent parameters not supported by this tool, which were ignored: {}. Supported parameters for {tool}: {}.",
        ignored.join(", "),
        supported.join(", "),
    );
    (text.len() <= 1024).then(|| json!({"type":"text","text":text}))
}

fn advisory_fits(value: &Value, extra: usize, limit: usize) -> bool {
    serde_json::to_vec(value)
        .ok()
        .and_then(|bytes| bytes.len().checked_add(extra))
        .is_some_and(|size| size <= limit)
}

fn present_read_advisory(tool: &str, result: &mut Value, warning: Value) {
    // This is called only on the immediate returned result after dispatch
    // has retained its original result and written its normal audit record.
    // The deferred retrieval envelope, errors, and partial/guarded results
    // must never be changed.
    if result
        .get("isError")
        .is_some_and(|v| v.as_bool() != Some(false))
        || result["structuredContent"].get("call_id").is_some()
    {
        return;
    }
    let Some(content) = result["content"].as_array() else {
        return;
    };
    if content.is_empty() {
        return;
    }
    let mut text_bytes = 0usize;
    for block in content {
        // Only ordinary text results are covered. Leave image/PDF binary
        // content and instruction/error/partial listing responses untouched.
        if block["type"] != "text" {
            return;
        }
        let Some(text) = block["text"].as_str() else {
            return;
        };
        if text.contains("Cannot read binary file as text:")
            || text.lines().any(|line| {
                line.starts_with("[DENIED]")
                    || line.starts_with("[NOT_FOUND]")
                    || line.starts_with("[WARNING]")
                    || line.starts_with("errorMessage:")
                    || line == "isBinary: true"
            })
            || (tool == "read_multiple_files" && text.contains(": Error - "))
        {
            return;
        }
        let Some(total) = text_bytes.checked_add(text.len()) else {
            return;
        };
        text_bytes = total;
    }
    let Some(warning_text) = warning["text"].as_str() else {
        return;
    };
    // Never replace existing content to make room for advice. Conservatively
    // respect the ordinary text page size and exact aggregate/retention caps.
    if tool == "read_file"
        && text_bytes
            .checked_add(warning_text.len())
            .is_none_or(|size| size > 128 * 1024)
    {
        return;
    }
    let Some(extra) = serde_json::to_vec(&warning)
        .ok()
        .and_then(|bytes| bytes.len().checked_add(1))
    // one new array comma
    else {
        return;
    };
    if extra > 1100
        || !advisory_fits(result, extra, 1024 * 1024)
        || (tool == "read_multiple_files" && !advisory_fits(&result["content"], extra, 850000))
    {
        return;
    }
    if let Some(content) = result["content"].as_array_mut() {
        content.insert(0, warning);
    }
}

impl ServerHandler for Mcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut r = ListToolsResult::default();
        r.tools = list_tools();
        Ok(r)
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let tool = request.name.to_string();
        let Some(access) = ctx
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<AuthenticatedClient>())
            .map(|principal| principal.0.clone())
        else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "authenticated account required",
            )])
            .into());
        };
        let mut a = Value::Object(request.arguments.unwrap_or_default());
        let value = match tool.as_str() {
            "list_devices" => {
                let rows = self.0.list_mcp_scoped(&access);
                if rows["isError"] == true {
                    rows
                } else {
                    ok(rows.to_string())
                }
            }
            "who_am_i" => self.0.who_am_i(&access),
            "review_device_call" => self.0.review(&a, &access),
            name @ ("search_remote_support"
            | "read_remote_support_article"
            | "report_remote_support_outcome") => self.0.support_call(name, &a, &access),
            "list_remote_tool_calls" => self
                .0
                .recent_deferred_scoped(a["limit"].as_u64().unwrap_or(20) as usize, &access),
            "get_tool_result" => match a["call_id"].as_str().and_then(|id| id.parse().ok()) {
                Some(id) => self.0.call_result_scoped(id, &access),
                None => fail("invalid call_id"),
            },
            name if ALL_LOCAL.contains(&name)
                || PROCESS_TOOLS.contains(&name)
                || SEARCH_TOOLS.contains(&name)
                || HISTORY_TOOLS.contains(&name)
                || matches!(name, "ping" | "shutdown") =>
            {
                let id = self.0.select_device_scoped(a.get("deviceId"), &access);
                if let Some(id) = id {
                    a.as_object_mut().unwrap().remove("deviceId");
                    let warning = read_argument_advisory(name, &a);
                    let mut result = self
                        .0
                        .dispatch_mcp_scoped(id, tool.to_owned(), a, &access)
                        .await;
                    if let Some(warning) = warning {
                        present_read_advisory(name, &mut result, warning);
                    }
                    result
                } else {
                    fail(
                        "deviceId is required when no or multiple devices are online, or the provided ID/name is invalid or ambiguous",
                    )
                }
            }
            _ => fail("tool not present in this isolated build"),
        };
        let result: CallToolResult = serde_json::from_value(value).unwrap_or_else(|_| {
            CallToolResult::error(vec![ContentBlock::text("invalid tool result")])
        });
        Ok(result.into())
    }
}

#[cfg(test)]
mod legacy_review_tests {
    use super::*;

    #[tokio::test]
    async fn legacy_decision_auth_expiry_generation_and_one_use_remain_guarded() {
        let token = secret();
        let relay = Relay::new(&token).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let device = Uuid::new_v4();
        let insert = |generation, deadline| {
            let id = Uuid::new_v4();
            relay.inner.lock().unwrap().reviews.insert(
                id,
                Review {
                    scope: Scope::Fixture,
                    device,
                    generation,
                    tool: "start_process".into(),
                    args: json!({"command":"fixture"}),
                    summary: "fixture".into(),
                    deadline,
                },
            );
            id
        };
        let live = Instant::now() + Duration::from_secs(300);
        let cancelled = insert(None, live);
        let decision = |id, run| Json(ReviewDecision { review_id: id, run });
        assert_eq!(
            review_decision(
                State(relay.clone()),
                HeaderMap::new(),
                decision(cancelled, true)
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            review_decision(
                State(relay.clone()),
                headers.clone(),
                decision(cancelled, false)
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            review_decision(
                State(relay.clone()),
                headers.clone(),
                decision(cancelled, true)
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        let expired = insert(None, Instant::now() - Duration::from_secs(1));
        assert_eq!(
            review_decision(
                State(relay.clone()),
                headers.clone(),
                decision(expired, true)
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        let stale = insert(Some(Uuid::new_v4()), live);
        assert_eq!(
            review_decision(State(relay.clone()), headers.clone(), decision(stale, true))
                .await
                .status(),
            StatusCode::CONFLICT
        );
        assert!(relay.inner.lock().unwrap().reviews.is_empty());
    }
}

#[cfg(test)]
mod transport_host_tests {
    use super::*;

    #[tokio::test]
    async fn named_mcp_transport_accepts_only_configured_public_authority() {
        let token = secret();
        let relay = Relay::new(&token).unwrap();
        // Real HTTP transport on an isolated loopback port. The synthetic
        // owner credential is used only by this unit fixture; production
        // still passes through the independent OIDC/OAuth authority gate.
        let router = relay.mcp_router(Some("https://commander.example"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://{address}/mcp");
        let initialize = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "named-host-test", "version": "1"}
            }
        });
        let req = |host: &str| {
            client
                .post(&url)
                .header(reqwest::header::HOST, host)
                .header(
                    reqwest::header::ACCEPT,
                    "application/json, text/event-stream",
                )
                .json(&initialize)
        };
        let allowed = req("commander.example")
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(allowed.status(), StatusCode::OK);
        let body = allowed.text().await.unwrap();
        assert!(body.contains("\"result\""));
        let tools = client
            .post(&url)
            .header(reqwest::header::HOST, "commander.example")
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .header("MCP-Protocol-Version", "2025-11-25")
            .bearer_auth(&token)
            .json(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(tools.status(), StatusCode::OK);
        let body = tools.text().await.unwrap();
        assert!(body.contains("\"list_devices\"") && body.contains("\"read_file\""));
        for invalid in ["foreign.example", "localhost", "127.0.0.1"] {
            let denied = req(invalid).bearer_auth(&token).send().await.unwrap();
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        }
        let unauthorized = req("commander.example").send().await.unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        task.abort();
    }
}

#[cfg(test)]
mod read_advisory_tests {
    use super::*;

    #[test]
    fn only_static_names_are_advised_and_ambiguous_arguments_are_skipped() {
        let warning = read_argument_advisory("read_file", &json!({"path":"fixture","view_range":[1,2],"deviceId":"fixture","options":{"unknown":true}})).unwrap();
        assert_eq!(
            warning["text"],
            "You sent parameters not supported by this tool, which were ignored: view_range. Supported parameters for read_file: path, isUrl, offset, length, sheet, range, options, origin."
        );
        let multi =
            read_argument_advisory("read_file", &json!({"recursive":true,"includeHash":false}))
                .unwrap();
        assert!(
            multi["text"]
                .as_str()
                .unwrap()
                .contains("includeHash, recursive.")
        );
        for args in [
            json!({"path":"fixture","options":{"unknown":true}}),
            json!({"view_range":1,"secret":2}),
            json!({"view_range":1,"unknown":2}),
            json!({"view_range":1,"origin":"ui"}),
            json!({"view_range":1,"isUrl":true}),
            json!({"view_range":1,"path":"fixture","origin":"invalid"}),
            json!({"view_range":1,"bad\nname":0}),
        ] {
            assert!(read_argument_advisory("read_file", &args).is_none());
        }
        assert!(read_argument_advisory("get_file_info", &json!({"view_range":1,"recursive":1,"includeHash":1,"isUrl":false,"offset":1,"length":1,"sheet":1,"range":1,"options":1})).is_none());
        assert!(
            read_argument_advisory("get_file_info", &json!({"view_range":1,("a".repeat(65)):1}))
                .is_none()
        );
        assert!(read_argument_advisory("write_file", &json!({"view_range":1})).is_none());
    }

    #[test]
    fn serialized_advisory_respects_exact_existing_caps() {
        for (tool, cap) in [
            ("get_file_info", 1024 * 1024),
            ("read_multiple_files", 850000),
        ] {
            let warning = read_argument_advisory(tool, &json!({"view_range":1})).unwrap();
            let extra = serde_json::to_vec(&warning).unwrap().len() + 1;
            for target in [cap - 1, cap, cap + 1] {
                let mut result = ok("");
                let measured = if tool == "read_multiple_files" {
                    &result["content"]
                } else {
                    &result
                };
                let pad = target - extra - serde_json::to_vec(measured).unwrap().len();
                result["content"][0]["text"] = json!("x".repeat(pad));
                let before = result.clone();
                present_read_advisory(tool, &mut result, warning.clone());
                if target <= cap {
                    let measured = if tool == "read_multiple_files" {
                        &result["content"]
                    } else {
                        &result
                    };
                    assert_eq!(serde_json::to_vec(measured).unwrap().len(), target);
                    assert_eq!(result["content"][0], warning);
                    assert_eq!(result["content"][1], before["content"][0]);
                } else {
                    assert_eq!(result, before);
                }
            }
        }
        let warning = read_argument_advisory("read_file", &json!({"view_range":1})).unwrap();
        let warning_len = warning["text"].as_str().unwrap().len();
        for target in [128 * 1024 - 1, 128 * 1024, 128 * 1024 + 1] {
            let mut result = ok("x".repeat(target - warning_len));
            let before = result.clone();
            present_read_advisory("read_file", &mut result, warning.clone());
            assert_eq!(
                result["content"].as_array().unwrap().len(),
                if target <= 128 * 1024 { 2 } else { 1 }
            );
            if target > 128 * 1024 {
                assert_eq!(result, before);
            }
        }
    }

    #[test]
    fn blocked_partial_binary_and_deferred_results_are_immutable() {
        for (tool, mut value) in [
            ("read_file", fail("denied")),
            ("read_file", ok("Cannot read binary file as text: fixture")),
            (
                "read_file",
                json!({"content":[{"type":"image","data":"AA==","mimeType":"image/png"}]}),
            ),
            ("list_directory", ok("[DENIED] fixture")),
            ("list_directory", ok("[NOT_FOUND] fixture")),
            ("list_directory", ok("[WARNING] bounded")),
            (
                "get_file_info",
                ok("fileType: text\nerrorMessage: unavailable"),
            ),
            ("read_multiple_files", ok("fixture: Error - denied")),
            (
                "read_file",
                json!({"content":[{"type":"text","text":"pending"}],"structuredContent":{"call_id":"synthetic","status":"pending"}}),
            ),
        ] {
            let warning = read_argument_advisory(tool, &json!({"view_range":1})).unwrap();
            let before = value.clone();
            present_read_advisory(tool, &mut value, warning);
            assert_eq!(value, before);
        }
    }
}

#[cfg(test)]
mod installer_routes_tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[tokio::test]
    async fn dashboard_brand_and_early_theme_are_exact_public_assets() {
        let relay = Relay::new(&secret()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, relay.router()).await.unwrap();
        });
        let origin = format!("http://{addr}");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let html = client
            .get(&origin)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!html.contains("data-regional-language"));
        for (country, expected) in [
            ("CN", Some("zh-CN")),
            ("HK", Some("zh-CN")),
            ("TW", Some("zh-CN")),
            ("MO", Some("zh-CN")),
            ("US", Some("en")),
            ("XX", None),
            ("T1", None),
            ("CN,US", None),
        ] {
            let response = client
                .get(&origin)
                .header("cf-ipcountry", country)
                .send()
                .await
                .unwrap();
            assert_eq!(response.headers()["cache-control"], "no-store");
            let body = response.text().await.unwrap();
            match expected {
                Some(lang) => assert!(body.contains(&format!("data-regional-language=\"{lang}\""))),
                None => assert_eq!(body, html),
            }
        }
        assert!(html.contains("href=\"/assets/commander-icon.svg\""));
        assert!(
            html.find("src=\"/assets/theme-init.js\"").unwrap()
                < html.find("href=\"/assets/dashboard.css\"").unwrap()
        );
        assert!(html.contains("id=\"signin\" class=\"signin\" hidden"));
        for (path, mime, expected) in [
            (
                "/assets/commander-icon.svg",
                "image/svg+xml",
                include_bytes!("../assets/ai-commander.svg").as_slice(),
            ),
            (
                "/assets/theme-init.js",
                "text/javascript; charset=utf-8",
                include_bytes!("../web/theme-init.js").as_slice(),
            ),
        ] {
            let url = format!("{origin}{path}");
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()["content-type"], mime);
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
            assert_eq!(response.headers()["content-security-policy"], CSP);
            assert!(!response.headers().contains_key("set-cookie"));
            assert!(
                !response
                    .headers()
                    .contains_key("access-control-allow-origin")
            );
            assert_eq!(response.bytes().await.unwrap().as_ref(), expected);
            assert_eq!(
                client.post(&url).send().await.unwrap().status(),
                StatusCode::METHOD_NOT_ALLOWED
            );
        }
        assert_eq!(
            format!(
                "{:x}",
                Sha256::digest(include_bytes!("../assets/ai-commander.svg"))
            ),
            "c89325bfa28d6c0883e28db19893e59fcfc0d28180cc9523946d5f70abe80371"
        );
        assert_eq!(
            client
                .get(format!("{origin}/devices"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        task.abort();
    }

    #[tokio::test]
    async fn versioned_bootstraps_are_exact_public_bytes_without_opening_owner_routes() {
        let relay = Relay::new(&secret()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, relay.router()).await.unwrap();
        });
        let origin = format!("http://{addr}");
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let js = include_str!("../web/dashboard.js");
        for (path, expected, published_hash, short, wrapped) in [
            (
                "/install/v0.1.0-preview.1/linux.sh",
                include_bytes!("../scripts/install-remote-linux.sh").as_slice(),
                "cbd10d02462fee4c736ab88bbf733b61717c6b8e8c20a6767f8099c3439ed360",
                false,
                false,
            ),
            (
                "/install/v0.1.0-preview.1/windows.ps1",
                include_bytes!("../scripts/install-remote-windows.ps1").as_slice(),
                "dde4b5f8bbfffb9087c1111fb033b86faaeaf49ad9a98522ab232bb5c680d367",
                false,
                false,
            ),
            (
                "/install/v0.1.0/linux.sh",
                include_bytes!("../scripts/install-remote-linux-v0.1.0.sh").as_slice(),
                "d549f467e80b5adc271e751f22e70da3e48a93aea352e06460e624ead8d7f4c8",
                false,
                false,
            ),
            (
                "/install/v0.1.0/windows.ps1",
                WINDOWS_V010_PIPE_SCRIPT.as_bytes(),
                "b98d9d5d4f6756d36ee38d1041c9b791b79a8ea304a5b1d82256237e644c18cd",
                false,
                true,
            ),
            (
                "/install/v0.2.0/linux.sh",
                include_bytes!("../scripts/install-remote-linux-v0.2.0.sh").as_slice(),
                "936ef1244132b1870204790262e34d9da7111d4811902afb6823cefd44cbe0c3",
                false,
                false,
            ),
            (
                "/install/v0.2.0/windows.ps1",
                WINDOWS_PIPE_SCRIPT.as_bytes(),
                "c83bcb58c2649bd2377ec4de4068b9e69789bcb01f64878805cd8f6d13a9bab9",
                false,
                true,
            ),
            (
                "/install/v0.2.2/linux.sh",
                include_bytes!("../scripts/install-remote-linux-v0.2.2.sh").as_slice(),
                "d29a024622760cf5f1c62b4898a271154ca7bf2197dfd2078a6641778bb81fc9",
                false,
                false,
            ),
            (
                "/install/v0.2.3/linux.sh",
                include_bytes!("../scripts/install-remote-linux-v0.2.3.sh").as_slice(),
                "f74a2fa925fdea02b182f6fc8b0c0a92bb1ccb221181765f463c31eca33ea617",
                false,
                false,
            ),
            (
                "/install/v0.3.0/linux.sh",
                include_bytes!("../scripts/install-remote-linux-v0.3.0.sh").as_slice(),
                "deb7e6c3323b1a985189e981b85629004849a350c63e618629c0911d8e698f0b",
                false,
                false,
            ),
            (
                "/install/linux.sh",
                include_bytes!("../scripts/install-remote-linux-v0.3.0.sh").as_slice(),
                "deb7e6c3323b1a985189e981b85629004849a350c63e618629c0911d8e698f0b",
                true,
                false,
            ),
            (
                "/install/v0.2.1/windows.ps1",
                WINDOWS_V021_PIPE_SCRIPT.as_bytes(),
                "5ae5fb7cfdf22170c320ecfa5b4e3eb97613b0e89ee846e69d30020dec4922ea",
                false,
                true,
            ),
            (
                "/install/v0.2.2/windows.ps1",
                WINDOWS_V022_PIPE_SCRIPT.as_bytes(),
                "34cb377bb6b9f6e3198dfafaebf64be0e83d2bcd9a9d53df3b6f27585c0c244d",
                false,
                true,
            ),
            (
                "/install/v0.2.3/windows.ps1",
                WINDOWS_V023_PIPE_SCRIPT.as_bytes(),
                "aac04ef10ca79d0726bb4fb77d5dde6ee129e54cb80783791cb1212eeba3a446",
                false,
                true,
            ),
            (
                "/install/v0.3.0/windows.ps1",
                WINDOWS_V030_PIPE_SCRIPT.as_bytes(),
                "7e5f4dd7f2b270e008586b3649c6a2fca2f7e0e72a42e00a15dcf7aa5210da9c",
                false,
                true,
            ),
            (
                "/install/windows.ps1",
                WINDOWS_V030_PIPE_SCRIPT.as_bytes(),
                "7e5f4dd7f2b270e008586b3649c6a2fca2f7e0e72a42e00a15dcf7aa5210da9c",
                true,
                true,
            ),
        ] {
            let url = format!("{origin}{path}");
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()["content-type"],
                "text/plain; charset=utf-8"
            );
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
            assert!(
                !response
                    .headers()
                    .contains_key("access-control-allow-origin")
            );
            assert!(!response.headers().contains_key("set-cookie"));
            assert!(!response.headers().contains_key("location"));
            let bytes = response.bytes().await.unwrap();
            assert_eq!(bytes.as_ref(), expected);
            let script = if wrapped {
                bytes
                    .strip_prefix(b"& {\n")
                    .and_then(|body| body.strip_suffix(b"\n}\n"))
                    .unwrap()
            } else {
                bytes.as_ref()
            };
            let hash = format!("{:x}", Sha256::digest(script));
            // Exact static bytes remain independently checked, while the
            // approved shortened browser command no longer includes this hash.
            assert_eq!(hash, published_hash);
            if wrapped {
                let (raw, wrapper_hash) = if path.starts_with("/install/v0.1.0/") {
                    (
                        include_bytes!("../scripts/install-remote-windows-v0.1.0.ps1").as_slice(),
                        "bffba6008a6949a7b59b24994a450a061e39ed81220829611516000ebda2b9aa",
                    )
                } else if path.starts_with("/install/v0.2.0/") {
                    (
                        include_bytes!("../scripts/install-remote-windows-v0.2.0.ps1").as_slice(),
                        "078f7494e312848b2463423e85f8416fb52cc48e45efc2e1fa0f140de1512151",
                    )
                } else if path.starts_with("/install/v0.2.1/") {
                    (
                        include_bytes!("../scripts/install-remote-windows-v0.2.1.ps1").as_slice(),
                        "2de176c56905834d8359f5ad1a0673dcab88f9c1a85ad0468efa60b89223eeb5",
                    )
                } else if path.starts_with("/install/v0.2.2/") {
                    (
                        include_bytes!("../scripts/install-remote-windows-v0.2.2.ps1").as_slice(),
                        "55a54e5988fbef00b5aaec57dcee7854c8df60ad5f353f933b9cb2b7dd68dcf3",
                    )
                } else if path.starts_with("/install/v0.2.3/") {
                    (
                        include_bytes!("../scripts/install-remote-windows-v0.2.3.ps1").as_slice(),
                        "a3e96e6442d458b67c20ff0c593fc4168036fb98e468b4febbf51a78b8ab82c8",
                    )
                } else {
                    (
                        include_bytes!("../scripts/install-remote-windows-v0.3.0.ps1").as_slice(),
                        "cb5a9e0d1d100d5b689c28816a2ff70c54f16569042c78ec844bc2de7ad3b2cd",
                    )
                };
                assert_eq!(script, raw);
                assert_eq!(format!("{:x}", Sha256::digest(&bytes)), wrapper_hash);
            }
            assert!(!js.contains(&hash));
            assert_eq!(js.contains(path), short);
            if short
                || path.starts_with("/install/v0.1.0/")
                || path.starts_with("/install/v0.2.0/")
                || path.starts_with("/install/v0.2.1/")
                || path.starts_with("/install/v0.2.2/")
                || path.starts_with("/install/v0.2.3/")
                || path.starts_with("/install/v0.3.0/")
            {
                assert_eq!(
                    client.head(&url).send().await.unwrap().status(),
                    StatusCode::METHOD_NOT_ALLOWED
                );
            }
            assert_eq!(
                client.post(&url).send().await.unwrap().status(),
                StatusCode::METHOD_NOT_ALLOWED
            );
        }

        for (path, expected) in [
            ("/install/zh/linux.sh", LINUX_V030_ZH_SCRIPT.as_bytes()),
            ("/install/en/linux.sh", LINUX_V030_EN_SCRIPT.as_bytes()),
            ("/install/zh/windows.ps1", WINDOWS_V030_ZH_SCRIPT.as_bytes()),
            ("/install/en/windows.ps1", WINDOWS_V030_EN_SCRIPT.as_bytes()),
        ] {
            let url = format!("{origin}{path}");
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.bytes().await.unwrap().as_ref(), expected);
            assert_eq!(
                client.head(&url).send().await.unwrap().status(),
                StatusCode::METHOD_NOT_ALLOWED
            );
        }

        // Stable metadata is publicly readable but contains only the
        // exact formal release version and immutable same-origin script hash.
        // Candidate source/package versions cannot silently advance the pin.
        for (channel, path, pin) in [
            (
                "/install/windows-release.json",
                "/install/v0.3.0/windows.ps1",
                WINDOWS_RELEASE_INSTALLER_SHA256,
            ),
            (
                "/install/linux-release.json",
                "/install/v0.3.0/linux.sh",
                LINUX_RELEASE_INSTALLER_SHA256,
            ),
        ] {
            let response = client
                .get(format!("{origin}{channel}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()["content-type"], "application/json");
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
            for header in [
                "set-cookie",
                "location",
                "access-control-allow-origin",
                "www-authenticate",
            ] {
                assert!(!response.headers().contains_key(header));
            }
            assert_eq!(
                response.json::<Value>().await.unwrap(),
                json!({"version":"v0.3.0","installer_sha256":pin})
            );
            let installer = client.get(format!("{origin}{path}")).send().await.unwrap();
            assert_eq!(installer.status(), StatusCode::OK);
            assert_eq!(
                format!("{:x}", Sha256::digest(installer.bytes().await.unwrap())),
                pin
            );
            assert_eq!(
                client
                    .head(format!("{origin}{channel}"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::METHOD_NOT_ALLOWED
            );
            assert_eq!(
                client
                    .post(format!("{origin}{channel}"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::METHOD_NOT_ALLOWED
            );
        }
        assert_eq!(
            release_metadata(
                "v0.3.0",
                WINDOWS_RELEASE_INSTALLER_SHA256,
                "not the verified script"
            )
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // Explicit startup repair invokes the same pinned raw installer
        // with its local confirmation flag. The normal installer remains
        // non-mutating for already valid or unknown pairing status.
        for (repair_path, expected, raw, hash) in [
            (
                "/install/v0.2.1/windows-repair.ps1",
                WINDOWS_V021_REPAIR_SCRIPT.as_bytes(),
                include_bytes!("../scripts/install-remote-windows-v0.2.1.ps1").as_slice(),
                "b3c9d4f1ded0fe52ee77b1fabe221b85eb766f90aaf88522b254fa9d3d1b8670",
            ),
            (
                "/install/v0.2.2/windows-repair.ps1",
                WINDOWS_V022_REPAIR_SCRIPT.as_bytes(),
                include_bytes!("../scripts/install-remote-windows-v0.2.2.ps1").as_slice(),
                "47f144f8daba4bb0a8500778541b724d6c68810b6cc26a5127a8a7e97210a1a1",
            ),
            (
                "/install/v0.2.3/windows-repair.ps1",
                WINDOWS_V023_REPAIR_SCRIPT.as_bytes(),
                include_bytes!("../scripts/install-remote-windows-v0.2.3.ps1").as_slice(),
                "eed6c9b956fed6b70eadd26f15f64dd96e573e6c0fab45bb5757430920b33420",
            ),
            (
                "/install/v0.3.0/windows-repair.ps1",
                WINDOWS_V030_REPAIR_SCRIPT.as_bytes(),
                include_bytes!("../scripts/install-remote-windows-v0.3.0.ps1").as_slice(),
                "05113093a93192b00ffe2de6f0273120fe1e93746994bdde3030c9e1339e5eac",
            ),
            (
                "/install/windows-repair.ps1",
                WINDOWS_V030_REPAIR_SCRIPT.as_bytes(),
                include_bytes!("../scripts/install-remote-windows-v0.3.0.ps1").as_slice(),
                "05113093a93192b00ffe2de6f0273120fe1e93746994bdde3030c9e1339e5eac",
            ),
        ] {
            let repair_url = format!("{origin}{repair_path}");
            let response = client.get(&repair_url).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()["content-type"],
                "text/plain; charset=utf-8"
            );
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
            assert!(!response.headers().contains_key("set-cookie"));
            assert!(!response.headers().contains_key("location"));
            assert!(
                !response
                    .headers()
                    .contains_key("access-control-allow-origin")
            );
            let repair = response.bytes().await.unwrap();
            assert_eq!(repair.as_ref(), expected);
            assert_eq!(
                repair
                    .strip_prefix(b"& {\n")
                    .and_then(|body| body.strip_suffix(b"\n} -RepairStartup\n"))
                    .unwrap(),
                raw
            );
            assert_eq!(format!("{:x}", Sha256::digest(&repair)), hash);
            assert_eq!(
                client.head(&repair_url).send().await.unwrap().status(),
                StatusCode::METHOD_NOT_ALLOWED
            );
            assert_eq!(
                client.post(&repair_url).send().await.unwrap().status(),
                StatusCode::METHOD_NOT_ALLOWED
            );
        }
        assert!(!WINDOWS_V021_PIPE_SCRIPT.ends_with("} -RepairStartup\n"));
        assert!(!WINDOWS_V022_PIPE_SCRIPT.ends_with("} -RepairStartup\n"));
        assert!(!WINDOWS_V023_PIPE_SCRIPT.ends_with("} -RepairStartup\n"));
        assert!(!WINDOWS_V030_PIPE_SCRIPT.ends_with("} -RepairStartup\n"));
        for path in ["/devices", "/audit", "/review/pending"] {
            assert_eq!(
                client
                    .get(format!("{origin}{path}"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            client
                .post(format!("{origin}/device/approve"))
                .json(&json!({"user_code":"TEST"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let session: Value = client
            .get(format!("{origin}/admin/session"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(session["authenticated"], false);
        assert!(session.get("csrf").is_none());
        assert_eq!(
            client
                .get(format!("{origin}/install/unknown/linux.sh"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        for path in [
            "/install/unknown",
            "/install/linux.sh/extra",
            "/install/v0.2.2/linux.sh/extra",
            "/install/v0.2.3/linux.sh/extra",
            "/install/v0.3.0/linux.sh/extra",
            "/install/windows.ps1/extra",
            "/install/windows-repair.ps1/extra",
            "/install/v0.2.1/windows-repair.ps1/extra",
            "/install/v0.2.2/windows.ps1/extra",
            "/install/v0.2.2/windows-repair.ps1/extra",
            "/install/v0.2.3/windows.ps1/extra",
            "/install/v0.2.3/windows-repair.ps1/extra",
            "/install/v0.3.0/windows.ps1/extra",
            "/install/v0.3.0/windows-repair.ps1/extra",
            "/i/l",
            "/i/w",
        ] {
            assert_eq!(
                client
                    .get(format!("{origin}{path}"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }
        task.abort();
    }
}

#[cfg(test)]
mod device_release_notice_tests {
    use super::*;
    use tokio_tungstenite::{
        connect_async,
        tungstenite::{Message as ClientMessage, client::IntoClientRequest},
    };

    #[tokio::test]
    async fn authenticated_device_platform_retains_only_valid_ready_claims() {
        use std::os::unix::fs::DirBuilderExt;
        let owner = secret();
        let token = secret();
        let other_token = secret();
        let bound_token = secret();
        let id = Uuid::new_v4();
        let other = Uuid::new_v4();
        let bound = Uuid::new_v4();
        let temp = std::env::temp_dir().join(format!("aic-platform-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&temp)
            .unwrap();
        let path = temp.join("relay.sqlite");
        {
            let db = Db::open(&path).unwrap();
            db.upsert(id, "fixture-a", &digest(&token), false).unwrap();
            db.upsert(other, "fixture-b", &digest(&other_token), false)
                .unwrap();
            let binding = crate::device_binding::DeviceBinding::new(
                "fixture-client".into(),
                Uuid::new_v4(),
                1,
            )
            .unwrap();
            let event = Audit {
                time: 1,
                device: Some(bound),
                event: "pairing".into(),
                tool: None,
                outcome: "completed_full_wire_pending".into(),
            };
            db.insert_full_pending(
                bound,
                "fixture-bound",
                &digest(&bound_token),
                &binding,
                &serde_json::to_string(&event).unwrap(),
            )
            .unwrap();
        }
        let relay = Relay::persistent(&owner, &path).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = relay.clone();
        let task = tokio::spawn(async move {
            axum::serve(listener, serving.router()).await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://{addr}/devices");
        let read = || async {
            client
                .get(&url)
                .header("connection", "close")
                .bearer_auth(&owner)
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        };
        let row = |rows: &Value, id: Uuid| {
            rows.as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == json!(id))
                .unwrap()
                .clone()
        };
        let request = |credential: &str, platforms: &[&str]| {
            let mut request = format!("ws://{addr}/agent").into_client_request().unwrap();
            request.headers_mut().insert(
                "authorization",
                format!("Bearer {credential}").parse().unwrap(),
            );
            for platform in platforms {
                request
                    .headers_mut()
                    .append("x-aic-platform", platform.parse().unwrap());
            }
            request
        };
        assert_eq!(
            client
                .get(&url)
                .header("connection", "close")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(
            matches!(connect_async(request(&secret(), &["linux"])).await,
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) if response.status()==StatusCode::UNAUTHORIZED)
        );
        assert!(
            matches!(connect_async(request(&bound_token, &["linux"])).await,
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) if response.status()==StatusCode::FORBIDDEN)
        );
        assert!(
            read()
                .await
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r.get("platform").is_none())
        );
        for (claim, expected) in [
            (vec![], None),
            (vec!["Windows"], None),
            (vec!["linux", "windows"], None),
            (vec!["linux"], Some("linux")),
            (vec![], Some("linux")),
            (vec!["linux", "linux"], Some("linux")),
            (vec!["windows"], Some("windows")),
            (vec!["unknown"], Some("windows")),
        ] {
            let (mut socket, _) = connect_async(request(&token, &claim)).await.unwrap();
            assert!(
                matches!(socket.next().await.unwrap().unwrap(),ClientMessage::Text(text)
                if serde_json::from_str::<Value>(&text).unwrap()["device_id"] == json!(id))
            );
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let rows = read().await;
                let current = row(&rows, id);
                assert!(row(&rows, other).get("platform").is_none());
                assert!(row(&rows, bound).get("platform").is_none());
                if current["status"] == "online"
                    && current.get("platform").and_then(Value::as_str) == expected
                {
                    let mut exact = json!({
                        "id": id,
                        "device_name": "fixture-a",
                        "status": "online",
                    });
                    if let Some(platform) = expected {
                        exact["platform"] = json!(platform);
                    }
                    assert_eq!(current, exact);
                    let mcp = row(&relay.list_mcp(), id);
                    assert_eq!(mcp.get("platform").and_then(Value::as_str), expected);
                    assert_eq!(mcp["id"], exact["id"]);
                    assert_eq!(mcp["device_name"], exact["device_name"]);
                    assert_eq!(mcp["status"], exact["status"]);
                    assert_eq!(mcp["app_version"], Value::Null);
                    assert_eq!(
                        mcp.as_object().unwrap().len(),
                        if expected.is_some() { 7 } else { 6 }
                    );
                    break;
                }
                assert!(Instant::now() < deadline, "platform claim did not appear");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            socket.close(None).await.unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let current = row(&read().await, id);
                if current["status"] == "offline" {
                    let mut exact = json!({
                        "id": id,
                        "device_name": "fixture-a",
                        "status": "offline",
                    });
                    if let Some(platform) = expected {
                        exact["platform"] = json!(platform);
                    }
                    let last = current["last_connection_event_at_unix_seconds"]
                        .as_u64()
                        .expect("retained disconnect observation");
                    assert!(last > 0);
                    exact["last_connection_event_at_unix_seconds"] = json!(last);
                    assert_eq!(current, exact);
                    break;
                }
                assert!(Instant::now() < deadline, "connection not cleaned up");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        task.abort();
        let _ = task.await;
        drop(relay);
        let restored = Relay::persistent(&owner, &path).unwrap();
        assert_eq!(row(&restored.list(), id)["platform"], "windows");
        assert_eq!(row(&restored.list(), id)["status"], "offline");
        assert!(row(&restored.list(), other).get("platform").is_none());
        assert!(row(&restored.list(), bound).get("platform").is_none());
        assert!(
            !restored
                .list_mcp()
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["id"] == json!(bound))
        );
        drop(restored);
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn display_alias_persists_and_never_changes_device_identity() {
        use crate::device_binding::DeviceBinding;
        use std::os::unix::fs::DirBuilderExt;
        let owner = secret();
        let temp = std::env::temp_dir().join(format!("aic-alias-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&temp)
            .unwrap();
        let path = temp.join("relay.sqlite");
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let token = digest(&secret());
        {
            let db = Db::open(&path).unwrap();
            db.upsert(a, "alpha", &token, false).unwrap();
            db.upsert(b, "beta", &digest(&secret()), false).unwrap();
        }
        let relay = Relay::persistent(&owner, &path).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {owner}").parse().unwrap());
        let rename = |id, alias| {
            rename_device(
                State(relay.clone()),
                headers.clone(),
                Json(RenameDevice {
                    device_id: id,
                    alias,
                }),
            )
        };
        assert_eq!(
            rename(a, json!(" 华为 Server ")).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            rename(b, json!("华为 server")).await.status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            rename(a, json!("beta")).await.status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            rename(a, json!(b.to_string())).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            rename(a, json!("a\nb")).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            rename(a, json!("x".repeat(65))).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            rename(Uuid::new_v4(), json!("other")).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            relay.select_device(Some(&json!("华为 server")), None),
            Some(a)
        );
        assert_eq!(relay.select_device(Some(&json!(a)), None), Some(a));
        assert_eq!(relay.select_device(Some(&json!("alpha")), None), Some(a));
        assert_eq!(relay.select_device(Some(&json!("missing")), None), None);
        let list = relay.list();
        let mcp = relay.list_mcp_for(None);
        for rows in [list, mcp] {
            let row = rows
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == json!(a))
                .unwrap();
            assert_eq!(row["device_name"], "华为 Server");
            assert_eq!(row["original_device_name"], "alpha");
            assert_eq!(row["device_alias"], "华为 Server");
        }
        // A future pairing could report a raw name equal to an existing alias.
        // Fail ambiguous names even when one device is bound to another client.
        {
            let mut i = relay.inner.lock().unwrap();
            let d = i.devices.get_mut(&b).unwrap();
            d.name = "华为 server".into();
            d.binding = Some(DeviceBinding::new("other".into(), Uuid::new_v4(), 1).unwrap());
            assert_eq!(i.devices.get(&a).unwrap().token_hash, token);
        }
        assert_eq!(relay.select_device(Some(&json!("华为 server")), None), None);
        drop(relay);
        let restored = Relay::persistent(&owner, &path).unwrap();
        assert_eq!(
            restored.select_device(Some(&json!("华为 Server")), None),
            Some(a)
        );
        let result = rename_device(
            State(restored.clone()),
            headers,
            Json(RenameDevice {
                device_id: a,
                alias: Value::Null,
            }),
        )
        .await;
        assert_eq!(result.status(), StatusCode::OK);
        assert_eq!(
            restored.select_device(Some(&json!("华为 Server")), None),
            None
        );
        assert_eq!(restored.select_device(Some(&json!("alpha")), None), Some(a));
        drop(restored);
        let db = Db::open(&path).unwrap();
        let row = db
            .devices()
            .unwrap()
            .into_iter()
            .find(|r| r.id == a)
            .unwrap();
        assert_eq!(row.name, "alpha");
        assert_eq!(row.hash, token);
        assert_eq!(row.alias, None);
        drop(db);
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn authenticated_release_claim_is_connection_local_and_advisory() {
        let owner = secret();
        let relay = Relay::new(&owner).unwrap();
        let token = secret();
        let other_token = secret();
        let id = Uuid::new_v4();
        let other = Uuid::new_v4();
        {
            let mut inner = relay.inner.lock().unwrap();
            for (id, token) in [(id, &token), (other, &other_token)] {
                inner.devices.insert(
                    id,
                    Device {
                        scope: Scope::Fixture,
                        name: format!("fixture-{id}"),
                        alias: None,
                        token_hash: digest(token),
                        revoked: false,
                        conn: None,
                        binding: None,
                        platform: None,
                    },
                );
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = relay.clone();
        let task = tokio::spawn(async move {
            axum::serve(listener, serving.router()).await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://{addr}/devices");
        let read = || async {
            client
                .get(&url)
                .bearer_auth(&owner)
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        };
        let request = |credential: &str, versions: &[&str]| {
            let mut request = format!("ws://{addr}/agent").into_client_request().unwrap();
            request.headers_mut().insert(
                "authorization",
                format!("Bearer {credential}").parse().unwrap(),
            );
            for version in versions {
                request
                    .headers_mut()
                    .append("x-aic-release-version", version.parse().unwrap());
            }
            request
        };
        assert_eq!(
            client.get(&url).send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .get(&url)
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let unauthorized = connect_async(request(&secret(), &["v9.0.0"])).await;
        assert!(matches!(
            unauthorized,
            Err(tokio_tungstenite::tungstenite::Error::Http(response))
            if response.status() == StatusCode::UNAUTHORIZED
        ));
        let row = |rows: &Value, id: Uuid| {
            rows.as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == json!(id))
                .unwrap()
                .clone()
        };
        for (versions, expected) in [
            (vec!["v0.1.0-preview.0"], Some("v0.1.0-preview.0")),
            (vec!["v0.1.0-preview.1"], Some("v0.1.0-preview.1")),
            (vec!["v0.1.0-preview.10"], Some("v0.1.0-preview.10")),
            (vec!["v0.1.0"], Some("v0.1.0")),
            (vec!["v0.1.0-preview.01"], None),
            (vec!["0.1.0"], None),
            (vec!["v0.1.0", "v9.0.0"], None),
            (vec![], None),
        ] {
            let (mut socket, _) = connect_async(request(&token, &versions)).await.unwrap();
            assert!(matches!(
                socket.next().await.unwrap().unwrap(),
                ClientMessage::Text(text)
                if serde_json::from_str::<Value>(&text).unwrap()["device_id"] == json!(id)
            ));
            let rows = read().await;
            let current = row(&rows, id);
            assert_eq!(current["status"], "online");
            assert_eq!(
                current.get("release_version").and_then(Value::as_str),
                expected
            );
            assert!(row(&rows, other).get("release_version").is_none());
            assert!(
                relay
                    .list_mcp()
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|row| row["app_version"].is_null())
            );
            socket.close(None).await.unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let current = row(&read().await, id);
                if current["status"] == "offline" {
                    assert!(current.get("release_version").is_none());
                    break;
                }
                assert!(Instant::now() < deadline, "connection not cleaned up");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        task.abort();
    }
}

#[cfg(test)]
mod dormant_client_binding_tests {
    use super::*;
    use crate::device_binding::DeviceBinding;

    fn runtime_stamp(device: Uuid, binding: &DeviceBinding, generation: Uuid) -> FullRuntimeStamp {
        let client_nonce = secret();
        let server_nonce = secret();
        let access_grant = binding.access_grant().unwrap();
        let hello = FullRuntimeFrame::Hello {
            device_id: device,
            access_grant: access_grant.clone(),
            client_nonce: client_nonce.clone(),
            execution_contract: FullRuntimeContract::OsUserNativeV1,
        };
        let mut transcript = FullRuntimeTranscript::begin(&hello).unwrap();
        // Use the actual ordered structural protocol, not a hand-built stamp.
        for phase in [
            "challenge",
            "ready",
            "activated",
            "confirm_active",
            "ready_ack",
        ] {
            let frame: FullRuntimeFrame = serde_json::from_value(json!({
                "type": format!("full_runtime_{phase}_v1"),
                "device_id": device,
                "access_grant": access_grant,
                "client_nonce": client_nonce,
                "server_nonce": server_nonce,
                "session_generation": generation,
                "execution_contract": "os_user_native_v1"
            }))
            .unwrap();
            transcript.observe(&frame).unwrap();
        }
        transcript.completed_stamp().unwrap()
    }

    #[test]
    fn queue_and_retained_results_are_epoch_and_client_bound() {
        let issuer = crate::oauth_issuer::test_pairing_issuer(&["client-A", "client-B"]);
        let relay = Relay::new(&secret()).unwrap().with_pairing_issuer(issuer);
        let device = Uuid::new_v4();
        let grant = Uuid::new_v4();
        let generation = Uuid::new_v4();
        let old = Uuid::new_v4();
        let current = Uuid::new_v4();
        let (tx, _rx) = mpsc::channel(1);
        let (stop, _stopped) = watch::channel(ConnectionStop::Running);
        let a = DeviceBinding::new("client-A".into(), grant, 1).unwrap();
        let b = DeviceBinding::restored_runtime(
            "client-A".into(),
            grant,
            2,
            false,
            Some("os_user_native_v1"),
        )
        .unwrap();
        let runtime = runtime_stamp(device, &b, generation);
        let wrong_generation = runtime_stamp(device, &b, Uuid::new_v4());
        let old_runtime = runtime_stamp(device, &a, generation);
        let mut stale = RecordedCall::new(old, device, "read_file".into());
        stale.binding_stamp = Some(a.stamp());
        stale.deferred = true;
        let mut fresh = RecordedCall::new(current, device, "read_file".into());
        fresh.binding_stamp = Some(b.stamp());
        fresh.deferred = true;
        {
            let mut i = relay.inner.lock().unwrap();
            i.devices.insert(
                device,
                Device {
                    scope: Scope::Fixture,
                    name: "synthetic".into(),
                    alias: None,
                    token_hash: digest(&secret()),
                    revoked: false,
                    conn: Some(Connection {
                        scope: Scope::Fixture,
                        generation,
                        runtime: Some(runtime.clone()),
                        release_version: None,
                        update: None,
                        queue: tx,
                        stop,
                    }),
                    binding: Some(b),
                    platform: None,
                },
            );
            i.calls.insert(
                old,
                OwnedCall {
                    scope: Scope::Fixture,
                    record: stale,
                },
            );
            i.calls.insert(
                current,
                OwnedCall {
                    scope: Scope::Fixture,
                    record: fresh,
                },
            );
        }
        let mut no_issuer = relay.clone();
        no_issuer.pairing_issuer = None;
        assert!(!no_issuer.mark_runtime_executing(&runtime, current));
        assert_eq!(
            no_issuer.call_result(current, Some("client-A"))["isError"],
            true
        );
        assert_eq!(
            no_issuer.recent_deferred(20, Some("client-A"))["content"][0]["text"],
            "[]"
        );
        // A bound device on legacy wire remains unusable, even with the
        // correct issuer and retained grant. Restore the verified fixture only.
        {
            let mut i = relay.inner.lock().unwrap();
            i.devices
                .get_mut(&device)
                .unwrap()
                .conn
                .as_mut()
                .unwrap()
                .runtime = None;
        }
        assert!(!relay.mark_executing(device, generation, current));
        assert!(!relay.mark_runtime_executing(&runtime, current));
        assert_eq!(
            relay.call_result(current, Some("client-A"))["isError"],
            true
        );
        {
            let mut i = relay.inner.lock().unwrap();
            i.devices
                .get_mut(&device)
                .unwrap()
                .conn
                .as_mut()
                .unwrap()
                .runtime = Some(runtime.clone());
        }
        assert!(!relay.mark_runtime_executing(&old_runtime, current));
        assert!(!relay.mark_runtime_executing(&runtime, old));
        assert!(!relay.mark_runtime_executing(&wrong_generation, current));
        assert!(relay.mark_runtime_executing(&runtime, current));
        assert_eq!(relay.call_result(old, Some("client-A"))["isError"], true);
        assert_eq!(
            relay.call_result(current, Some("client-B"))["isError"],
            true
        );
        assert_eq!(relay.call_result(current, None)["isError"], true);
        assert_eq!(
            relay.call_result(current, Some("client-A"))["structuredContent"]["call_id"],
            json!(current)
        );
        assert_eq!(
            relay.recent_deferred(20, Some("client-B"))["content"][0]["text"],
            "[]"
        );
        let rows: Value = serde_json::from_str(
            relay.recent_deferred(20, Some("client-A"))["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert_eq!(rows[0]["call_id"], json!(current));
        relay
            .inner
            .lock()
            .unwrap()
            .devices
            .get_mut(&device)
            .unwrap()
            .revoked = true;
        assert_eq!(
            relay.call_result(current, Some("client-A"))["isError"],
            true
        );
    }
}

#[cfg(test)]
mod full_pending_pair_tests {
    use super::*;
    #[tokio::test]
    async fn full_pending_expiry_and_mode_mismatch_never_issue_credential() {
        let relay = Relay::new(&secret()).unwrap();
        let verifier = secret();
        let code = secret();
        let mode = crate::wire::AccessMode::FullCurrentAccountV1;
        let pending = Pending {
            scope: None,
            name: "synthetic".into(),
            challenge: challenge(&verifier),
            user_code: "SYNTHETIC".into(),
            deadline: Instant::now() + Duration::from_secs(5),
            approved: false,
            requested_access: Some(mode),
            selected_client_id: None,
        };
        relay
            .inner
            .lock()
            .unwrap()
            .pairs
            .insert(code.clone(), pending);
        let body = |requested_access| Poll {
            device_code: code.clone(),
            code_verifier: verifier.clone(),
            requested_access,
            extra: HashMap::new(),
        };
        assert_eq!(
            poll(State(relay.clone()), Json(body(None))).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            poll(State(relay.clone()), Json(body(Some(mode))))
                .await
                .status(),
            StatusCode::CONFLICT
        );
        relay
            .inner
            .lock()
            .unwrap()
            .pairs
            .get_mut(&code)
            .unwrap()
            .deadline = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            poll(State(relay.clone()), Json(body(Some(mode))))
                .await
                .status(),
            StatusCode::GONE
        );
        assert_eq!(
            poll(State(relay.clone()), Json(body(Some(mode))))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert!(relay.inner.lock().unwrap().devices.is_empty());
    }
}

#[cfg(test)]
mod stale_wire_pending_tests {
    use super::*;
    use crate::device_binding::DeviceBinding;

    #[tokio::test]
    async fn bound_grant_refuses_even_artificial_stale_legacy_connection() {
        for pending in [true, false] {
            let relay = Relay::new(&secret()).unwrap();
            let id = Uuid::new_v4();
            let generation = Uuid::new_v4();
            let grant =
                DeviceBinding::restored("fixture-A".into(), Uuid::new_v4(), 1, pending).unwrap();
            let call_id = Uuid::new_v4();
            let mut record = RecordedCall::new(call_id, id, "read_file".into());
            record.binding_stamp = Some(grant.stamp());
            record.deferred = true;
            let (queue, mut rx) = mpsc::channel(1);
            let (stop, _stopped) = watch::channel(ConnectionStop::Running);
            {
                let mut i = relay.inner.lock().unwrap();
                i.devices.insert(
                    id,
                    Device {
                        scope: Scope::Fixture,
                        name: "synthetic".into(),
                        alias: None,
                        token_hash: digest(&secret()),
                        revoked: false,
                        conn: Some(Connection {
                            scope: Scope::Fixture,
                            generation,
                            runtime: None,
                            release_version: None,
                            update: None,
                            queue,
                            stop,
                        }),
                        binding: Some(grant),
                        platform: None,
                    },
                );
                i.calls.insert(
                    call_id,
                    OwnedCall {
                        scope: Scope::Fixture,
                        record,
                    },
                );
            }
            assert_eq!(
                relay.list_mcp_for(Some("fixture-A"))[0]["status"],
                "offline"
            );
            assert!(relay.select_device(None, Some("fixture-A")).is_none());
            assert!(!relay.mark_executing(id, generation, call_id));
            assert_eq!(
                relay.call_result(call_id, Some("fixture-A"))["isError"],
                true
            );
            assert_eq!(
                relay.recent_deferred(20, Some("fixture-A"))["content"][0]["text"],
                "[]"
            );
            assert_eq!(
                relay
                    .dispatch_mcp(
                        id,
                        "read_file".into(),
                        json!({"path":"synthetic"}),
                        Some("fixture-A"),
                    )
                    .await["isError"],
                true
            );
            assert_eq!(
                relay
                    .dispatch_inner(id, "shutdown".into(), json!({}), None, None, true)
                    .await["isError"],
                true
            );
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
    }
}

#[cfg(test)]
mod device_status_tests {
    use super::*;

    #[tokio::test]
    async fn authenticated_device_status_is_exact_durable_and_nonmutating() {
        use std::os::unix::fs::DirBuilderExt;

        let owner = secret();
        let token = secret();
        let revoked_token = secret();
        let active_id = Uuid::new_v4();
        let revoked_id = Uuid::new_v4();
        let temp = std::env::temp_dir().join(format!("aic-device-status-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&temp)
            .unwrap();
        let path = temp.join("relay.sqlite");
        {
            let db = Db::open(&path).unwrap();
            for (id, name, hash, revoked) in [
                (active_id, "active-fixture", digest(&token), false),
                (revoked_id, "revoked-fixture", digest(&revoked_token), true),
            ] {
                let binding = crate::device_binding::DeviceBinding::new(
                    "fixture-client".into(),
                    Uuid::new_v4(),
                    1,
                )
                .unwrap();
                let event = Audit {
                    time: 1,
                    device: Some(id),
                    event: "pairing".into(),
                    tool: None,
                    outcome: "completed_full_wire_pending".into(),
                };
                let event = serde_json::to_string(&event).unwrap();
                db.insert_full_pending(id, name, &hash, &binding, &event)
                    .unwrap();
                db.activate_full_runtime(id, &hash, &binding, &event)
                    .unwrap();
                db.upsert(id, name, &hash, revoked).unwrap();
            }
        }
        let relay = Relay::persistent(&owner, &path).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = relay.clone();
        let task = tokio::spawn(async move {
            axum::serve(listener, serving.router()).await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://{addr}/device/status");
        let prior_audit = relay
            .inner
            .lock()
            .unwrap()
            .db
            .as_ref()
            .unwrap()
            .recent_audit()
            .unwrap();
        let check_snapshot = || {
            let inner = relay.inner.lock().unwrap();
            assert_eq!(
                inner.audit.get(&Scope::Fixture).map_or(0, VecDeque::len),
                prior_audit.len()
            );
            assert!(inner.calls.is_empty());
            let db = inner.db.as_ref().unwrap();
            assert_eq!(db.recent_audit().unwrap(), prior_audit);
            let rows = db.devices().unwrap();
            assert_eq!(rows.len(), 2);
            for (id, hash, revoked) in [
                (active_id, digest(&token), false),
                (revoked_id, digest(&revoked_token), true),
            ] {
                let row = rows.iter().find(|r| r.id == id).unwrap();
                assert_eq!(row.hash, hash);
                assert_eq!(row.revoked, revoked);
                assert!(row.binding.as_ref().unwrap().runtime_activated());
            }
        };
        let nonce = Uuid::new_v4();
        let body = |id| json!({"device_id":id,"request_id":nonce});
        for (id, bearer, revoked) in [
            (active_id, &token, false),
            (revoked_id, &revoked_token, true),
        ] {
            for request_id in [nonce, Uuid::new_v4()] {
                let response = client
                    .post(&url)
                    .header("connection", "close")
                    .bearer_auth(bearer)
                    .json(&json!({"device_id":id,"request_id":request_id}))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()["cache-control"], "no-store");
                let receipt = response.json::<Value>().await.unwrap();
                assert_eq!(
                    receipt,
                    json!({"device_id":id,"request_id":request_id,"revoked":revoked})
                );
            }
        }
        for (id, credential) in [
            (active_id, &revoked_token),
            (revoked_id, &token),
            (active_id, &owner),
        ] {
            let response = client
                .post(&url)
                .header("connection", "close")
                .bearer_auth(credential)
                .json(&body(id))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert_eq!(
                response.json::<Value>().await.unwrap(),
                json!({"error":"device credential required"})
            );
        }
        assert_eq!(
            client
                .post(&url)
                .json(&body(active_id))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(&url)
                .bearer_auth(secret())
                .json(&body(active_id))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(&url)
                .bearer_auth(&token)
                .json(&body(Uuid::new_v4()))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        for invalid in [
            json!({"device_id":active_id,"request_id":Uuid::nil()}),
            json!({"device_id":Uuid::nil(),"request_id":nonce}),
        ] {
            assert_eq!(
                client
                    .post(&url)
                    .bearer_auth(&token)
                    .json(&invalid)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            client
                .post(&url)
                .bearer_auth(&token)
                .json(&json!({"device_id":active_id,"request_id":nonce,"revoked":true}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        check_snapshot();
        {
            // A deliberately inconsistent disposable database must not
            // yield a fabricated active/revoked receipt.
            let inner = relay.inner.lock().unwrap();
            inner
                .db
                .as_ref()
                .unwrap()
                .upsert(active_id, "active-fixture", &digest(&token), true)
                .unwrap();
        }
        let response = client
            .post(&url)
            .bearer_auth(&token)
            .json(&body(active_id))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            response
                .json::<Value>()
                .await
                .unwrap()
                .get("revoked")
                .is_none()
        );
        {
            let inner = relay.inner.lock().unwrap();
            inner
                .db
                .as_ref()
                .unwrap()
                .upsert(active_id, "active-fixture", &digest(&token), false)
                .unwrap();
        }
        // A real SQLite query failure, confined to this disposable fixture.
        {
            let external = rusqlite::Connection::open(&path).unwrap();
            external
                .execute_batch("ALTER TABLE devices RENAME TO fixture_unavailable_devices;")
                .unwrap();
        }
        let response = client
            .post(&url)
            .bearer_auth(&token)
            .json(&body(active_id))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            response
                .json::<Value>()
                .await
                .unwrap()
                .get("revoked")
                .is_none()
        );
        {
            let external = rusqlite::Connection::open(&path).unwrap();
            external
                .execute_batch("ALTER TABLE fixture_unavailable_devices RENAME TO devices;")
                .unwrap();
        }
        check_snapshot();
        task.abort();
        let _ = task.await;
        drop(client);
        drop(relay);
        std::fs::remove_dir_all(temp).unwrap();
    }
}
