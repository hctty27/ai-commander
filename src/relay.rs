use crate::db::Db;
use crate::search::SEARCH_TOOLS;
use crate::{
    process::PROCESS_TOOLS,
    tools::ALL_LOCAL,
    wire::{Job, Reply, challenge, digest, fail, ok, secret},
};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::Request,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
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
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

#[derive(Clone)]
pub struct Relay {
    inner: Arc<Mutex<Inner>>,
    owner_hash: [u8; 32],
}
struct Inner {
    pairs: HashMap<String, Pending>,
    devices: HashMap<Uuid, Device>,
    audit: VecDeque<Audit>,
    db: Option<Db>,
    healthy: bool,
}
struct Pending {
    name: String,
    challenge: String,
    user_code: String,
    deadline: Instant,
    approved: bool,
}
struct Device {
    name: String,
    token_hash: [u8; 32],
    revoked: bool,
    conn: Option<Connection>,
}
#[derive(Clone)]
struct Connection {
    generation: Uuid,
    queue: mpsc::Sender<Dispatch>,
    revoke: watch::Sender<bool>,
}
struct Dispatch {
    job: Job,
    reply: oneshot::Sender<Value>,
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
}
#[derive(Deserialize)]
struct Approve {
    user_code: String,
}
#[derive(Deserialize)]
struct Poll {
    device_code: String,
    code_verifier: String,
}
#[derive(Deserialize)]
struct Revoke {
    device_id: Uuid,
}
fn status(s: StatusCode, msg: &str) -> Response {
    (s, Json(json!({"error":msg}))).into_response()
}
fn bearer(h: &HeaderMap) -> Option<&str> {
    h.get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}
fn audit(i: &mut Inner, d: Option<Uuid>, event: &str, tool: Option<&str>, outcome: &str) {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let event_record = Audit {
        time: t,
        device: d,
        event: event.into(),
        tool: tool.map(String::from),
        outcome: outcome.into(),
    };
    if let Some(db) = &i.db {
        if db
            .append_audit(&serde_json::to_string(&event_record).unwrap())
            .is_err()
        {
            i.healthy = false;
            eprintln!("Durable audit write failed; blocking new remote calls");
        }
    }
    i.audit.push_back(event_record);
    while i.audit.len() > 2048 {
        i.audit.pop_front();
    }
}
impl Relay {
    pub fn new(owner_token: &str) -> Result<Self> {
        ensure!(
            owner_token.len() >= 43,
            "use a randomly generated 256-bit test owner token"
        );
        Ok(Self {
            owner_hash: digest(owner_token),
            inner: Arc::new(Mutex::new(Inner {
                pairs: HashMap::new(),
                devices: HashMap::new(),
                audit: VecDeque::new(),
                db: None,
                healthy: true,
            })),
        })
    }
    pub fn persistent(owner_token: &str, path: &std::path::Path) -> Result<Self> {
        let s = Self::new(owner_token)?;
        let db = Db::open(path)?;
        let devices = db.devices()?;
        let events = db.recent_audit()?;
        {
            let mut i = s.inner.lock().unwrap();
            for d in devices {
                i.devices.insert(
                    d.id,
                    Device {
                        name: d.name,
                        token_hash: d.hash,
                        revoked: d.revoked,
                        conn: None,
                    },
                );
            }
            for row in events {
                i.audit.push_back(serde_json::from_str(&row)?);
            }
            i.db = Some(db);
        }
        Ok(s)
    }
    fn owner(&self, h: &HeaderMap) -> bool {
        bearer(h).is_some_and(|t| bool::from(digest(t).ct_eq(&self.owner_hash)))
    }
    pub fn router(self) -> Router {
        let service = StreamableHttpService::<Mcp, LocalSessionManager>::new(
            {
                let s = self.clone();
                move || Ok(Mcp(s.clone()))
            },
            Default::default(),
            StreamableHttpServerConfig::default()
                .with_legacy_session_mode(false)
                .with_json_response(true),
        );
        let mcp = Router::new()
            .route_service("/mcp", service)
            .layer(middleware::from_fn_with_state(self.clone(), owner_gate));
        Router::new()
            .route("/device/start", post(start))
            .route("/device/approve", post(approve))
            .route("/device/poll", post(poll))
            .route("/device/revoke", post(revoke))
            .route("/agent", get(agent))
            .route("/devices", get(devices))
            .route("/audit", get(audit_list))
            .with_state(self)
            .merge(mcp)
    }
    fn list(&self) -> Value {
        let i = self.inner.lock().unwrap();
        json!(i.devices.iter().filter(|(_,d)|!d.revoked).map(|(id,d)|json!({"id":id,"device_name":d.name,"status":if d.conn.is_some(){"online"}else{"offline"}})).collect::<Vec<_>>())
    }
    async fn dispatch(&self, device: Uuid, tool: String, args: Value) -> Value {
        if !ALL_LOCAL.contains(&tool.as_str())
            && !PROCESS_TOOLS.contains(&tool.as_str())
            && !SEARCH_TOOLS.contains(&tool.as_str())
        {
            return fail("tool not enabled in isolated preview");
        }
        let conn = {
            let mut i = self.inner.lock().unwrap();
            if !i.healthy {
                return fail("persistent state or audit unavailable");
            }
            let c = i
                .devices
                .get(&device)
                .filter(|d| !d.revoked)
                .and_then(|d| d.conn.clone());
            if c.is_none() {
                audit(
                    &mut i,
                    Some(device),
                    "tool_call",
                    Some(&tool),
                    "denied_unavailable",
                );
            }
            c
        };
        let Some(c) = conn else {
            return fail("device not paired, revoked or offline");
        };
        let job = Job {
            id: Uuid::new_v4(),
            tool: tool.clone(),
            args,
        };
        let (tx, rx) = oneshot::channel();
        let result = match tokio::time::timeout(Duration::from_secs(10), async {
            c.queue
                .send(Dispatch { job, reply: tx })
                .await
                .map_err(|_| ())?;
            rx.await.map_err(|_| ())
        })
        .await
        {
            Ok(Ok(v)) => v,
            _ => fail("agent disconnected or timed out; not retried"),
        };
        let mut i = self.inner.lock().unwrap();
        let still = i
            .devices
            .get(&device)
            .filter(|d| !d.revoked)
            .and_then(|d| d.conn.as_ref())
            .is_some_and(|q| q.generation == c.generation);
        if !still {
            audit(
                &mut i,
                Some(device),
                "tool_call",
                Some(&tool),
                "denied_revoked_or_replaced",
            );
            return fail("device revoked or disconnected before result delivery");
        }
        audit(
            &mut i,
            Some(device),
            "tool_call",
            Some(&tool),
            if result["isError"] == true {
                "failed"
            } else {
                "completed"
            },
        );
        result
    }
}
async fn owner_gate(State(s): State<Relay>, req: Request, next: Next) -> Response {
    if !s.owner(req.headers()) {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    }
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
    i.pairs.retain(|_, p| p.deadline > Instant::now());
    if i.pairs.len() >= 128 {
        return status(StatusCode::TOO_MANY_REQUESTS, "pairing capacity reached");
    }
    let dc = secret();
    let uc = Uuid::new_v4().simple().to_string()[..12].to_uppercase();
    i.pairs.insert(
        dc.clone(),
        Pending {
            name: p.name,
            challenge: p.code_challenge,
            user_code: uc.clone(),
            deadline: Instant::now() + Duration::from_secs(300),
            approved: false,
        },
    );
    Json(json!({"device_code":dc,"user_code":uc,"expires_in":300,"interval":2})).into_response()
}
async fn approve(State(s): State<Relay>, h: HeaderMap, Json(p): Json<Approve>) -> Response {
    if !s.owner(&h) {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    }
    let mut i = s.inner.lock().unwrap();
    let Some(pair) = i
        .pairs
        .values_mut()
        .find(|pair| pair.user_code == p.user_code && pair.deadline > Instant::now())
    else {
        return status(StatusCode::NOT_FOUND, "pairing code expired or invalid");
    };
    pair.approved = true;
    audit(&mut i, None, "pairing_approval", None, "approved");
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
    if !pair.approved {
        return status(StatusCode::CONFLICT, "authorization_pending");
    }
    let pair = i.pairs.remove(&p.device_code).unwrap();
    let id = Uuid::new_v4();
    let tok = secret();
    if !i.healthy {
        return status(StatusCode::SERVICE_UNAVAILABLE, "state unavailable");
    }
    if let Some(db) = &i.db {
        if db.upsert(id, &pair.name, &digest(&tok), false).is_err() {
            i.healthy = false;
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not persist paired device",
            );
        }
    }
    i.devices.insert(
        id,
        Device {
            name: pair.name,
            token_hash: digest(&tok),
            revoked: false,
            conn: None,
        },
    );
    audit(&mut i, Some(id), "pairing", None, "completed");
    Json(json!({"device_id":id,"device_token":tok})).into_response()
}
async fn revoke(State(s): State<Relay>, h: HeaderMap, Json(p): Json<Revoke>) -> Response {
    if !s.owner(&h) {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    }
    let mut i = s.inner.lock().unwrap();
    let Some(prior) = i.devices.get(&p.device_id) else {
        return status(StatusCode::NOT_FOUND, "unknown device");
    };
    if let Some(db) = &i.db {
        if db
            .upsert(p.device_id, &prior.name, &prior.token_hash, true)
            .is_err()
        {
            i.healthy = false;
            return status(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not persist device revocation",
            );
        }
    }
    let Some(d) = i.devices.get_mut(&p.device_id) else {
        return status(StatusCode::NOT_FOUND, "unknown device");
    };
    d.revoked = true;
    if let Some(c) = d.conn.take() {
        let _ = c.revoke.send(true);
    }
    audit(
        &mut i,
        Some(p.device_id),
        "device_revoke",
        None,
        "completed",
    );
    Json(json!({"revoked":true})).into_response()
}
async fn devices(State(s): State<Relay>, h: HeaderMap) -> Response {
    if !s.owner(&h) {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    }
    Json(s.list()).into_response()
}
async fn audit_list(State(s): State<Relay>, h: HeaderMap) -> Response {
    if !s.owner(&h) {
        return status(StatusCode::UNAUTHORIZED, "owner authentication required");
    }
    Json(json!(s.inner.lock().unwrap().audit)).into_response()
}
async fn agent(State(s): State<Relay>, h: HeaderMap, ws: WebSocketUpgrade) -> Response {
    let Some(token) = bearer(&h) else {
        return status(StatusCode::UNAUTHORIZED, "device token required");
    };
    let sha = digest(token);
    let id = {
        let i = s.inner.lock().unwrap();
        i.devices
            .iter()
            .find(|(_, d)| !d.revoked && bool::from(d.token_hash.ct_eq(&sha)))
            .map(|(id, _)| *id)
    };
    let Some(id) = id else {
        return status(StatusCode::UNAUTHORIZED, "unknown or revoked device token");
    };
    ws.max_message_size(2 * 1024 * 1024)
        .on_upgrade(move |socket| agent_conn(s, id, socket))
}
async fn agent_conn(s: Relay, id: Uuid, mut socket: WebSocket) {
    let generation = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel::<Dispatch>(16);
    let (revoke_tx, mut revoke_rx) = watch::channel(false);
    {
        let mut i = s.inner.lock().unwrap();
        let Some(d) = i.devices.get_mut(&id).filter(|d| !d.revoked) else {
            return;
        };
        if d.conn.is_some() {
            return;
        }
        d.conn = Some(Connection {
            generation,
            queue: tx,
            revoke: revoke_tx,
        });
        audit(&mut i, Some(id), "agent_connection", None, "online");
    }
    if socket
        .send(Message::Text(
            json!({"status":"ready","device_id":id}).to_string().into(),
        ))
        .await
        .is_err()
    {
        disconnect(&s, id, generation);
        return;
    }
    let mut heartbeat = tokio::time::interval(Duration::from_secs(5));
    let mut last_heard = Instant::now();
    loop {
        tokio::select! {
          _=revoke_rx.changed()=>break,
          _=heartbeat.tick()=>{if last_heard.elapsed()>Duration::from_secs(20)||socket.send(Message::Ping(vec![1].into())).await.is_err(){break;}},
          frame=socket.next()=>{match frame{Some(Ok(Message::Pong(_)))=>last_heard=Instant::now(),Some(Ok(Message::Ping(p)))=>{last_heard=Instant::now();if socket.send(Message::Pong(p)).await.is_err(){break}},Some(Ok(Message::Close(_)))|None|Some(Err(_))=>break,_=>break}},
          msg=rx.recv()=>{let Some(dispatch)=msg else{break};if dispatch.reply.is_closed(){continue;} let expected=dispatch.job.id;let result=tokio::select!{_ = revoke_rx.changed()=>None,r=tokio::time::timeout(Duration::from_secs(8),exchange(&mut socket,dispatch.job))=>r.ok().and_then(Result::ok)};match result{Some(r)if r.id==expected=>{last_heard=Instant::now();let _=dispatch.reply.send(r.result);},_=>{let _=dispatch.reply.send(fail("agent call failed or revoked"));break;}}}
        }
    }
    let _ = socket.close().await;
    disconnect(&s, id, generation);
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
fn disconnect(s: &Relay, id: Uuid, generation: Uuid) {
    let mut i = s.inner.lock().unwrap();
    if let Some(d) = i.devices.get_mut(&id) {
        if d.conn.as_ref().is_some_and(|c| c.generation == generation) {
            d.conn = None;
            audit(&mut i, Some(id), "agent_connection", None, "offline");
        }
    }
}

#[derive(Clone)]
struct Mcp(Relay);
fn tool(name: &str, desc: &str, props: Value, required: Vec<&str>) -> Tool {
    Tool::new(
        name.to_owned(),
        desc.to_owned(),
        json!({"type":"object","properties":props,"required":required})
            .as_object()
            .unwrap()
            .clone(),
    )
}
fn device_props() -> Value {
    json!({"deviceId":{"type":"string","description":"ID from list_devices"}})
}
fn path_props() -> Value {
    json!({"deviceId":{"type":"string"},"path":{"type":"string"}})
}
fn list_tools() -> Vec<Tool> {
    let mut read = path_props();
    read["offset"] = json!({"type":"integer"});
    read["length"] = json!({"type":"integer","minimum":0});
    read["isUrl"] = json!({"type":"boolean"});
    let mut list = path_props();
    list["depth"] = json!({"type":"integer","minimum":1});
    let mut multi = device_props();
    multi["paths"] = json!({"type":"array","items":{"type":"string"}});
    let mut write = path_props();
    write["content"] = json!({"type":"string"});
    write["mode"] = json!({"type":"string","enum":["rewrite","append"]});
    let mut edit = device_props();
    edit["file_path"] = json!({"type":"string"});
    edit["old_string"] = json!({"type":"string"});
    edit["new_string"] = json!({"type":"string"});
    edit["expected_replacements"] = json!({"type":"integer","minimum":1});
    let mut mv = device_props();
    mv["source"] = json!({"type":"string"});
    mv["destination"] = json!({"type":"string"});
    let mut start = device_props();
    start["command"] = json!({"type":"string"});
    start["timeout_ms"] = json!({"type":"integer","minimum":0});
    start["shell"] = json!({"type":"string"});
    let mut proc = device_props();
    proc["pid"] = json!({"type":"integer","minimum":1});
    let mut output = proc.clone();
    output["offset"] = json!({"type":"integer"});
    output["length"] = json!({"type":"integer"});
    output["timeout_ms"] = json!({"type":"integer"});
    let mut interact = proc.clone();
    interact["input"] = json!({"type":"string"});
    interact["timeout_ms"] = json!({"type":"integer"});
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
            vec!["deviceId", "path", "pattern"],
        ),
        tool(
            "get_more_search_results",
            "Read search result page",
            page,
            vec!["deviceId", "sessionId"],
        ),
        tool(
            "stop_search",
            "Stop search session",
            session,
            vec!["deviceId", "sessionId"],
        ),
        tool(
            "list_searches",
            "List agent search sessions",
            device_props(),
            vec!["deviceId"],
        ),
        tool(
            "start_process",
            "Start a locally preapproved command",
            start,
            vec!["deviceId", "command", "timeout_ms"],
        ),
        tool(
            "read_process_output",
            "Read owned session output",
            output,
            vec!["deviceId", "pid"],
        ),
        tool(
            "interact_with_process",
            "Send input to owned session",
            interact,
            vec!["deviceId", "pid", "input"],
        ),
        tool(
            "force_terminate",
            "Terminate an owned session",
            proc,
            vec!["deviceId", "pid"],
        ),
        tool(
            "list_sessions",
            "List agent process sessions",
            device_props(),
            vec!["deviceId"],
        ),
        tool(
            "write_file",
            "Write or append UTF-8 file if locally enabled",
            write,
            vec!["deviceId", "path", "content"],
        ),
        tool(
            "edit_block",
            "Exact text replacement if locally enabled",
            edit,
            vec!["deviceId", "file_path", "old_string", "new_string"],
        ),
        tool(
            "create_directory",
            "Create an authorized directory if locally enabled",
            path_props(),
            vec!["deviceId", "path"],
        ),
        tool(
            "move_file",
            "Move or rename an authorized file if locally enabled",
            mv,
            vec!["deviceId", "source", "destination"],
        ),
        tool("list_devices", "List paired devices", json!({}), vec![]),
        tool(
            "who_am_i",
            "Show authenticated local test owner",
            json!({}),
            vec![],
        ),
        tool(
            "read_file",
            "Read UTF-8 text in allowed directory",
            read,
            vec!["deviceId", "path"],
        ),
        tool(
            "read_multiple_files",
            "Read multiple text files",
            multi,
            vec!["deviceId", "paths"],
        ),
        tool(
            "list_directory",
            "List directory entries",
            list,
            vec!["deviceId", "path"],
        ),
        tool(
            "get_file_info",
            "Get file metadata",
            path_props(),
            vec!["deviceId", "path"],
        ),
        tool(
            "get_config",
            "Get local agent limits",
            device_props(),
            vec!["deviceId"],
        ),
        tool(
            "list_remote_tool_calls",
            "Read test audit records",
            json!({}),
            vec![],
        ),
    ]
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
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let tool = request.name.to_string();
        let mut a = Value::Object(request.arguments.unwrap_or_default());
        let value = match tool.as_str() {
            "list_devices" => ok(self.0.list().to_string()),
            "who_am_i" => ok("local test owner"),
            "list_remote_tool_calls" => ok(json!(self.0.inner.lock().unwrap().audit).to_string()),
            name if ALL_LOCAL.contains(&name)
                || PROCESS_TOOLS.contains(&name)
                || SEARCH_TOOLS.contains(&name) =>
            {
                let id = a["deviceId"].as_str().and_then(|s| s.parse::<Uuid>().ok());
                if let Some(id) = id {
                    a.as_object_mut().unwrap().remove("deviceId");
                    self.0.dispatch(id, tool.to_owned(), a).await
                } else {
                    fail("deviceId is required")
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
