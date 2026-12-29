//! Local stdio transport with an injected, separately authorized engine.
//! No TCP listener, relay URL, credential, OAuth client, device binding
//! or remote grant is constructed. This transport alone grants nothing.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{BufRead, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
};

use crate::local_tool_catalog::native_tool_catalog;

const MAX_FRAME: usize = 2 * 1024 * 1024;
const MAX_RECENT_IDS: usize = 8192;
const MAX_CONCURRENT_LOCAL_CALLS: usize = 16;
const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Only the locally constructed native execution authority will implement
/// this trait in production. It never receives a client-supplied grant.
pub trait LocalEngine {
    fn capabilities(&self) -> &[&str];
    fn invoke(&self, name: &str, args: &Value) -> Value;
    fn disconnect(&self) -> Result<()>;
}

fn is_mutating_tool(name: &str) -> bool {
    matches!(
        name,
        "write_file"
            | "write_pdf"
            | "edit_block"
            | "create_directory"
            | "move_file"
            | "set_config_value"
    )
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalStdioOptions {
    pub allow_url_read: bool,
}

struct ValidatedCall {
    id: Value,
    name: String,
    arguments: Value,
    version: &'static str,
}

enum HandleAction {
    Response(Option<Value>),
    Dispatch(ValidatedCall),
    FetchUrl(ValidatedCall),
}

fn finalize_tool_result(id: Value, version: &'static str, mut result: Value) -> Value {
    if !result.is_object() || !result["content"].is_array() {
        return rpc_result(
            id,
            tool_error(
                "Local engine returned an invalid result. Do not blindly retry a side-effecting call.",
            ),
        );
    }
    // Older protocol dates did not define structuredContent.
    if version == "2024-11-05" || version == "2025-03-26" {
        result.as_object_mut().unwrap().remove("structuredContent");
    }
    rpc_result(id, result)
}

#[derive(PartialEq, Eq)]
enum Phase {
    New,
    AwaitInitialized,
    Ready,
}

struct Session<'a, E> {
    engine: &'a E,
    options: LocalStdioOptions,
    phase: Phase,
    version: &'static str,
    tools: Vec<Value>,
    recent_ids: HashSet<String>,
    order: VecDeque<String>,
}

fn request_id_key(id: &Value) -> Option<String> {
    (id.as_str().is_some_and(|s| s.len() <= 1024) || id.is_i64() || id.is_u64())
        .then(|| id.to_string())
}
fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
fn rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":result})
}
fn tool_error(message: &str) -> Value {
    json!({"content":[{"type":"text","text":message}],"isError":true})
}

impl<'a, E: LocalEngine> Session<'a, E> {
    fn new(engine: &'a E) -> Result<Self> {
        Self::new_with_options(engine, LocalStdioOptions::default())
    }

    fn new_with_options(engine: &'a E, options: LocalStdioOptions) -> Result<Self> {
        let specs = native_tool_catalog();
        let caps = engine.capabilities();
        let tools: Vec<_> = specs
            .iter()
            .filter(|spec| caps.contains(&spec.name))
            .map(|spec| spec.local_json_with_url_read(options.allow_url_read))
            .collect();
        ensure!(
            !caps.is_empty() && tools.len() == caps.len(),
            "invalid local engine capability inventory"
        );
        Ok(Self {
            engine,
            options,
            phase: Phase::New,
            version: VERSIONS[0],
            tools,
            recent_ids: HashSet::new(),
            order: VecDeque::new(),
        })
    }

    fn remember_id(&mut self, key: String) -> bool {
        if !self.recent_ids.insert(key.clone()) {
            return false;
        }
        self.order.push_back(key);
        if self.order.len() > MAX_RECENT_IDS {
            if let Some(old) = self.order.pop_front() {
                self.recent_ids.remove(&old);
            }
        }
        true
    }
    fn handle(&mut self, message: Value) -> Option<Value> {
        match self.prepare(message) {
            HandleAction::Response(response) => response,
            HandleAction::Dispatch(call) => {
                let result = self.engine.invoke(&call.name, &call.arguments);
                Some(finalize_tool_result(call.id, call.version, result))
            }
            HandleAction::FetchUrl(call) => Some(rpc_result(
                call.id,
                tool_error("Local stdio does not fetch network URLs."),
            )),
        }
    }

    fn prepare(&mut self, message: Value) -> HandleAction {
        let Some(obj) = message.as_object() else {
            return HandleAction::Response(Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid JSON-RPC request",
            )));
        };
        let method = obj.get("method").and_then(Value::as_str);
        let id = obj.get("id");
        let notification = id.is_none();
        let valid_id = id.is_none_or(|v| request_id_key(v).is_some());
        if obj.get("jsonrpc") != Some(&json!("2.0")) || method.is_none() || !valid_id {
            return HandleAction::Response(Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid JSON-RPC request",
            )));
        }
        let method = method.unwrap();
        let params = obj.get("params");
        let empty = json!({});
        let args = params.unwrap_or(&empty);
        if notification {
            // A notification cannot trigger a tool or authority change.
            if method == "notifications/initialized"
                && self.phase == Phase::AwaitInitialized
                && args.is_object()
            {
                self.phase = Phase::Ready;
            }
            return HandleAction::Response(None);
        }
        let id = id.unwrap().clone();
        if !self.remember_id(request_id_key(&id).expect("validated ID")) {
            return HandleAction::Response(Some(rpc_error(
                id,
                -32600,
                "Duplicate local request ID; not executed again",
            )));
        }
        if !args.is_object() {
            return HandleAction::Response(Some(rpc_error(
                id,
                -32602,
                "Expected an object for params",
            )));
        }
        if method == "initialize" {
            if self.phase != Phase::New {
                return HandleAction::Response(Some(rpc_error(
                    id,
                    -32600,
                    "Session already initialized",
                )));
            }
            let offered = args["protocolVersion"].as_str();
            let client = &args["clientInfo"];
            if offered.is_none_or(str::is_empty)
                || !args["capabilities"].is_object()
                || client["name"].as_str().is_none_or(str::is_empty)
                || client["version"].as_str().is_none_or(str::is_empty)
            {
                return HandleAction::Response(Some(rpc_error(
                    id,
                    -32602,
                    "Invalid initialize parameters",
                )));
            }
            self.version = VERSIONS
                .iter()
                .copied()
                .find(|v| Some(*v) == offered)
                .unwrap_or(VERSIONS[0]);
            self.phase = Phase::AwaitInitialized;
            return HandleAction::Response(Some(rpc_result(
                id,
                json!({
                    "protocolVersion":self.version,
                    "capabilities":{"tools":{}},
                    "serverInfo":{"name":"ai-commander-local","version":option_env!("AIC_RELEASE_VERSION").and_then(|v| v.strip_prefix('v')).unwrap_or(env!("CARGO_PKG_VERSION"))},
                    "instructions":"Local stdio tools use the locally authorized OS account. No cloud pairing or device routing."
                }),
            )));
        }
        if method == "ping" {
            return HandleAction::Response(Some(rpc_result(id, json!({}))));
        }
        if self.phase != Phase::Ready {
            return HandleAction::Response(Some(rpc_error(
                id,
                -32002,
                "Complete MCP initialization first",
            )));
        }
        match method {
            "tools/list" => {
                HandleAction::Response(if args.get("cursor").is_some_and(|v| !v.is_null()) {
                    Some(rpc_error(id, -32602, "No further tool page"))
                } else {
                    Some(rpc_result(id, json!({"tools":&self.tools})))
                })
            }
            "tools/call" => {
                let Some(name) = args["name"].as_str() else {
                    return HandleAction::Response(Some(rpc_error(
                        id,
                        -32602,
                        "Missing tool name",
                    )));
                };
                let Some(spec) = self.tools.iter().find(|t| t["name"].as_str() == Some(name))
                else {
                    return HandleAction::Response(Some(rpc_error(
                        id,
                        -32602,
                        "Unknown or unavailable local tool",
                    )));
                };
                let actual = args.get("arguments").unwrap_or(&empty);
                if !actual.is_object() || actual.get("deviceId").is_some() {
                    return HandleAction::Response(Some(rpc_error(
                        id,
                        -32602,
                        "Expected local arguments without deviceId",
                    )));
                }
                let required = spec["inputSchema"]["required"]
                    .as_array()
                    .expect("static local schema");
                if required
                    .iter()
                    .any(|k| k.as_str().is_none_or(|key| actual.get(key).is_none()))
                {
                    return HandleAction::Response(Some(rpc_error(
                        id,
                        -32602,
                        "Missing required local tool arguments",
                    )));
                }
                if name == "read_file" && actual.get("isUrl").is_some_and(|v| v != &json!(false)) {
                    if !self.options.allow_url_read {
                        return HandleAction::Response(Some(rpc_result(
                            id,
                            tool_error("Local stdio does not fetch network URLs."),
                        )));
                    }
                    if actual.get("isUrl") != Some(&json!(true)) {
                        return HandleAction::Response(Some(rpc_result(
                            id,
                            tool_error("isUrl must be boolean"),
                        )));
                    }
                    return HandleAction::FetchUrl(ValidatedCall {
                        id,
                        name: name.to_owned(),
                        arguments: actual.clone(),
                        version: self.version,
                    });
                }
                HandleAction::Dispatch(ValidatedCall {
                    id,
                    name: name.to_owned(),
                    arguments: actual.clone(),
                    version: self.version,
                })
            }
            _ => HandleAction::Response(Some(rpc_error(id, -32601, "Method not found"))),
        }
    }
}

enum Frame {
    Eof,
    Data(Vec<u8>),
    Oversize,
    Truncated,
}
fn read_frame<R: BufRead>(input: &mut R) -> std::io::Result<Frame> {
    let mut data = Vec::new();
    loop {
        let available = input.fill_buf()?;
        if available.is_empty() {
            return Ok(if data.is_empty() {
                Frame::Eof
            } else {
                Frame::Truncated
            });
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let count = newline.map_or(available.len(), |i| i + 1);
        if data.len().checked_add(count).is_none_or(|n| n > MAX_FRAME) {
            return Ok(Frame::Oversize);
        }
        data.extend_from_slice(&available[..count]);
        input.consume(count);
        if newline.is_some() {
            data.pop();
            if data.last() == Some(&b'\r') {
                data.pop();
            }
            return Ok(Frame::Data(data));
        }
    }
}
fn write_frame<W: Write>(output: &mut W, response: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(response)?;
    if bytes.len() >= MAX_FRAME {
        bytes = serde_json::to_vec(&rpc_error(
            response["id"].clone(),
            -32603,
            "Local result exceeded transport limit; the operation may already have run. Do not blindly retry.",
        ))?;
    }
    output.write_all(&bytes)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}
/// Bounded synchronous transport prototype. EOF and all IO/protocol exits
/// call engine cleanup. Production async cancellation/SIGTERM integration
/// is a separate gate, not claimed by this proof.
pub fn serve<R: BufRead, W: Write, E: LocalEngine>(
    mut input: R,
    mut output: W,
    engine: &E,
) -> Result<()> {
    let handled = (|| -> Result<()> {
        let mut session = Session::new(engine)?;
        loop {
            match read_frame(&mut input)? {
                Frame::Eof => return Ok(()),
                Frame::Truncated => {
                    write_frame(
                        &mut output,
                        &rpc_error(Value::Null, -32700, "Truncated MCP frame"),
                    )?;
                    return Ok(());
                }
                Frame::Oversize => {
                    write_frame(
                        &mut output,
                        &rpc_error(Value::Null, -32600, "MCP frame exceeds local limit"),
                    )?;
                    return Ok(());
                }
                Frame::Data(bytes) => {
                    let response = match serde_json::from_slice::<Value>(&bytes) {
                        Ok(value) => session.handle(value),
                        Err(_) => Some(rpc_error(Value::Null, -32700, "Invalid JSON frame")),
                    };
                    if let Some(response) = response {
                        write_frame(&mut output, &response)?;
                    }
                }
            }
        }
    })();
    let cleanup = engine.disconnect().context("local engine cleanup failed");
    handled.and(cleanup)
}

// At most one queued request plus one reader-owned frame and one executing
// request can use this map. Cancellation may discard a queued tool request
// before native execution; once a call starts, it cannot promise to undo
// side effects. The existing bounded native execution then completes normally.
type PendingCalls = Arc<Mutex<HashMap<String, Arc<AtomicU8>>>>;
struct QueuedCall {
    key: String,
    state: Arc<AtomicU8>,
    mutating: bool,
}
struct QueuedInput {
    frame: std::io::Result<Frame>,
    call: Option<QueuedCall>,
}
fn queue_tracking(frame: &std::io::Result<Frame>, pending: &PendingCalls) -> Option<QueuedCall> {
    let Ok(Frame::Data(bytes)) = frame else {
        return None;
    };
    let value: Value = serde_json::from_slice(bytes).ok()?;
    if value["jsonrpc"] != "2.0" {
        return None;
    }
    let mut calls = pending.lock().ok()?;
    if value["method"] == "notifications/cancelled" && value.get("id").is_none() {
        if let Some(key) = request_id_key(&value["params"]["requestId"]) {
            if let Some(state) = calls.get(&key) {
                let _ = state.compare_exchange(0, 2, Ordering::SeqCst, Ordering::SeqCst);
            }
        }
        return None;
    }
    if value["method"] != "tools/call" {
        return None;
    }
    let key = request_id_key(value.get("id")?)?;
    if calls.contains_key(&key) {
        return None;
    }
    let mutating = value["params"]["name"]
        .as_str()
        .is_some_and(is_mutating_tool);
    let state = Arc::new(AtomicU8::new(0));
    calls.insert(key.clone(), Arc::clone(&state));
    Some(QueuedCall {
        key,
        state,
        mutating,
    })
}
fn finish_queued(pending: &PendingCalls, key: &str, state: &Arc<AtomicU8>) -> Result<()> {
    let mut calls = pending
        .lock()
        .map_err(|_| anyhow::anyhow!("local request tracking unavailable"))?;
    if calls
        .get(key)
        .is_some_and(|current| Arc::ptr_eq(current, state))
    {
        calls.remove(key);
    }
    Ok(())
}

async fn drain_in_flight<S>(
    in_flight: &mut tokio::task::JoinSet<Result<()>>,
    stop: &mut std::pin::Pin<&mut S>,
) -> Result<bool>
where
    S: std::future::Future<Output = ()>,
{
    while !in_flight.is_empty() {
        tokio::select! {
            biased;
            _ = stop.as_mut() => return Ok(true),
            joined = in_flight.join_next() => {
                if let Some(res) = joined {
                    res.context("local tool worker panicked")??;
                }
            }
        }
    }
    Ok(false)
}

/// Production local transport uses a bounded reader worker so an idle blocked
/// stdin read cannot prevent the current account's local stop signal from
/// reaching owned cleanup. Non-mutating reads/process waits/controls execute
/// concurrently on bounded blocking workers so a long process wait never stalls
/// concurrent inspection or termination, while mutating writes wait for an
/// exclusive barrier so queued write cancellation stays deterministic.
/// No cloud/network listener or cloud credential is involved.
pub async fn serve_local_stdio_with_options<E, S>(
    engine: Arc<E>,
    stop: S,
    options: LocalStdioOptions,
) -> Result<()>
where
    E: LocalEngine + Send + Sync + 'static,
    S: std::future::Future<Output = ()>,
{
    serve_local_stdio_with_io(engine, stop, std::io::stdin(), std::io::stdout(), options).await
}

async fn serve_local_stdio_with_io<E, S, R, W>(
    engine: Arc<E>,
    stop: S,
    reader: R,
    writer: W,
    options: LocalStdioOptions,
) -> Result<()>
where
    E: LocalEngine + Send + Sync + 'static,
    S: std::future::Future<Output = ()>,
    R: std::io::Read + Send + 'static,
    W: Write + Send + 'static,
{
    let outcome = async {
        let mut session = Session::new_with_options(engine.as_ref(), options)?;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<QueuedInput>(64);
        let pending: PendingCalls = Arc::new(Mutex::new(HashMap::new()));
        let reader_pending = Arc::clone(&pending);
        // This is a detached standard reader, not Tokio's uninterruptible
        // blocking pool. Process termination does not wait for an idle pipe.
        std::thread::Builder::new()
            .name("aic-stdio-reader".into())
            .spawn(move || {
                let mut input = std::io::BufReader::new(reader);
                loop {
                    let frame = read_frame(&mut input);
                    let done = !matches!(&frame, Ok(Frame::Data(_)));
                    let call = queue_tracking(&frame, &reader_pending);
                    if tx.blocking_send(QueuedInput { frame, call }).is_err() || done {
                        break;
                    }
                }
            })
            .context("start local MCP stdin reader")?;
        let output = Arc::new(Mutex::new(writer));
        let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LOCAL_CALLS));
        let mut in_flight: tokio::task::JoinSet<Result<()>> = tokio::task::JoinSet::new();
        tokio::pin!(stop);
        loop {
            let queued = tokio::select! {
                biased;
                _ = &mut stop => return Ok(()),
                Some(joined) = in_flight.join_next(), if !in_flight.is_empty() => {
                    joined.context("local tool worker panicked")??;
                    continue;
                }
                frame = rx.recv() => frame.context("local MCP input reader stopped unexpectedly")?,
            };
            // Mutating writes wait for all in-flight calls to settle before
            // transitioning from queued (0) to running (1), so a queued
            // notifications/cancelled sent behind a blocking read/wait cancels
            // the write cleanly before it can execute.
            if queued.call.as_ref().is_some_and(|c| c.mutating)
                && drain_in_flight(&mut in_flight, &mut stop).await?
            {
                return Ok(());
            }
            if let Some(call) = &queued.call {
                if call
                    .state
                    .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    // Cancellation was observed while queued, before tool
                    // dispatch. No side effect or response is generated.
                    session.remember_id(call.key.clone());
                    finish_queued(&pending, &call.key, &call.state)?;
                    continue;
                }
            }
            let write_sync = |response: &Value| -> Result<()> {
                let mut guard = output
                    .lock()
                    .map_err(|_| anyhow::anyhow!("local stdout lock poisoned"))?;
                write_frame(&mut *guard, response)
            };
            let mut dispatched_async = false;
            match queued.frame? {
                Frame::Eof => {
                    let _ = drain_in_flight(&mut in_flight, &mut stop).await?;
                    return Ok(());
                }
                Frame::Truncated => {
                    let _ = drain_in_flight(&mut in_flight, &mut stop).await?;
                    write_sync(&rpc_error(Value::Null, -32700, "Truncated MCP frame"))?;
                    return Ok(());
                }
                Frame::Oversize => {
                    let _ = drain_in_flight(&mut in_flight, &mut stop).await?;
                    write_sync(&rpc_error(
                        Value::Null,
                        -32600,
                        "MCP frame exceeds local limit",
                    ))?;
                    return Ok(());
                }
                Frame::Data(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                    Ok(value) => match session.prepare(value) {
                        HandleAction::Response(Some(response)) => write_sync(&response)?,
                        HandleAction::Response(None) => {}
                        HandleAction::Dispatch(validated) => {
                            if is_mutating_tool(&validated.name) {
                                let engine_ref = Arc::clone(&engine);
                                let call_name = validated.name;
                                let call_args = validated.arguments;
                                let result = tokio::task::spawn_blocking(move || {
                                    engine_ref.invoke(&call_name, &call_args)
                                })
                                .await
                                .context("local mutating worker panicked")?;
                                write_sync(&finalize_tool_result(
                                    validated.id,
                                    validated.version,
                                    result,
                                ))?;
                            } else {
                                let permit = tokio::select! {
                                    biased;
                                    _ = &mut stop => return Ok(()),
                                    p = Arc::clone(&semaphore).acquire_owned() => {
                                        p.context("local concurrency semaphore closed")?
                                    }
                                };
                                let engine_ref = Arc::clone(&engine);
                                let out_ref = Arc::clone(&output);
                                let pending_ref = Arc::clone(&pending);
                                let queued_call = queued
                                    .call
                                    .as_ref()
                                    .map(|c| (c.key.clone(), Arc::clone(&c.state)));
                                in_flight.spawn_blocking(move || {
                                    let _permit = permit;
                                    let result =
                                        engine_ref.invoke(&validated.name, &validated.arguments);
                                    let response = finalize_tool_result(
                                        validated.id,
                                        validated.version,
                                        result,
                                    );
                                    let written = (|| -> Result<()> {
                                        let mut guard = out_ref.lock().map_err(|_| {
                                            anyhow::anyhow!("local stdout lock poisoned")
                                        })?;
                                        write_frame(&mut *guard, &response)
                                    })();
                                    if let Some((key, state)) = queued_call {
                                        let _ = finish_queued(&pending_ref, &key, &state);
                                    }
                                    written
                                });
                                dispatched_async = true;
                            }
                        }
                        HandleAction::FetchUrl(validated) => {
                            let permit = tokio::select! {
                                biased;
                                _ = &mut stop => return Ok(()),
                                p = Arc::clone(&semaphore).acquire_owned() => {
                                    p.context("local concurrency semaphore closed")?
                                }
                            };
                            let out_ref = Arc::clone(&output);
                            let pending_ref = Arc::clone(&pending);
                            let queued_call = queued
                                .call
                                .as_ref()
                                .map(|c| (c.key.clone(), Arc::clone(&c.state)));
                            in_flight.spawn(async move {
                                let _permit = permit;
                                let result = crate::url_read::read(&validated.arguments).await;
                                let response =
                                    finalize_tool_result(validated.id, validated.version, result);
                                let written = (|| -> Result<()> {
                                    let mut guard = out_ref.lock().map_err(|_| {
                                        anyhow::anyhow!("local stdout lock poisoned")
                                    })?;
                                    write_frame(&mut *guard, &response)
                                })();
                                if let Some((key, state)) = queued_call {
                                    let _ = finish_queued(&pending_ref, &key, &state);
                                }
                                written
                            });
                            dispatched_async = true;
                        }
                    },
                    Err(_) => write_sync(&rpc_error(Value::Null, -32700, "Invalid JSON frame"))?,
                },
            }
            if !dispatched_async {
                if let Some(call) = queued.call {
                    finish_queued(&pending, &call.key, &call.state)?;
                }
            }
        }
    }
    .await;
    let cleanup = engine
        .disconnect()
        .context("local native owned cleanup failed");
    outcome.and(cleanup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    struct Fake {
        calls: AtomicUsize,
        cleaned: AtomicUsize,
    }
    impl LocalEngine for Fake {
        fn capabilities(&self) -> &[&str] {
            &["read_file"]
        }
        fn invoke(&self, _: &str, _: &Value) -> Value {
            self.calls.fetch_add(1, Ordering::SeqCst);
            json!({"content":[{"type":"text","text":"synthetic"}]})
        }
        fn disconnect(&self) -> Result<()> {
            self.cleaned.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
    #[test]
    fn only_initialized_local_calls_dispatch_and_eof_cleans() {
        let lines = [
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"x"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"x","deviceId":"remote"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"https://example.invalid","isUrl":true}}}),
            json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_file","arguments":{"path":"x"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"x"}}}),
        ];
        let input = lines
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let mut output = Vec::new();
        let fake = Fake {
            calls: AtomicUsize::new(0),
            cleaned: AtomicUsize::new(0),
        };
        serve(input.as_bytes(), &mut output, &fake).unwrap();
        let responses = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(responses.len(), 5);
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
        assert_eq!(fake.cleaned.load(Ordering::SeqCst), 1);
        assert_eq!(responses[0]["error"]["code"], -32002);
        assert_eq!(responses[2]["error"]["code"], -32602);
        assert_eq!(responses[3]["result"]["isError"], true);
    }

    #[tokio::test]
    async fn concurrent_reads_do_not_stall_behind_slow_wait_and_cancelled_write_never_runs() {
        use std::sync::Barrier;

        struct ConcurrentFake {
            gate: Barrier,
            writes: AtomicUsize,
            cleaned: AtomicUsize,
        }
        impl LocalEngine for ConcurrentFake {
            fn capabilities(&self) -> &[&str] {
                &["read_process_output", "read_file", "write_file"]
            }
            fn invoke(&self, name: &str, args: &Value) -> Value {
                match name {
                    "read_process_output" => {
                        // Blocks until the concurrent read_file arrives at the barrier.
                        // If dispatch were serialized, this would deadlock forever.
                        self.gate.wait();
                        json!({"content":[{"type":"text","text":"slow-done"}]})
                    }
                    "read_file" => {
                        self.gate.wait();
                        json!({"content":[{"type":"text","text":format!("fast:{}", args["path"].as_str().unwrap_or(""))}]})
                    }
                    "write_file" => {
                        self.writes.fetch_add(1, Ordering::SeqCst);
                        json!({"content":[{"type":"text","text":"wrote"}]})
                    }
                    _ => unreachable!(),
                }
            }
            fn disconnect(&self) -> Result<()> {
                self.cleaned.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        let engine = Arc::new(ConcurrentFake {
            gate: Barrier::new(2),
            writes: AtomicUsize::new(0),
            cleaned: AtomicUsize::new(0),
        });
        let lines = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"read_process_output","arguments":{"pid":1}}}),
            json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"concurrent.txt"}}}),
            json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"cancelled.txt","content":"no"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":12}}),
        ];
        let input = lines
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let out_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            serve_local_stdio_with_io(
                Arc::clone(&engine),
                std::future::pending::<()>(),
                std::io::Cursor::new(input.into_bytes()),
                SharedBuf(Arc::clone(&out_buf)),
                LocalStdioOptions::default(),
            ),
        )
        .await
        .expect("concurrent calls must not deadlock")
        .unwrap();
        let raw = String::from_utf8(out_buf.lock().unwrap().clone()).unwrap();
        let responses: Vec<Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ids: HashSet<i64> = responses.iter().filter_map(|v| v["id"].as_i64()).collect();
        assert_eq!(ids, HashSet::from([1, 10, 11]));
        assert_eq!(engine.writes.load(Ordering::SeqCst), 0);
        assert_eq!(engine.cleaned.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn allow_url_read_option_routes_to_ssrf_protected_url_reader() {
        struct NoInvokeFake(AtomicUsize);
        impl LocalEngine for NoInvokeFake {
            fn capabilities(&self) -> &[&str] {
                &["read_file"]
            }
            fn invoke(&self, _name: &str, _args: &Value) -> Value {
                self.0.fetch_add(1, Ordering::SeqCst);
                json!({"content":[{"type":"text","text":"unexpected"}]})
            }
            fn disconnect(&self) -> Result<()> {
                Ok(())
            }
        }
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let lines = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"http://127.0.0.1/secret","isUrl":true}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"https://example.invalid/","isUrl":"yes"}}}),
        ];
        let input = lines
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";

        let engine = Arc::new(NoInvokeFake(AtomicUsize::new(0)));
        let out_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        serve_local_stdio_with_io(
            Arc::clone(&engine),
            std::future::pending::<()>(),
            std::io::Cursor::new(input.into_bytes()),
            SharedBuf(Arc::clone(&out_buf)),
            LocalStdioOptions {
                allow_url_read: true,
            },
        )
        .await
        .unwrap();

        let raw = String::from_utf8(out_buf.lock().unwrap().clone()).unwrap();
        let responses: HashMap<i64, Value> = raw
            .lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                (v["id"].as_i64().unwrap(), v)
            })
            .collect();
        // Opt-in tools/list advertises isUrl as an unconstrained boolean and openWorldHint=true.
        let read_tool = responses[&10]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "read_file")
            .unwrap();
        assert_eq!(
            read_tool["inputSchema"]["properties"]["isUrl"]["type"],
            "boolean"
        );
        assert!(
            read_tool["inputSchema"]["properties"]["isUrl"]
                .get("const")
                .is_none()
        );
        assert_eq!(read_tool["annotations"]["openWorldHint"], json!(true));
        // Loopback IP reaches url_read's SSRF policy rather than static disable error.
        let r2 = responses[&2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert_eq!(responses[&2]["result"]["isError"], json!(true));
        assert!(
            r2.contains("IP-literal") || r2.contains("nonpublic"),
            "expected SSRF rejection from url_read, got: {r2}"
        );
        // Non-boolean isUrl is rejected cleanly.
        assert_eq!(responses[&3]["result"]["isError"], json!(true));
        assert!(
            responses[&3]["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("boolean")
        );
        // LocalEngine::invoke must never be called for URL reads.
        assert_eq!(engine.0.load(Ordering::SeqCst), 0);
    }
}
