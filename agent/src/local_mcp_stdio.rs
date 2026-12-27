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
const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Only the locally constructed native execution authority will implement
/// this trait in production. It never receives a client-supplied grant.
pub trait LocalEngine {
    fn capabilities(&self) -> &[&str];
    fn invoke(&mut self, name: &str, args: &Value) -> Value;
    fn disconnect(&mut self) -> Result<()>;
}

#[derive(PartialEq, Eq)]
enum Phase {
    New,
    AwaitInitialized,
    Ready,
}

struct Session<'a, E> {
    engine: &'a mut E,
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
    fn new(engine: &'a mut E) -> Result<Self> {
        let specs = native_tool_catalog();
        let caps = engine.capabilities();
        let tools: Vec<_> = specs
            .iter()
            .filter(|spec| caps.contains(&spec.name))
            .map(|spec| spec.local_json())
            .collect();
        ensure!(
            !caps.is_empty() && tools.len() == caps.len(),
            "invalid local engine capability inventory"
        );
        Ok(Self {
            engine,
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
        let Some(obj) = message.as_object() else {
            return Some(rpc_error(Value::Null, -32600, "Invalid JSON-RPC request"));
        };
        let method = obj.get("method").and_then(Value::as_str);
        let id = obj.get("id");
        let notification = id.is_none();
        let valid_id = id.is_none_or(|v| request_id_key(v).is_some());
        if obj.get("jsonrpc") != Some(&json!("2.0")) || method.is_none() || !valid_id {
            return Some(rpc_error(Value::Null, -32600, "Invalid JSON-RPC request"));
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
            return None;
        }
        let id = id.unwrap().clone();
        if !self.remember_id(request_id_key(&id).expect("validated ID")) {
            return Some(rpc_error(
                id,
                -32600,
                "Duplicate local request ID; not executed again",
            ));
        }
        if !args.is_object() {
            return Some(rpc_error(id, -32602, "Expected an object for params"));
        }
        if method == "initialize" {
            if self.phase != Phase::New {
                return Some(rpc_error(id, -32600, "Session already initialized"));
            }
            let offered = args["protocolVersion"].as_str();
            let client = &args["clientInfo"];
            if offered.is_none_or(str::is_empty)
                || !args["capabilities"].is_object()
                || client["name"].as_str().is_none_or(str::is_empty)
                || client["version"].as_str().is_none_or(str::is_empty)
            {
                return Some(rpc_error(id, -32602, "Invalid initialize parameters"));
            }
            self.version = VERSIONS
                .iter()
                .copied()
                .find(|v| Some(*v) == offered)
                .unwrap_or(VERSIONS[0]);
            self.phase = Phase::AwaitInitialized;
            return Some(rpc_result(
                id,
                json!({
                    "protocolVersion":self.version,
                    "capabilities":{"tools":{}},
                    "serverInfo":{"name":"ai-commander-local","version":env!("CARGO_PKG_VERSION")},
                    "instructions":"Local stdio tools use the locally authorized OS account. No cloud pairing or device routing."
                }),
            ));
        }
        if method == "ping" {
            return Some(rpc_result(id, json!({})));
        }
        if self.phase != Phase::Ready {
            return Some(rpc_error(id, -32002, "Complete MCP initialization first"));
        }
        match method {
            "tools/list" => {
                if args.get("cursor").is_some_and(|v| !v.is_null()) {
                    Some(rpc_error(id, -32602, "No further tool page"))
                } else {
                    Some(rpc_result(id, json!({"tools":&self.tools})))
                }
            }
            "tools/call" => {
                let Some(name) = args["name"].as_str() else {
                    return Some(rpc_error(id, -32602, "Missing tool name"));
                };
                let Some(spec) = self.tools.iter().find(|t| t["name"].as_str() == Some(name))
                else {
                    return Some(rpc_error(id, -32602, "Unknown or unavailable local tool"));
                };
                let actual = args.get("arguments").unwrap_or(&empty);
                if !actual.is_object() || actual.get("deviceId").is_some() {
                    return Some(rpc_error(
                        id,
                        -32602,
                        "Expected local arguments without deviceId",
                    ));
                }
                let required = spec["inputSchema"]["required"]
                    .as_array()
                    .expect("static local schema");
                if required
                    .iter()
                    .any(|k| k.as_str().is_none_or(|key| actual.get(key).is_none()))
                {
                    return Some(rpc_error(
                        id,
                        -32602,
                        "Missing required local tool arguments",
                    ));
                }
                if name == "read_file" && actual.get("isUrl").is_some_and(|v| v != &json!(false)) {
                    return Some(rpc_result(
                        id,
                        tool_error("Local stdio does not fetch network URLs."),
                    ));
                }
                if name == "edit_block"
                    && ["range", "content", "options"]
                        .iter()
                        .any(|k| actual.get(*k).is_some())
                {
                    return Some(rpc_result(
                        id,
                        tool_error(
                            "Structured document editing is not available in this local native profile.",
                        ),
                    ));
                }
                let mut result = self.engine.invoke(name, actual);
                if !result.is_object() || !result["content"].is_array() {
                    return Some(rpc_result(
                        id,
                        tool_error(
                            "Local engine returned an invalid result. Do not blindly retry a side-effecting call.",
                        ),
                    ));
                }
                // Older protocol dates did not define structuredContent.
                if self.version == "2024-11-05" || self.version == "2025-03-26" {
                    result.as_object_mut().unwrap().remove("structuredContent");
                }
                Some(rpc_result(id, result))
            }
            _ => Some(rpc_error(id, -32601, "Method not found")),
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
    engine: &mut E,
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
struct QueuedInput {
    frame: std::io::Result<Frame>,
    call: Option<(String, Arc<AtomicU8>)>,
}
fn queue_tracking(
    frame: &std::io::Result<Frame>,
    pending: &PendingCalls,
) -> Option<(String, Arc<AtomicU8>)> {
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
    let state = Arc::new(AtomicU8::new(0));
    calls.insert(key.clone(), Arc::clone(&state));
    Some((key, state))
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

/// Production local transport uses a bounded reader worker so an idle blocked
/// stdin read cannot prevent the current account's local stop signal from
/// reaching owned cleanup. Native calls remain serialized like remote
/// runtime; in-flight side effects are not represented as safely cancelled.
/// No cloud/network listener or cloud credential is involved.
pub async fn serve_local_stdio<E, S>(engine: &mut E, stop: S) -> Result<()>
where
    E: LocalEngine,
    S: std::future::Future<Output = ()>,
{
    let outcome = async {
        let mut session = Session::new(engine)?;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<QueuedInput>(1);
        let pending: PendingCalls = Arc::new(Mutex::new(HashMap::new()));
        let reader_pending = Arc::clone(&pending);
        // This is a detached standard reader, not Tokio's uninterruptible
        // blocking pool. Process termination does not wait for an idle pipe.
        std::thread::Builder::new()
            .name("aic-stdio-reader".into())
            .spawn(move || {
                let stdin = std::io::stdin();
                let mut input = stdin.lock();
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
        let stdout = std::io::stdout();
        let mut output = stdout.lock();
        tokio::pin!(stop);
        loop {
            let queued = tokio::select! {
                biased;
                _=&mut stop=>return Ok(()),
                frame=rx.recv()=>frame.context("local MCP input reader stopped unexpectedly")?,
            };
            if let Some((key, state)) = &queued.call {
                if state
                    .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    // Cancellation was observed while queued, before tool
                    // dispatch. No side effect or response is generated.
                    session.remember_id(key.clone());
                    finish_queued(&pending, key, state)?;
                    continue;
                }
            }
            match queued.frame? {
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
            if let Some((key, state)) = queued.call {
                finish_queued(&pending, &key, &state)?;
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
    struct Fake {
        calls: usize,
        cleaned: usize,
    }
    impl LocalEngine for Fake {
        fn capabilities(&self) -> &[&str] {
            &["read_file"]
        }
        fn invoke(&mut self, _: &str, _: &Value) -> Value {
            self.calls += 1;
            json!({"content":[{"type":"text","text":"synthetic"}]})
        }
        fn disconnect(&mut self) -> Result<()> {
            self.cleaned += 1;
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
        let mut fake = Fake {
            calls: 0,
            cleaned: 0,
        };
        serve(input.as_bytes(), &mut output, &mut fake).unwrap();
        let responses = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(responses.len(), 5);
        assert_eq!(fake.calls, 1);
        assert_eq!(fake.cleaned, 1);
        assert_eq!(responses[0]["error"]["code"], -32002);
        assert_eq!(responses[2]["error"]["code"], -32602);
        assert_eq!(responses[3]["result"]["isError"], true);
    }
}
