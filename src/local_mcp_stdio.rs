//! Unregistered local stdio transport prototype. No TCP listener, relay URL,
//! credential, OAuth client, device binding or remote grant is constructed.
//! Production activation requires a separately validated local OS-user
//! execution authority. This transport alone grants nothing.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::io::{BufRead, Write};

use crate::local_tool_catalog::native_tool_catalog;

const MAX_FRAME: usize = 2 * 1024 * 1024;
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
        })
    }

    fn handle(&mut self, message: Value) -> Option<Value> {
        let Some(obj) = message.as_object() else {
            return Some(rpc_error(Value::Null, -32600, "Invalid JSON-RPC request"));
        };
        let method = obj.get("method").and_then(Value::as_str);
        let id = obj.get("id");
        let notification = id.is_none();
        let valid_id = id.is_none_or(|v| {
            v.as_str().is_some_and(|s| s.len() <= 1024) || v.is_i64() || v.is_u64()
        });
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
