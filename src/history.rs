use crate::{
    agent_state::Store,
    wire::{fail, ok},
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};
#[cfg(unix)]
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub const HISTORY_TOOLS: &[&str] = &["get_recent_tool_calls", "get_usage_stats"];
#[derive(Clone, Serialize, Deserialize)]
struct Record {
    timestamp: String,
    tool_name: String,
    arguments: Value,
    output: Value,
    success: bool,
    duration_ms: u64,
}
pub struct History {
    items: VecDeque<Record>,
    #[cfg(unix)]
    file: Option<PathBuf>,
    #[cfg(windows)]
    store: Option<Arc<Store>>,
}
fn bounded(v: Value) -> Value {
    if serde_json::to_vec(&v)
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
        > 4096
    {
        json!({"omitted":"history payload exceeds 4096 bytes"})
    } else {
        v
    }
}
fn redact(v: Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(
            o.into_iter()
                .map(|(k, v)| {
                    let lower = k.to_ascii_lowercase();
                    let secret = [
                        "password",
                        "token",
                        "authorization",
                        "secret",
                        "api_key",
                        "apikey",
                        "private_key",
                    ]
                    .iter()
                    .any(|s| lower.contains(s));
                    (
                        k,
                        if secret {
                            json!("[redacted]")
                        } else {
                            redact(v)
                        },
                    )
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(redact).collect()),
        v => v,
    }
}
impl History {
    /// Windows persists only via the retained private state capability.
    /// The Unix entry continues to use its original file implementation.
    #[cfg(unix)]
    pub fn open_for_store(store: Option<Arc<Store>>) -> Result<Self> {
        Self::open(store.as_ref().map(|s| s.history_file()))
    }

    #[cfg(windows)]
    pub fn open_for_store(store: Option<Arc<Store>>) -> Result<Self> {
        let mut items = VecDeque::new();
        if let Some(store) = &store {
            if let Some(bytes) = store.read_history_bytes()? {
                for line in String::from_utf8(bytes)?.lines() {
                    items.push_back(serde_json::from_str(line)?);
                    while items.len() > 1000 {
                        items.pop_front();
                    }
                }
            }
        }
        Ok(Self { items, store })
    }

    #[cfg(unix)]
    pub fn open(file: Option<PathBuf>) -> Result<Self> {
        let mut items = VecDeque::new();
        if let Some(path) = &file {
            match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
            {
                Ok(f) => {
                    let m = f.metadata()?;
                    ensure!(
                        m.uid() == unsafe { libc::geteuid() }
                            && m.is_file()
                            && m.permissions().mode() & 0o077 == 0
                            && m.len() <= 12 * 1024 * 1024,
                        "tool history file must be private and bounded"
                    );
                    let mut buf = vec![];
                    f.take(12 * 1024 * 1024).read_to_end(&mut buf)?;
                    for line in String::from_utf8(buf)?.lines() {
                        items.push_back(serde_json::from_str(line)?);
                        while items.len() > 1000 {
                            items.pop_front();
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Self { items, file })
    }
    #[cfg(unix)]
    fn save(&self) -> Result<()> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        let dir = path.parent().unwrap_or(Path::new("."));
        let tmp = dir.join(format!(".history-{}.tmp", uuid::Uuid::new_v4()));
        let result = (|| -> Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?;
            for r in &self.items {
                serde_json::to_writer(&mut f, r)?;
                f.write_all(b"\n")?;
            }
            f.sync_all()?;
            fs::rename(&tmp, path)?;
            File::open(dir)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
    #[cfg(windows)]
    fn save(&self) -> Result<()> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let mut bytes = Vec::new();
        for item in &self.items {
            serde_json::to_writer(&mut bytes, item)?;
            bytes.push(b'\n');
            ensure!(
                bytes.len() <= 12 * 1024 * 1024,
                "tool history exceeds size limit"
            );
        }
        store.write_history_bytes(&bytes)
    }

    pub fn record(
        &mut self,
        name: &str,
        args: &Value,
        result: &Value,
        elapsed: Duration,
    ) -> Result<()> {
        if HISTORY_TOOLS.contains(&name) {
            return Ok(());
        }
        self.items.push_back(Record {
            timestamp: Utc::now().to_rfc3339(),
            tool_name: name.into(),
            arguments: bounded(redact(args.clone())),
            output: bounded(redact(result.clone())),
            success: result["isError"] != true,
            duration_ms: elapsed.as_millis().min(u64::MAX as u128) as u64,
        });
        while self.items.len() > 1000 {
            self.items.pop_front();
        }
        self.save()
    }
    pub fn call(&self, name: &str, args: &Value) -> Value {
        match name {
            "get_recent_tool_calls" => {
                let since = match args.get("since") {
                    None => None,
                    Some(Value::String(value)) => match DateTime::parse_from_rfc3339(value) {
                        Ok(date) => Some(date),
                        Err(_) => return fail("since must be RFC3339"),
                    },
                    Some(_) => return fail("since must be a string when provided"),
                };
                let max = match args.get("maxResults") {
                    None => 50,
                    Some(value) => match value.as_u64().filter(|n| (1..=1000).contains(n)) {
                        Some(n) => n as usize,
                        None => return fail("maxResults must be an integer between 1 and 1000"),
                    },
                };
                let filter = match args.get("toolName") {
                    None => None,
                    Some(Value::String(value)) => Some(value.as_str()),
                    Some(_) => return fail("toolName must be a string when provided"),
                };
                let mut rows = self
                    .items
                    .iter()
                    .rev()
                    .filter(|r| {
                        filter.is_none_or(|f| f == r.tool_name)
                            && since.as_ref().is_none_or(|start| {
                                DateTime::parse_from_rfc3339(&r.timestamp)
                                    .is_ok_and(|d| d >= *start)
                            })
                    })
                    .take(max)
                    .collect::<Vec<_>>();
                rows.reverse();
                ok(json!(rows).to_string())
            }
            "get_usage_stats" => {
                let mut tools: HashMap<&str, (u64, u64, u64)> = HashMap::new();
                for r in &self.items {
                    let e = tools.entry(&r.tool_name).or_default();
                    e.0 += 1;
                    e.1 += r.success as u64;
                    e.2 += r.duration_ms;
                }
                let rows=tools.into_iter().map(|(n,(count,success,duration))|(n,json!({"total":count,"success":success,"failure":count-success,"averageDurationMs":duration as f64/count as f64}))).collect::<HashMap<_,_>>();
                ok(json!({"totalToolCalls":self.items.len(),"byTool":rows}).to_string())
            }
            _ => fail("unknown history tool"),
        }
    }
}

#[cfg(test)]
mod argument_tests {
    use super::*;

    #[test]
    fn recent_history_limit_requires_bounded_integer_when_present() {
        let mut history = History::open_for_store(None).unwrap();
        for tool in ["read_file", "list_directory"] {
            history
                .record(tool, &json!({}), &ok("fixture"), Duration::from_millis(1))
                .unwrap();
        }
        for (args, expected) in [
            (json!({}), 2),
            (json!({"maxResults":1}), 1),
            (json!({"maxResults":1000}), 2),
        ] {
            let value = history.call("get_recent_tool_calls", &args);
            assert_eq!(
                serde_json::from_str::<Value>(value["content"][0]["text"].as_str().unwrap())
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .len(),
                expected
            );
        }
        for value in [
            Value::Null,
            json!(0),
            json!(1001),
            json!(-1),
            json!("1"),
            json!(true),
            json!(1.0),
            json!(1.5),
        ] {
            let result = history.call("get_recent_tool_calls", &json!({"maxResults":value}));
            assert_eq!(result["isError"], true);
            assert_eq!(
                result["content"][0]["text"],
                "maxResults must be an integer between 1 and 1000"
            );
        }
        assert_eq!(history.items.len(), 2);
    }
    #[test]
    fn recent_history_filters_require_strings_when_present() {
        let mut history = History::open_for_store(None).unwrap();
        for name in ["read_file", "list_directory"] {
            history
                .record(name, &json!({}), &ok("fixture"), Duration::from_millis(1))
                .unwrap();
        }
        for key in ["toolName", "since"] {
            for value in [Value::Null, json!(0), json!(true), json!([]), json!({})] {
                let result = history.call("get_recent_tool_calls", &json!({(key):value}));
                assert_eq!(
                    result,
                    fail(&format!("{key} must be a string when provided"))
                );
            }
        }
        for (args, expected) in [
            (json!({}), 2),
            (json!({"toolName":"read_file"}), 1),
            (json!({"toolName":""}), 0),
            (json!({"since":"2000-01-01T00:00:00Z"}), 2),
            (json!({"since":"2000-01-01T01:00:00+01:00"}), 2),
            (
                json!({"toolName":"read_file","since":"2000-01-01T00:00:00Z","maxResults":1}),
                1,
            ),
        ] {
            let result = history.call("get_recent_tool_calls", &args);
            let rows: Value =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(rows.as_array().unwrap().len(), expected);
        }
        assert_eq!(history.items.len(), 2);
    }
}
