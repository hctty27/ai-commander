// Device-local authorization stays at startup. Remote config calls can modify
// only bounded preferences and can never change the scope or execute policy.
use crate::{agent_state::Store, process::DEFAULT_SHELL};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};

pub const DEFAULT_READ: u64 = 1000;
pub const DEFAULT_WRITE: u64 = 50;
const MAX_LINES: u64 = 10000;
pub const FIELDS: [(&str, &str, bool); 6] = [
    ("blockedCommands", "array", false),
    ("allowedDirectories", "array", false),
    ("defaultShell", "string", false),
    ("telemetryEnabled", "boolean", false),
    ("fileReadLineLimit", "number", true),
    ("fileWriteLineLimit", "number", true),
];
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Preferences {
    pub file_read_line_limit: u64,
    pub file_write_line_limit: u64,
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            file_read_line_limit: DEFAULT_READ,
            file_write_line_limit: DEFAULT_WRITE,
        }
    }
}
impl Preferences {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_LINES).contains(&self.file_read_line_limit)
                && (1..=MAX_LINES).contains(&self.file_write_line_limit),
            "line limits must be integers between 1 and 10000"
        );
        Ok(())
    }
    pub fn update(&mut self, key: &str, value: &Value) -> Result<Value> {
        let (slot, default) = match key {
            "fileReadLineLimit" => (&mut self.file_read_line_limit, DEFAULT_READ),
            "fileWriteLineLimit" => (&mut self.file_write_line_limit, DEFAULT_WRITE),
            _ => anyhow::bail!(
                "this setting is read-only; access policy requires local authorization"
            ),
        };
        let n = if value.is_null() {
            default
        } else {
            let numeric = match value {
                Value::Number(v) => v.as_f64(),
                Value::String(s) if !s.trim().is_empty() => s.trim().parse::<f64>().ok(),
                _ => None,
            }
            .context("line limit must be a number or null")?;
            ensure!(
                numeric.is_finite()
                    && numeric.fract() == 0.0
                    && numeric >= 1.0
                    && numeric <= MAX_LINES as f64,
                "line limit must be an integer between 1 and 10000"
            );
            numeric as u64
        };
        *slot = n;
        Ok(if value.is_null() {
            Value::Null
        } else {
            json!(n)
        })
    }
}
pub struct DeviceConfig {
    values: Mutex<Preferences>,
    store: Option<Arc<Store>>,
}
impl Default for DeviceConfig {
    fn default() -> Self {
        Self {
            values: Mutex::new(Preferences::default()),
            store: None,
        }
    }
}
impl DeviceConfig {
    pub fn with_store(store: Arc<Store>) -> Result<Self> {
        let values = store.load_preferences()?.unwrap_or_default();
        values.validate()?;
        Ok(Self {
            values: Mutex::new(values),
            store: Some(store),
        })
    }
    fn values(&self) -> MutexGuard<'_, Preferences> {
        // Updates publish only after validation and durable save, no partial mutation.
        self.values.lock().unwrap_or_else(|p| p.into_inner())
    }
    pub fn read_limit(&self) -> u64 {
        self.values().file_read_line_limit
    }
    pub fn write_limit(&self) -> u64 {
        self.values().file_write_line_limit
    }
    pub fn update(&self, key: &str, value: &Value) -> Result<Value> {
        let mut guard = self.values();
        let mut next = *guard;
        let applied = next.update(key, value)?;
        if let Some(store) = &self.store {
            store.save_preferences(&next).context(
                "setting was not acknowledged as saved; inspect local state before retrying",
            )?;
        }
        *guard = next;
        Ok(applied)
    }
    pub fn base(&self, root: &Path, write_enabled: bool, commands_enabled: bool) -> Value {
        let prefs = *self.values();
        json!({
            "version":option_env!("AIC_RELEASE_VERSION").and_then(|v| v.strip_prefix('v')).unwrap_or(env!("CARGO_PKG_VERSION")),
            "blockedCommands":["All commands except exact device-local approvals"],
            "allowedDirectories":[root],
            "defaultShell":DEFAULT_SHELL,
            "telemetryEnabled":false,
            "fileReadLineLimit":prefs.file_read_line_limit,
            "fileWriteLineLimit":prefs.file_write_line_limit,
            "fileWriteEnabled":write_enabled,
            "processAllowlistEnabled":commands_enabled,
        })
    }
    pub fn render(
        &self,
        root: &Path,
        write_enabled: bool,
        commands_enabled: bool,
    ) -> Result<Value> {
        let mut config = self.base(root, write_enabled, commands_enabled);
        // Only facts from this Rust process; do not fabricate Node heap data,
        // enumerate unrelated host mounts, environment variables or home paths.
        let platform = std::env::consts::OS;
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x64",
            "aarch64" => "arm64",
            "x86" => "ia32",
            other => other,
        };
        config["currentClient"] = Value::Null;
        config["featureFlags"] = json!({});
        config["systemInfo"] = json!({
            "platform":platform,"platformName":if platform=="linux"{"Linux"}else{platform},
            "defaultShell":DEFAULT_SHELL,"pathSeparator":std::path::MAIN_SEPARATOR.to_string(),
            "isLinux":platform=="linux","isMacOS":platform=="macos","isWindows":platform=="windows",
            "processInfo":{"pid":std::process::id(),"arch":arch,"platform":platform},
            "examplePaths":{"absolute":root,"accessible":[root]},
        });
        let entries = FIELDS
            .iter()
            .map(|(key, value_type, editable)| {
                json!({
                    "key":key,"value":config[*key],"valueType":value_type,"editable":editable
                })
            })
            .collect::<Vec<_>>();
        Ok(
            json!({"content":[{"type":"text","text":format!("Current configuration:\n{}",serde_json::to_string_pretty(&config)?)}],
            "structuredContent":{"config":config,"uiHints":{"availableShells":[DEFAULT_SHELL]},"entries":entries}}),
        )
    }
    pub fn set_response(
        &self,
        key: &str,
        value: &Value,
        root: &Path,
        write_enabled: bool,
        commands_enabled: bool,
    ) -> Result<String> {
        let applied = self.update(key, value)?;
        let config = self.base(root, write_enabled, commands_enabled);
        Ok(format!(
            "Successfully set {key} to {}\n\nUpdated configuration:\n{}",
            serde_json::to_string_pretty(&applied)?,
            serde_json::to_string_pretty(&config)?
        ))
    }
}
pub fn write_response(path: &str, mode: &str, content: &str, limit: u64) -> String {
    // Normalized CRLF and CR are counted as a single boundary; final newline
    // does not create an additional empty line (same as read_file).
    let normalized = content.replace("\r\n", "\n").replace('\r', "\n");
    let n = normalized.lines().count();
    let verb = if mode == "append" {
        "appended to"
    } else {
        "wrote to"
    };
    let warning = if n as u64 > limit {
        format!(
            "✅ File written successfully! ({n} lines)\n            \n💡 Performance tip: For optimal speed, consider chunking files into ≤30 line pieces in future operations."
        )
    } else {
        String::new()
    };
    format!("Successfully {verb} {path} ({n} lines) {warning}")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_numeric_preferences_and_null_default() {
        let mut p = Preferences::default();
        assert_eq!(
            p.update("fileReadLineLimit", &json!(" 42 ")).unwrap(),
            json!(42)
        );
        assert_eq!(p.file_read_line_limit, 42);
        for v in [
            json!(0),
            json!(10001),
            json!(true),
            json!(1.5),
            json!(""),
            json!("NaN"),
            json!({}),
        ] {
            assert!(p.update("fileReadLineLimit", &v).is_err());
            assert_eq!(p.file_read_line_limit, 42);
        }
        assert!(p.update("allowedDirectories", &json!(["/"])).is_err());
        assert_eq!(
            p.update("fileReadLineLimit", &Value::Null).unwrap(),
            Value::Null
        );
        assert_eq!(p, Preferences::default());
    }
    #[test]
    fn advertised_default_is_the_actual_supported_shell() {
        let device = DeviceConfig::default();
        let root = Path::new(".");
        let result = device.render(root, false, false).unwrap();
        let structured = &result["structuredContent"];
        let config = &structured["config"];
        let text = result["content"][0]["text"].as_str().unwrap();
        let (_, data) = text.split_once("Current configuration:\n").unwrap();
        assert_eq!(serde_json::from_str::<Value>(data).unwrap(), *config);
        assert_eq!(config["defaultShell"], DEFAULT_SHELL);
        assert_eq!(config["systemInfo"]["defaultShell"], DEFAULT_SHELL);
        assert_eq!(
            structured["uiHints"]["availableShells"],
            json!([DEFAULT_SHELL])
        );
        let shell_entry = structured["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == "defaultShell")
            .unwrap();
        assert_eq!(shell_entry["value"], DEFAULT_SHELL);
        assert_eq!(shell_entry["editable"], false);
        assert!(device.update("defaultShell", &json!("other")).is_err());
        let update = device
            .set_response("fileReadLineLimit", &json!(12), root, false, false)
            .unwrap();
        let (_, data) = update.split_once("Updated configuration:\n").unwrap();
        let config: Value = serde_json::from_str(data).unwrap();
        assert_eq!(config["defaultShell"], DEFAULT_SHELL);
        #[cfg(windows)]
        assert_eq!(DEFAULT_SHELL, "powershell.exe");
        #[cfg(target_os = "linux")]
        assert_eq!(DEFAULT_SHELL, "/bin/sh");
    }

    #[test]
    fn warnings_advisory_and_line_counts() {
        assert_eq!(
            write_response("x", "rewrite", "one\r\ntwo\r", 2),
            "Successfully wrote to x (2 lines) "
        );
        assert!(write_response("x", "append", "one\ntwo", 1).contains("Performance tip"));
    }
}
