//! Local-only persistent user preferences for `agent mcp` (stdio OS-account mode).
//!
//! Remote sessions (`OsUserKernel` and restricted `Executor`) never load or
//! mutate this file; remote policy remains strictly read-only. Even in local
//! mode, `FROZEN_DEFAULT_BLOCKED_COMMANDS` is always enforced as an immutable
//! floor (user entries are additive), and `defaultShell` is restricted to the
//! platform's verified installed shells (`process::resolve_os_user_shell`).
use crate::{
    device_config::{DEFAULT_READ, DEFAULT_WRITE, Preferences},
    local_policy::os_user::FROZEN_DEFAULT_BLOCKED_COMMANDS,
    process::{DEFAULT_SHELL, os_user_available_shells, resolve_os_user_shell},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024;
const MAX_EXTRA_BLOCKED: usize = 128;
const MAX_BLOCKED_INPUT_ITEMS: usize = 256;
const MAX_BLOCKED_ENTRY_LEN: usize = 64;

fn default_read() -> u64 {
    DEFAULT_READ
}
fn default_write() -> u64 {
    DEFAULT_WRITE
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredLocalConfig {
    #[serde(default = "default_read")]
    file_read_line_limit: u64,
    #[serde(default = "default_write")]
    file_write_line_limit: u64,
    #[serde(default)]
    default_shell: Option<String>,
    #[serde(default)]
    extra_blocked_commands: Vec<String>,
}

impl Default for StoredLocalConfig {
    fn default() -> Self {
        Self {
            file_read_line_limit: DEFAULT_READ,
            file_write_line_limit: DEFAULT_WRITE,
            default_shell: None,
            extra_blocked_commands: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalConfigSnapshot {
    pub(crate) file_read_line_limit: u64,
    pub(crate) file_write_line_limit: u64,
    pub(crate) default_shell: String,
    pub(crate) extra_blocked_commands: Vec<String>,
}

impl LocalConfigSnapshot {
    pub(crate) fn effective_blocked_commands(&self) -> Vec<String> {
        let mut all = Vec::with_capacity(
            FROZEN_DEFAULT_BLOCKED_COMMANDS.len() + self.extra_blocked_commands.len(),
        );
        all.extend(
            FROZEN_DEFAULT_BLOCKED_COMMANDS
                .iter()
                .map(|s| (*s).to_owned()),
        );
        all.extend(self.extra_blocked_commands.iter().cloned());
        all
    }
}

pub(crate) fn default_local_config_path(home: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let dir = PathBuf::from(appdata);
            if dir.is_absolute() {
                return dir.join("ai-commander").join("local-mcp-config.json");
            }
        }
        home.join("AppData")
            .join("Roaming")
            .join("ai-commander")
            .join("local-mcp-config.json")
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            let dir = PathBuf::from(xdg);
            if dir.is_absolute() {
                return dir.join("ai-commander").join("local-mcp-config.json");
            }
        }
        home.join(".config")
            .join("ai-commander")
            .join("local-mcp-config.json")
    }
}

fn is_in_frozen_baseline(entry: &str) -> bool {
    #[cfg(windows)]
    {
        FROZEN_DEFAULT_BLOCKED_COMMANDS
            .iter()
            .any(|base| base.eq_ignore_ascii_case(entry))
    }
    #[cfg(not(windows))]
    {
        FROZEN_DEFAULT_BLOCKED_COMMANDS.contains(&entry)
    }
}

fn entry_eq(a: &str, b: &str) -> bool {
    #[cfg(windows)]
    {
        a.eq_ignore_ascii_case(b)
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn validate_blocked_entry(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty() && trimmed.len() <= MAX_BLOCKED_ENTRY_LEN,
        "blockedCommands entries must be 1..={MAX_BLOCKED_ENTRY_LEN} characters"
    );
    ensure!(
        !trimmed.chars().any(|c| c.is_control()),
        "blockedCommands entries must not contain control characters"
    );
    Ok(trimmed.to_owned())
}

fn sanitize_extra_blocked(items: &[String]) -> Result<Vec<String>> {
    ensure!(
        items.len() <= MAX_BLOCKED_INPUT_ITEMS,
        "blockedCommands accepts at most {MAX_BLOCKED_INPUT_ITEMS} entries"
    );
    let mut extras = Vec::new();
    for raw in items {
        let entry = validate_blocked_entry(raw)?;
        if is_in_frozen_baseline(&entry) {
            continue;
        }
        if !extras
            .iter()
            .any(|existing: &String| entry_eq(existing, &entry))
        {
            ensure!(
                extras.len() < MAX_EXTRA_BLOCKED,
                "at most {MAX_EXTRA_BLOCKED} custom blockedCommands entries are allowed"
            );
            extras.push(entry);
        }
    }
    Ok(extras)
}

fn config_options() -> fs::OpenOptions {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts
}

fn check_config_file(file: &fs::File) -> Result<()> {
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "expected a regular local config file");
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        ensure!(
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "local config reparse point refused"
        );
    }
    Ok(())
}

fn read_config(path: &Path) -> Result<StoredLocalConfig> {
    let file = match config_options().open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(StoredLocalConfig::default());
        }
        Err(e) => return Err(e.into()),
    };
    check_config_file(&file)?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_CONFIG_FILE_BYTES,
        "local config too large"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

fn lock_config(path: &Path) -> Result<fs::File> {
    let parent = path
        .parent()
        .context("local config path missing parent directory")?;
    fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    // Atomic replacement changes the JSON file's identity. Keep a stable sibling lock.
    let lock = config_options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_extension("lock"))?;
    check_config_file(&lock)?;
    lock.lock()?;
    Ok(lock)
}

fn write_atomic_json(path: &Path, data: &StoredLocalConfig) -> Result<()> {
    let parent = path
        .parent()
        .context("local config path missing parent directory")?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "refusing to write local config through symlink or non-regular path"
        );
    }
    let serialized = serde_json::to_vec_pretty(data)?;
    ensure!(
        (serialized.len() as u64) < MAX_CONFIG_FILE_BYTES,
        "local config too large to reload after saving"
    );
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("local-mcp-config.json");
    let tmp_path = parent.join(format!("{file_name}.tmp.{}.{stamp}", std::process::id()));
    let write_res = (|| -> Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("create temp config {}", tmp_path.display()))?;
        file.write_all(&serialized)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)
            .with_context(|| format!("commit local config {}", path.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

pub(crate) struct LocalUserConfig {
    path: PathBuf,
    state: Mutex<StoredLocalConfig>,
}

impl LocalUserConfig {
    pub(crate) fn load_for_home(home: &Path, protected: &[PathBuf]) -> Result<Self> {
        let path = default_local_config_path(home);
        if protected.iter().any(|p| path.starts_with(p)) {
            bail!("local user config path overlaps protected control directory");
        }
        Self::load_from_path(path)
    }

    pub(crate) fn load_from_path(path: PathBuf) -> Result<Self> {
        let stored = read_config(&path).unwrap_or_default();
        Ok(Self {
            path,
            state: Mutex::new(Self::normalized(stored)),
        })
    }

    fn normalized(mut stored: StoredLocalConfig) -> StoredLocalConfig {
        let prefs = Preferences {
            file_read_line_limit: stored.file_read_line_limit,
            file_write_line_limit: stored.file_write_line_limit,
        };
        if prefs.validate().is_err() {
            stored.file_read_line_limit = DEFAULT_READ;
            stored.file_write_line_limit = DEFAULT_WRITE;
        }
        stored.default_shell = stored
            .default_shell
            .as_deref()
            .and_then(resolve_os_user_shell)
            .map(str::to_owned);
        stored.extra_blocked_commands =
            sanitize_extra_blocked(&stored.extra_blocked_commands).unwrap_or_default();
        stored
    }

    pub(crate) fn snapshot(&self) -> LocalConfigSnapshot {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        LocalConfigSnapshot {
            file_read_line_limit: guard.file_read_line_limit,
            file_write_line_limit: guard.file_write_line_limit,
            default_shell: guard
                .default_shell
                .clone()
                .unwrap_or_else(|| DEFAULT_SHELL.to_owned()),
            extra_blocked_commands: guard.extra_blocked_commands.clone(),
        }
    }

    pub(crate) fn update(&self, key: &str, value: &Value) -> Result<Value> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let _lock = lock_config(&self.path).context("could not lock local preferences")?;
        let mut next =
            read_config(&self.path).context("could not reload local preferences; nothing saved")?;
        let applied = match key {
            "fileReadLineLimit" | "fileWriteLineLimit" => {
                let mut prefs = Preferences {
                    file_read_line_limit: next.file_read_line_limit,
                    file_write_line_limit: next.file_write_line_limit,
                };
                let applied = prefs.update(key, value)?;
                next.file_read_line_limit = prefs.file_read_line_limit;
                next.file_write_line_limit = prefs.file_write_line_limit;
                applied
            }
            "defaultShell" => {
                if value.is_null() {
                    next.default_shell = None;
                    Value::Null
                } else {
                    let raw = value
                        .as_str()
                        .context("defaultShell must be a shell name string or null")?
                        .trim();
                    if raw.is_empty() {
                        next.default_shell = None;
                        Value::Null
                    } else {
                        let resolved = resolve_os_user_shell(raw).with_context(|| {
                            format!(
                                "unsupported or unavailable defaultShell {:?}; available shells: {}",
                                raw,
                                os_user_available_shells().join(", ")
                            )
                        })?;
                        next.default_shell = Some(resolved.to_owned());
                        json!(resolved)
                    }
                }
            }
            "blockedCommands" => {
                if value.is_null() {
                    next.extra_blocked_commands.clear();
                    Value::Null
                } else {
                    let arr = value
                        .as_array()
                        .context("blockedCommands must be an array of strings or null")?;
                    let mut raw_items = Vec::with_capacity(arr.len());
                    for item in arr {
                        let s = item
                            .as_str()
                            .context("every blockedCommands entry must be a string")?;
                        raw_items.push(s.to_owned());
                    }
                    let sanitized = sanitize_extra_blocked(&raw_items)?;
                    next.extra_blocked_commands = sanitized;
                    let mut effective = Vec::with_capacity(
                        FROZEN_DEFAULT_BLOCKED_COMMANDS.len() + next.extra_blocked_commands.len(),
                    );
                    effective.extend(
                        FROZEN_DEFAULT_BLOCKED_COMMANDS
                            .iter()
                            .map(|s| (*s).to_owned()),
                    );
                    effective.extend(next.extra_blocked_commands.iter().cloned());
                    json!(effective)
                }
            }
            _ => bail!("this setting is read-only; access policy requires local authorization"),
        };
        write_atomic_json(&self.path, &next)
            .context("local preference was not saved; inspect local config permissions")?;
        *guard = Self::normalized(next);
        Ok(applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_regression_independent_clients_merge_saved_preferences() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("aic-local-cfg-{}", uuid::Uuid::new_v4()));
        let path = dir.join("local-mcp-config.json");
        let a = LocalUserConfig::load_from_path(path.clone())?;
        let b = LocalUserConfig::load_from_path(path.clone())?;
        a.update("fileReadLineLimit", &json!(101))?;
        b.update("fileWriteLineLimit", &json!(35))?;
        assert_eq!(b.snapshot().file_read_line_limit, 101);
        a.update("blockedCommands", &json!(["test-command"]))?;
        let saved = LocalUserConfig::load_from_path(path.clone())?.snapshot();
        assert_eq!(
            (saved.file_read_line_limit, saved.file_write_line_limit),
            (101, 35)
        );
        assert_eq!(saved.extra_blocked_commands, ["test-command"]);

        fs::write(&path, b"{broken")?;
        assert!(b.update("fileReadLineLimit", &json!(20)).is_err());
        assert_eq!(fs::read(&path)?, b"{broken");
        assert_eq!(b.snapshot().file_read_line_limit, 101);
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn local_user_config_persists_shell_blocklist_and_limits() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("aic-local-cfg-{}", uuid::Uuid::new_v4()));
        let path = dir.join("local-mcp-config.json");
        let cfg = LocalUserConfig::load_from_path(path.clone())?;
        // File is not created eagerly on read-only startup.
        assert!(!path.exists());

        let snap = cfg.snapshot();
        assert_eq!(snap.default_shell, DEFAULT_SHELL);
        assert_eq!(snap.file_read_line_limit, DEFAULT_READ);
        assert_eq!(snap.file_write_line_limit, DEFAULT_WRITE);
        assert!(snap.extra_blocked_commands.is_empty());

        // Set valid platform shell + custom blocked commands + line limits.
        #[cfg(windows)]
        let alt_shell = "cmd.exe";
        #[cfg(not(windows))]
        let alt_shell = "/bin/sh";

        assert_eq!(
            cfg.update("defaultShell", &json!(alt_shell))?,
            json!(alt_shell)
        );
        assert_eq!(cfg.update("fileReadLineLimit", &json!(250))?, json!(250));
        assert_eq!(cfg.update("fileWriteLineLimit", &json!(80))?, json!(80));

        // Passing a custom command alongside a baseline command deduplicates and
        // preserves all frozen baseline commands.
        let applied = cfg.update(
            "blockedCommands",
            &json!(["sudo", "docker", "kubectl", "docker"]),
        )?;
        let arr = applied.as_array().unwrap();
        assert!(arr.iter().any(|v| v == "docker"));
        assert!(arr.iter().any(|v| v == "kubectl"));
        assert!(arr.iter().any(|v| v == "sudo"));
        assert!(arr.iter().any(|v| v == "mkfs"));

        // Invalid shell and read-only keys must be rejected without mutating state.
        assert!(
            cfg.update("defaultShell", &json!("/nonexistent/shell"))
                .is_err()
        );
        assert!(cfg.update("allowedDirectories", &json!(["/"])).is_err());
        assert!(cfg.update("telemetryEnabled", &json!(true)).is_err());

        // Reload from disk verifies persistence.
        let reloaded = LocalUserConfig::load_from_path(path.clone())?;
        let rsnap = reloaded.snapshot();
        assert_eq!(rsnap.default_shell, alt_shell);
        assert_eq!(rsnap.file_read_line_limit, 250);
        assert_eq!(rsnap.file_write_line_limit, 80);
        assert_eq!(rsnap.extra_blocked_commands, vec!["docker", "kubectl"]);

        // Clearing with null restores defaults while keeping frozen baseline intact.
        assert_eq!(reloaded.update("defaultShell", &Value::Null)?, Value::Null);
        assert_eq!(
            reloaded.update("blockedCommands", &Value::Null)?,
            Value::Null
        );
        let reset = reloaded.snapshot();
        assert_eq!(reset.default_shell, DEFAULT_SHELL);
        assert!(reset.extra_blocked_commands.is_empty());
        assert_eq!(
            reset.effective_blocked_commands().len(),
            FROZEN_DEFAULT_BLOCKED_COMMANDS.len()
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
