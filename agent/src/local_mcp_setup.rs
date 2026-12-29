//! One-command local stdio MCP client configuration (`agent setup`).
//!
//! Configures or removes AI Commander as a local stdio MCP server in Claude
//! Desktop, Claude Code, Cursor, Windsurf, VS Code, or Codex CLI. Performs zero
//! network calls or telemetry, backs up existing config files before modifying
//! them, and writes updates atomically.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const SETUP_USAGE: &str = "Configure AI Commander as a local stdio MCP server in an AI client:\n  \
  agent setup --client <claude|claude-code|cursor|windsurf|vscode|codex> [OPTIONS]\n\n\
Options:\n  \
  --client NAME       Target MCP client (required)\n  \
  --remove            Remove AI Commander from the client config instead of adding/updating\n  \
  --print             Dry-run: print target path and generated entry without modifying files\n  \
  --server-name NAME  MCP server key name (default: ai-commander)\n  \
  --cwd ABS_DIR       Pass --cwd ABS_DIR to local MCP server\n  \
  --allow-dir ABS     Restrict filesystem/search tools to ABS (repeatable)\n  \
  --max-file-mb N     Raise document read & content search file cap to N MiB (1..=32)\n  \
  --allow-url-read    Pass --allow-url-read (SSRF-protected public HTTP(S) reads)\n  \
  --config PATH       Override auto-detected client config file path\n  \
  --help              Show this help message";

const DEFAULT_SERVER_NAME: &str = "ai-commander";
const MAX_EXISTING_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum McpClient {
    ClaudeDesktop,
    ClaudeCode,
    Cursor,
    Windsurf,
    VsCode,
    Codex,
}

impl McpClient {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-desktop" => Ok(Self::ClaudeDesktop),
            "claude-code" => Ok(Self::ClaudeCode),
            "cursor" => Ok(Self::Cursor),
            "windsurf" => Ok(Self::Windsurf),
            "vscode" | "vs-code" => Ok(Self::VsCode),
            "codex" => Ok(Self::Codex),
            other => bail!(
                "unsupported --client {:?}; expected one of: claude, claude-code, cursor, windsurf, vscode, codex",
                other
            ),
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeDesktop => "Claude Desktop",
            Self::ClaudeCode => "Claude Code",
            Self::Cursor => "Cursor",
            Self::Windsurf => "Windsurf",
            Self::VsCode => "VS Code",
            Self::Codex => "Codex CLI",
        }
    }

    fn json_container_key(self) -> Option<&'static str> {
        match self {
            Self::ClaudeDesktop | Self::ClaudeCode | Self::Cursor | Self::Windsurf => {
                Some("mcpServers")
            }
            Self::VsCode => Some("servers"),
            Self::Codex => None,
        }
    }

    fn includes_stdio_type(self) -> bool {
        matches!(self, Self::VsCode | Self::ClaudeCode)
    }

    pub fn default_config_path(self, home: &Path) -> PathBuf {
        match self {
            Self::ClaudeDesktop => {
                #[cfg(windows)]
                {
                    windows_appdata_roaming(home)
                        .join("Claude")
                        .join("claude_desktop_config.json")
                }
                #[cfg(target_os = "macos")]
                {
                    home.join("Library")
                        .join("Application Support")
                        .join("Claude")
                        .join("claude_desktop_config.json")
                }
                #[cfg(all(unix, not(target_os = "macos")))]
                {
                    unix_xdg_config(home)
                        .join("Claude")
                        .join("claude_desktop_config.json")
                }
            }
            Self::ClaudeCode => home.join(".claude.json"),
            Self::Cursor => home.join(".cursor").join("mcp.json"),
            Self::Windsurf => home
                .join(".codeium")
                .join("windsurf")
                .join("mcp_config.json"),
            Self::VsCode => {
                #[cfg(windows)]
                {
                    windows_appdata_roaming(home)
                        .join("Code")
                        .join("User")
                        .join("mcp.json")
                }
                #[cfg(target_os = "macos")]
                {
                    home.join("Library")
                        .join("Application Support")
                        .join("Code")
                        .join("User")
                        .join("mcp.json")
                }
                #[cfg(all(unix, not(target_os = "macos")))]
                {
                    unix_xdg_config(home)
                        .join("Code")
                        .join("User")
                        .join("mcp.json")
                }
            }
            Self::Codex => home.join(".codex").join("config.toml"),
        }
    }
}

#[cfg(windows)]
fn windows_appdata_roaming(home: &Path) -> PathBuf {
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let dir = PathBuf::from(appdata);
        if dir.is_absolute() {
            return dir;
        }
    }
    home.join("AppData").join("Roaming")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn unix_xdg_config(home: &Path) -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let dir = PathBuf::from(xdg);
        if dir.is_absolute() {
            return dir;
        }
    }
    home.join(".config")
}

/// Strip Windows `\\?\` verbatim prefix returned by `fs::canonicalize()` so
/// Electron/Node MCP hosts (`child_process.spawn`) can execute the path cleanly.
pub(crate) fn clean_display_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return rest.to_owned();
        }
    }
    raw.into_owned()
}

fn validate_server_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid --server-name {:?}: use 1..=64 ASCII letters, digits, '-' or '_'",
        name
    );
    Ok(())
}

#[derive(Clone, Debug)]
pub struct SetupOptions {
    pub client: McpClient,
    pub remove: bool,
    pub print_only: bool,
    pub server_name: String,
    pub cwd: Option<PathBuf>,
    pub allowed_dirs: Vec<PathBuf>,
    pub allow_url_read: bool,
    pub max_file_mb: Option<u64>,
    pub config_path: Option<PathBuf>,
}

fn build_mcp_args(
    cwd: Option<&Path>,
    allowed_dirs: &[PathBuf],
    allow_url_read: bool,
    max_file_mb: Option<u64>,
) -> Vec<String> {
    let mut args = vec![
        "mcp".to_owned(),
        "--confirm-local-os-user-access".to_owned(),
    ];
    if let Some(dir) = cwd {
        args.push("--cwd".to_owned());
        args.push(clean_display_path(dir));
    }
    for dir in allowed_dirs {
        args.push("--allow-dir".to_owned());
        args.push(clean_display_path(dir));
    }
    if let Some(mb) = max_file_mb {
        args.push("--max-file-mb".to_owned());
        args.push(mb.to_string());
    }
    if allow_url_read {
        args.push("--allow-url-read".to_owned());
    }
    args
}

fn build_json_entry(client: McpClient, command: &str, args: &[String]) -> Value {
    if client.includes_stdio_type() {
        json!({
            "type": "stdio",
            "command": command,
            "args": args,
        })
    } else {
        json!({
            "command": command,
            "args": args,
        })
    }
}

fn escape_toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn build_codex_section(server_name: &str, command: &str, args: &[String]) -> String {
    let args_toml = args
        .iter()
        .map(|a| escape_toml_string(a))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[mcp_servers.{server_name}]\ncommand = {}\nargs = [{args_toml}]\n",
        escape_toml_string(command)
    )
}

fn is_target_codex_header(line: &str, server_name: &str) -> bool {
    let trimmed = line.trim();
    let without_comment = trimmed.split('#').next().unwrap_or("").trim();
    without_comment == format!("[mcp_servers.{server_name}]")
        || without_comment == format!("[mcp_servers.\"{server_name}\"]")
        || without_comment == format!("[mcp_servers.'{server_name}']")
}

fn is_any_toml_table_header(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with('[') && !trimmed.starts_with("#")
}

/// Remove `[mcp_servers.<name>]` (and any subtables `[mcp_servers.<name>.*]`)
/// from a Codex TOML document while preserving all other sections and comments.
fn strip_codex_section(existing: &str, server_name: &str) -> (String, bool) {
    let subtable_prefix = format!("[mcp_servers.{server_name}.");
    let subtable_prefix_dq = format!("[mcp_servers.\"{server_name}\".");
    let subtable_prefix_sq = format!("[mcp_servers.'{server_name}'.");
    let mut kept = Vec::new();
    let mut skipping = false;
    let mut found = false;

    for line in existing.lines() {
        if is_any_toml_table_header(line) {
            let trimmed = line.trim();
            if is_target_codex_header(line, server_name)
                || trimmed.starts_with(&subtable_prefix)
                || trimmed.starts_with(&subtable_prefix_dq)
                || trimmed.starts_with(&subtable_prefix_sq)
            {
                skipping = true;
                found = true;
                continue;
            } else {
                skipping = false;
            }
        }
        if !skipping {
            kept.push(line);
        }
    }

    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    (out, found)
}

pub fn upsert_codex_toml(
    existing: &str,
    server_name: &str,
    command: &str,
    args: &[String],
) -> String {
    let (mut base, _) = strip_codex_section(existing, server_name);
    if !base.is_empty() && !base.ends_with("\n\n") {
        base.push('\n');
    }
    base.push_str(&build_codex_section(server_name, command, args));
    base
}

pub fn remove_codex_toml(existing: &str, server_name: &str) -> (String, bool) {
    strip_codex_section(existing, server_name)
}

pub fn upsert_json_config(
    existing: Option<&str>,
    client: McpClient,
    server_name: &str,
    command: &str,
    args: &[String],
) -> Result<String> {
    let container_key = client
        .json_container_key()
        .context("JSON helper called for non-JSON client")?;
    let mut root: Map<String, Value> = match existing {
        Some(text) if !text.trim().is_empty() => {
            let parsed: Value = serde_json::from_str(text)
                .context("existing MCP config is not valid JSON; refusing to overwrite")?;
            parsed
                .as_object()
                .cloned()
                .context("existing MCP config root must be a JSON object")?
        }
        _ => Map::new(),
    };
    let servers = root
        .entry(container_key.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers_obj = servers
        .as_object_mut()
        .with_context(|| format!("expected `{container_key}` in MCP config to be a JSON object"))?;
    servers_obj.insert(
        server_name.to_owned(),
        build_json_entry(client, command, args),
    );
    let mut serialized = serde_json::to_string_pretty(&Value::Object(root))?;
    serialized.push('\n');
    Ok(serialized)
}

pub fn remove_json_config(
    existing: &str,
    client: McpClient,
    server_name: &str,
) -> Result<(String, bool)> {
    let container_key = client
        .json_container_key()
        .context("JSON helper called for non-JSON client")?;
    if existing.trim().is_empty() {
        return Ok(("{\n}\n".to_owned(), false));
    }
    let parsed: Value = serde_json::from_str(existing)
        .context("existing MCP config is not valid JSON; refusing to modify")?;
    let mut root = parsed
        .as_object()
        .cloned()
        .context("existing MCP config root must be a JSON object")?;
    let removed = root
        .get_mut(container_key)
        .and_then(Value::as_object_mut)
        .and_then(|obj| obj.remove(server_name))
        .is_some();
    let mut serialized = serde_json::to_string_pretty(&Value::Object(root))?;
    serialized.push('\n');
    Ok((serialized, removed))
}

fn read_existing_config(path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "refusing to modify symlink or non-regular file {}",
                path.display()
            );
            ensure!(
                meta.len() <= MAX_EXISTING_CONFIG_BYTES,
                "existing config {} exceeds 4 MiB safety limit",
                path.display()
            );
            let text =
                fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
            Ok(Some(text))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("inspect {}", path.display())),
    }
}

fn write_config_with_backup(
    path: &Path,
    existing: Option<&str>,
    content: &str,
) -> Result<Option<PathBuf>> {
    let parent = path
        .parent()
        .context("target config path missing parent directory")?;
    fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let backup = if let Some(prev) = existing {
        let mut bak = path.as_os_str().to_os_string();
        bak.push(".bak");
        let bak_path = PathBuf::from(bak);
        if let Ok(meta) = fs::symlink_metadata(&bak_path) {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "refusing to overwrite symlink backup {}",
                bak_path.display()
            );
        }
        fs::write(&bak_path, prev)
            .with_context(|| format!("write backup {}", bak_path.display()))?;
        Some(bak_path)
    } else {
        None
    };

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mcp-config");
    let tmp_path = parent.join(format!("{file_name}.tmp.{}.{stamp}", std::process::id()));
    let res = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("create temp config {}", tmp_path.display()))?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)
            .with_context(|| format!("replace config {}", path.display()))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res?;
    Ok(backup)
}

pub fn apply_setup(options: &SetupOptions, exe_path: &Path, home: &Path) -> Result<String> {
    validate_server_name(&options.server_name)?;
    let command = clean_display_path(exe_path);
    let args = build_mcp_args(
        options.cwd.as_deref(),
        &options.allowed_dirs,
        options.allow_url_read,
        options.max_file_mb,
    );
    let target_path = options
        .config_path
        .clone()
        .unwrap_or_else(|| options.client.default_config_path(home));

    if options.print_only {
        if options.remove {
            return Ok(format!(
                "Client: {}\nConfig: {}\nAction: remove server entry {:?}",
                options.client.display_name(),
                target_path.display(),
                options.server_name
            ));
        }
        let snippet = if options.client == McpClient::Codex {
            build_codex_section(&options.server_name, &command, &args)
        } else {
            let key = options.client.json_container_key().unwrap();
            let entry = build_json_entry(options.client, &command, &args);
            serde_json::to_string_pretty(&json!({ key: { &options.server_name: entry } }))?
        };
        return Ok(format!(
            "Client: {}\nConfig: {}\n\n{snippet}",
            options.client.display_name(),
            target_path.display()
        ));
    }

    let existing = read_existing_config(&target_path)?;
    if options.remove {
        let Some(prev) = existing.as_deref() else {
            return Ok(format!(
                "Nothing to remove: {} does not exist.",
                target_path.display()
            ));
        };
        let (updated, removed) = if options.client == McpClient::Codex {
            remove_codex_toml(prev, &options.server_name)
        } else {
            remove_json_config(prev, options.client, &options.server_name)?
        };
        if !removed {
            return Ok(format!(
                "Server {:?} was not present in {}.",
                options.server_name,
                target_path.display()
            ));
        }
        let backup = write_config_with_backup(&target_path, Some(prev), &updated)?;
        let mut msg = format!(
            "Removed {:?} from {} ({}).",
            options.server_name,
            options.client.display_name(),
            target_path.display()
        );
        if let Some(bak) = backup {
            msg.push_str(&format!("\nBackup saved to {}.", bak.display()));
        }
        msg.push_str(&format!(
            "\nRestart {} to apply changes.",
            options.client.display_name()
        ));
        return Ok(msg);
    }

    let updated = if options.client == McpClient::Codex {
        upsert_codex_toml(
            existing.as_deref().unwrap_or(""),
            &options.server_name,
            &command,
            &args,
        )
    } else {
        upsert_json_config(
            existing.as_deref(),
            options.client,
            &options.server_name,
            &command,
            &args,
        )?
    };
    let backup = write_config_with_backup(&target_path, existing.as_deref(), &updated)?;
    let mut msg = format!(
        "Configured {:?} for {} at {}.\nCommand: {} {}",
        options.server_name,
        options.client.display_name(),
        target_path.display(),
        command,
        args.join(" ")
    );
    if let Some(bak) = backup {
        msg.push_str(&format!("\nBackup saved to {}.", bak.display()));
    }
    msg.push_str(&format!(
        "\nRestart {} to start using AI Commander.",
        options.client.display_name()
    ));
    Ok(msg)
}

pub fn run_setup_cli(args: &[String]) -> Result<()> {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{SETUP_USAGE}");
        return Ok(());
    }
    let mut client = None;
    let mut remove = false;
    let mut print_only = false;
    let mut server_name = DEFAULT_SERVER_NAME.to_owned();
    let mut cwd = None;
    let mut allowed_dirs = Vec::new();
    let mut allow_url_read = false;
    let mut max_file_mb = None;
    let mut config_path = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--client" => {
                ensure!(client.is_none(), "duplicate --client");
                let raw = it
                    .next()
                    .context("--client requires a client name (claude, claude-code, cursor, windsurf, vscode, codex)")?;
                client = Some(McpClient::parse(raw)?);
            }
            "--remove" => remove = true,
            "--print" => print_only = true,
            "--server-name" => {
                let raw = it.next().context("--server-name requires a value")?;
                validate_server_name(raw)?;
                server_name = raw.clone();
            }
            "--cwd" => {
                ensure!(cwd.is_none(), "duplicate --cwd");
                let dir = PathBuf::from(it.next().context("--cwd requires an absolute directory")?);
                ensure!(dir.is_absolute(), "--cwd must be an absolute path");
                cwd = Some(dir);
            }
            "--allow-dir" => {
                let dir = PathBuf::from(
                    it.next()
                        .context("--allow-dir requires an absolute directory")?,
                );
                ensure!(dir.is_absolute(), "--allow-dir must be an absolute path");
                allowed_dirs.push(dir);
            }
            "--max-file-mb" => {
                ensure!(max_file_mb.is_none(), "duplicate --max-file-mb");
                let raw = it
                    .next()
                    .context("--max-file-mb requires an integer between 1 and 32")?;
                let val: u64 = raw
                    .parse()
                    .context("--max-file-mb must be an integer between 1 and 32")?;
                ensure!(
                    (1..=32).contains(&val),
                    "--max-file-mb must be an integer between 1 and 32"
                );
                max_file_mb = Some(val);
            }
            "--allow-url-read" => allow_url_read = true,
            "--config" => {
                ensure!(config_path.is_none(), "duplicate --config");
                let path = PathBuf::from(it.next().context("--config requires a file path")?);
                config_path = Some(path);
            }
            other => bail!("unknown setup option {:?}\n\n{SETUP_USAGE}", other),
        }
    }
    let options = SetupOptions {
        client: client.context("missing required --client option\n\n".to_owned() + SETUP_USAGE)?,
        remove,
        print_only,
        server_name,
        cwd,
        allowed_dirs,
        allow_url_read,
        max_file_mb,
        config_path,
    };
    let exe = std::env::current_exe()
        .context("locate current executable")?
        .canonicalize()
        .context("canonicalize current executable")?;
    let home = crate::os_user_identity::actual_home(false).or_else(|_| {
        #[cfg(windows)]
        {
            std::env::var_os("USERPROFILE")
                .map(PathBuf::from)
                .context("resolve home directory")
        }
        #[cfg(not(windows))]
        {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .context("resolve home directory")
        }
    })?;
    let summary = apply_setup(&options, &exe, &home)?;
    println!("{summary}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_clients_upsert_backup_and_remove_preserve_siblings() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("aic-setup-json-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir)?;
        let cfg_path = dir.join("claude_desktop_config.json");
        fs::write(
            &cfg_path,
            r#"{
  "globalShortcut": "Ctrl+Space",
  "mcpServers": {
    "other-tool": {
      "command": "other",
      "args": ["--flag"]
    }
  }
}
"#,
        )?;
        let exe = PathBuf::from(if cfg!(windows) {
            r"\\?\C:\Program Files\AI Commander\agent.exe"
        } else {
            "/usr/local/bin/ai-commander"
        });
        let opts = SetupOptions {
            client: McpClient::ClaudeDesktop,
            remove: false,
            print_only: false,
            server_name: "ai-commander".into(),
            cwd: None,
            allowed_dirs: Vec::new(),
            allow_url_read: true,
            max_file_mb: Some(16),
            config_path: Some(cfg_path.clone()),
        };
        let msg = apply_setup(&opts, &exe, &dir)?;
        assert!(msg.contains("Configured \"ai-commander\""));
        let bak_path = PathBuf::from(format!("{}.bak", cfg_path.display()));
        assert!(bak_path.is_file());

        let parsed: Value = serde_json::from_str(&fs::read_to_string(&cfg_path)?)?;
        assert_eq!(parsed["globalShortcut"], "Ctrl+Space");
        assert_eq!(parsed["mcpServers"]["other-tool"]["command"], "other");
        let cmd = parsed["mcpServers"]["ai-commander"]["command"]
            .as_str()
            .unwrap();
        assert!(
            !cmd.starts_with(r"\\?\"),
            "verbatim prefix must be stripped: {cmd}"
        );
        assert_eq!(
            parsed["mcpServers"]["ai-commander"]["args"],
            json!([
                "mcp",
                "--confirm-local-os-user-access",
                "--max-file-mb",
                "16",
                "--allow-url-read"
            ])
        );

        // Remove leaves sibling server intact.
        let remove_opts = SetupOptions {
            remove: true,
            ..opts
        };
        let rmsg = apply_setup(&remove_opts, &exe, &dir)?;
        assert!(rmsg.contains("Removed \"ai-commander\""));
        let after: Value = serde_json::from_str(&fs::read_to_string(&cfg_path)?)?;
        assert!(after["mcpServers"].get("ai-commander").is_none());
        assert_eq!(after["mcpServers"]["other-tool"]["command"], "other");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn vscode_uses_servers_key_and_stdio_type() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("aic-setup-vscode-{}", uuid::Uuid::new_v4()));
        let cfg_path = dir.join("mcp.json");
        let exe = PathBuf::from("/opt/ai-commander/agent");
        let opts = SetupOptions {
            client: McpClient::VsCode,
            remove: false,
            print_only: false,
            server_name: "ai-commander".into(),
            cwd: None,
            allowed_dirs: vec![PathBuf::from("/workspace/repo")],
            allow_url_read: false,
            max_file_mb: None,
            config_path: Some(cfg_path.clone()),
        };
        apply_setup(&opts, &exe, &dir)?;
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&cfg_path)?)?;
        assert_eq!(parsed["servers"]["ai-commander"]["type"], "stdio");
        assert_eq!(
            parsed["servers"]["ai-commander"]["args"],
            json!([
                "mcp",
                "--confirm-local-os-user-access",
                "--allow-dir",
                "/workspace/repo"
            ])
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn codex_toml_upsert_replace_and_remove_preserve_other_sections() -> Result<()> {
        let initial = "\
model = \"o3\"

[mcp_servers.other]
command = \"other-mcp\"
args = []

[mcp_servers.ai-commander]
command = \"old-path\"
args = [\"old\"]

[features]
shell = true
";
        let updated = upsert_codex_toml(
            initial,
            "ai-commander",
            r"C:\Tools\agent.exe",
            &[
                "mcp".to_owned(),
                "--confirm-local-os-user-access".to_owned(),
            ],
        );
        assert!(updated.contains("model = \"o3\""));
        assert!(updated.contains("[mcp_servers.other]"));
        assert!(updated.contains("[features]\nshell = true"));
        assert!(!updated.contains("old-path"));
        assert!(updated.contains(r#"command = "C:\\Tools\\agent.exe""#));
        assert!(updated.contains(r#"args = ["mcp", "--confirm-local-os-user-access"]"#));

        let (removed_doc, removed) = remove_codex_toml(&updated, "ai-commander");
        assert!(removed);
        assert!(!removed_doc.contains("[mcp_servers.ai-commander]"));
        assert!(removed_doc.contains("[mcp_servers.other]"));
        assert!(removed_doc.contains("[features]\nshell = true"));
        Ok(())
    }

    #[test]
    fn rejects_corrupted_json_without_overwriting() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("aic-setup-bad-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir)?;
        let cfg_path = dir.join("broken.json");
        fs::write(&cfg_path, "{ not valid json")?;
        let opts = SetupOptions {
            client: McpClient::Cursor,
            remove: false,
            print_only: false,
            server_name: "ai-commander".into(),
            cwd: None,
            allowed_dirs: Vec::new(),
            allow_url_read: false,
            max_file_mb: None,
            config_path: Some(cfg_path.clone()),
        };
        assert!(apply_setup(&opts, Path::new("/bin/agent"), &dir).is_err());
        assert_eq!(fs::read_to_string(&cfg_path)?, "{ not valid json");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
