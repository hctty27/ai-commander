use ai_commander::agent_state::{Credential, OsUserPairRecord, Store};
use ai_commander::history::{HISTORY_TOOLS, History};
use ai_commander::{
    local_policy::{
        LocalPolicy,
        os_user::{LegacyScope, OsUserReceiptV3, OsUserSubject},
    },
    tools::Executor,
    wire::{CLOSE_DUPLICATE, CLOSE_REVOKED, CLOSE_SHUTDOWN, Job, Reply, challenge, secret},
};
use anyhow::{Context, Result, ensure};
use futures_util::{SinkExt, StreamExt};
use reqwest::Url;
use serde_json::{Value, json};
use std::{
    collections::{HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::{
        Error as WsError, Message,
        client::IntoClientRequest,
        http::HeaderValue,
        protocol::{WebSocketConfig, frame::CloseFrame},
    },
};
const USAGE: &str = "Usage: agent BASE_URL AUTHORIZED_ROOT DEVICE_NAME [--state-dir PRIVATE_DIR] [--allow-write] [--allow-remote-https] [--allow-command EXACT_COMMAND]... [--review-command EXACT_COMMAND]... [--allow-root-read ABS_DIR | --allow-root-write ABS_DIR]...
Defaults to read-only and no commands; state must be outside all authorized roots.
Direct-run additional roots require private state and are not persisted. Explicit install options persist scope in the protected launch configuration.\n  agent logout BASE_URL AUTHORIZED_ROOT --state-dir PRIVATE_DIR [--allow-remote-https]";
#[derive(Debug, Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchRoot {
    path: PathBuf,
    writable: bool,
}

fn canonical_launch_roots(roots: Vec<(PathBuf, bool)>) -> Result<Vec<LaunchRoot>> {
    roots
        .into_iter()
        .map(|(path, writable)| {
            let path = path.canonicalize()?;
            ensure!(
                path.is_dir() && path.parent().is_some(),
                "additional root must be an existing non-filesystem-root directory"
            );
            Ok(LaunchRoot { path, writable })
        })
        .collect()
}

// A v3 receipt is a local consent record, not a runtime grant. Presence of
// an explicit null is refused rather than silently changing legacy schemas.
fn deserialize_os_user_receipt<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<OsUserReceiptV3>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    <OsUserReceiptV3 as serde::Deserialize>::deserialize(deserializer).map(Some)
}

fn actual_os_user_subject() -> Result<OsUserSubject> {
    require_unprivileged("OS-user consent requires an ordinary local account")?;
    #[cfg(unix)]
    {
        OsUserSubject::linux_uid(unsafe { libc::geteuid() })
    }
    #[cfg(windows)]
    {
        ai_commander::agent_state::current_os_user_subject()
    }
}

fn create_os_user_receipt(cwd: &Path, relay: &str) -> Result<OsUserReceiptV3> {
    OsUserReceiptV3::from_confirmed_local_install(
        &actual_os_user_subject()?,
        cwd,
        &Url::parse(relay)?.origin().ascii_serialization(),
    )
}

#[cfg(target_os = "linux")]
fn create_linux_root_receipt(cwd: &Path, relay: &str) -> Result<OsUserReceiptV3> {
    OsUserReceiptV3::from_confirmed_linux_root_install(
        cwd,
        &Url::parse(relay)?.origin().ascii_serialization(),
    )
}

fn validate_dormant_os_user_receipt(
    version: u32,
    receipt: &OsUserReceiptV3,
    cwd: &Path,
    relay: &str,
    legacy: LegacyScope,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    let subject = if receipt.is_linux_root() {
        OsUserSubject::linux_root_current()?
    } else {
        actual_os_user_subject()?
    };
    #[cfg(not(target_os = "linux"))]
    let subject = actual_os_user_subject()?;
    receipt.validate_launch(
        version,
        &subject,
        cwd,
        &Url::parse(relay)?.origin().ascii_serialization(),
        legacy,
    )
}

fn require_restricted_launch(version: u32, receipt: Option<&OsUserReceiptV3>) -> Result<()> {
    ensure!(
        !matches!(version, 3 | 4) && receipt.is_none(),
        "OS-user launch is dormant: verified trusted relay grant is required"
    );
    Ok(())
}

fn launch_version(roots: &[LaunchRoot]) -> u32 {
    if roots.is_empty() { 1 } else { 2 }
}

fn validate_launch_version(version: u32, roots: &[LaunchRoot]) -> Result<()> {
    ensure!(
        version == launch_version(roots) && roots.len() <= 31,
        "unsupported launch configuration version"
    );
    for root in roots {
        ensure!(
            root.path.is_absolute() && root.path.parent().is_some(),
            "invalid stored additional root"
        );
    }
    Ok(())
}

fn launch_root_flags(roots: &[LaunchRoot], flags: &mut Vec<String>) -> Result<()> {
    for root in roots {
        let path = root
            .path
            .to_str()
            .context("additional root requires UTF-8 path")?;
        ensure!(
            !path.chars().any(char::is_control),
            "control characters in additional root path"
        );
        flags.push(
            if root.writable {
                "--allow-root-write"
            } else {
                "--allow-root-read"
            }
            .into(),
        );
        flags.push(path.into());
    }
    Ok(())
}

// Before creating a new prefix, reject obvious invalid/overlapping selections
// without touching it. The later locked native capability check is authoritative.
fn validate_intended_launch_scope(
    prefix: &Path,
    primary: &Path,
    roots: &[LaunchRoot],
) -> Result<()> {
    if roots.is_empty() {
        return Ok(());
    }
    let intended = if prefix.exists() {
        prefix.canonicalize()?
    } else {
        prefix
            .parent()
            .context("installation prefix requires a parent")?
            .canonicalize()?
            .join(
                prefix
                    .file_name()
                    .context("installation prefix requires a name")?,
            )
    };
    fn contains(a: &Path, b: &Path) -> bool {
        #[cfg(windows)]
        {
            let mut components = b.components();
            a.components().all(|part| {
                components.next().is_some_and(|next| {
                    part.as_os_str().to_string_lossy().to_lowercase()
                        == next.as_os_str().to_string_lossy().to_lowercase()
                })
            })
        }
        #[cfg(not(windows))]
        b.starts_with(a)
    }
    fn overlap(a: &Path, b: &Path) -> bool {
        contains(a, b) || contains(b, a)
    }
    let mut selected = vec![primary.canonicalize()?];
    ensure!(
        selected[0].parent().is_some(),
        "filesystem root cannot be part of additional-root policy"
    );
    ensure!(
        !overlap(&selected[0], &intended),
        "installation directory and authorized root must not overlap"
    );
    for root in roots {
        ensure!(
            root.path.canonicalize()? == root.path && root.path.is_dir(),
            "stored additional root path changed"
        );
        ensure!(
            !overlap(&root.path, &intended) && !selected.iter().any(|p| overlap(p, &root.path)),
            "additional root overlaps installation or another authorized directory"
        );
        selected.push(root.path.clone());
    }
    Ok(())
}

fn validate_installed_scope(
    prefix: &Path,
    primary: &Path,
    writable: bool,
    roots: &[LaunchRoot],
    commands: &[String],
    review_commands: &[String],
    store: &Store,
) -> Result<()> {
    if roots.is_empty() {
        return Ok(());
    }
    let mut selected = vec![(primary.to_owned(), writable)];
    for root in roots {
        ensure!(
            root.path.canonicalize()? == root.path,
            "stored additional root path changed"
        );
        selected.push((root.path.clone(), root.writable));
    }
    let policy = LocalPolicy::selected(
        selected.clone(),
        commands.to_vec(),
        review_commands.to_vec(),
        &[prefix.to_owned()],
    )?;
    ensure!(
        policy
            .roots()
            .iter()
            .zip(&selected)
            .all(|(grant, (path, _))| grant.path() == path),
        "stored authorized root path changed"
    );
    Executor::validate_installed_local_policy(&policy, store, prefix)
}

#[derive(Debug, Default)]
struct LocalOptions {
    state: Option<PathBuf>,
    allow_write: bool,
    allow_remote_https: bool,
    commands: Vec<String>,
    review_commands: Vec<String>,
    additional_roots: Vec<(PathBuf, bool)>,
    os_user_access: bool,
    confirm_os_user_access: bool,
    linux_root_access: bool,
    confirm_linux_root_access: bool,
}
impl LocalOptions {
    fn parse(args: &[String]) -> Result<Self> {
        let mut options = Self::default();
        let mut args = args.iter();
        while let Some(flag) = args.next() {
            match flag.as_str() {
                "--access-mode" => {
                    ensure!(
                        !options.os_user_access && !options.linux_root_access,
                        "duplicate --access-mode"
                    );
                    match args.next().map(String::as_str) {
                        Some("os-user") => options.os_user_access = true,
                        #[cfg(target_os = "linux")]
                        Some("linux-root") => options.linux_root_access = true,
                        _ => anyhow::bail!("unsupported exact --access-mode"),
                    }
                }
                "--confirm-os-user-access" => {
                    ensure!(
                        !options.confirm_os_user_access,
                        "duplicate --confirm-os-user-access"
                    );
                    options.confirm_os_user_access = true;
                }
                #[cfg(target_os = "linux")]
                "--confirm-linux-root-access" => {
                    ensure!(
                        !options.confirm_linux_root_access,
                        "duplicate --confirm-linux-root-access"
                    );
                    options.confirm_linux_root_access = true;
                }
                "--allow-write" => {
                    ensure!(!options.allow_write, "duplicate --allow-write");
                    options.allow_write = true;
                }
                "--allow-remote-https" => {
                    ensure!(
                        !options.allow_remote_https,
                        "duplicate --allow-remote-https"
                    );
                    options.allow_remote_https = true;
                }
                "--allow-command" | "--review-command" => {
                    let value = args
                        .next()
                        .with_context(|| format!("{flag} requires an exact command"))?;
                    ensure!(
                        !value.is_empty() && value.len() <= 8192 && !value.contains('\0'),
                        "invalid exact command"
                    );
                    ensure!(
                        options.commands.len() + options.review_commands.len() < 128,
                        "at most 128 locally approved commands"
                    );
                    if flag == "--review-command" {
                        ensure!(
                            !options.review_commands.contains(value),
                            "duplicate --review-command"
                        );
                        options.review_commands.push(value.to_owned());
                    } else {
                        options.commands.push(value.to_owned());
                    }
                }
                "--allow-root-read" | "--allow-root-write" => {
                    let value = args
                        .next()
                        .context("additional root requires an absolute directory")?;
                    let path = PathBuf::from(value);
                    ensure!(
                        path.is_absolute() && options.additional_roots.len() < 31,
                        "additional roots require absolute directories; at most 32 roots"
                    );
                    options
                        .additional_roots
                        .push((path, flag == "--allow-root-write"));
                }
                "--state-dir" => {
                    ensure!(options.state.is_none(), "duplicate --state-dir");
                    let v = args.next().context("--state-dir requires a path")?;
                    ensure!(
                        !v.is_empty() && !v.starts_with("--"),
                        "invalid private state directory"
                    );
                    options.state = Some(PathBuf::from(v));
                }
                _ => anyhow::bail!("unknown option {flag}"),
            }
        }
        ensure!(
            options
                .review_commands
                .iter()
                .all(|c| !options.commands.contains(c)),
            "the same exact command cannot be both direct and review-only"
        );
        ensure!(
            options.os_user_access == options.confirm_os_user_access,
            "--access-mode os-user and --confirm-os-user-access must be supplied together"
        );
        ensure!(
            options.linux_root_access == options.confirm_linux_root_access,
            "--access-mode linux-root and --confirm-linux-root-access must be supplied together"
        );
        if options.os_user_access || options.linux_root_access {
            ensure!(
                !options.allow_write
                    && options.commands.is_empty()
                    && options.review_commands.is_empty()
                    && options.additional_roots.is_empty(),
                "OS-user access must not be combined with existing root or command grants"
            );
        }
        Ok(options)
    }

    // Parsing the explicit local consent request must never activate or
    // persist it before the canonical receipt and trusted-client binding
    // are independently integrated. All existing launches remain restricted.
    fn require_restricted(&self) -> Result<()> {
        ensure!(
            !self.os_user_access && !self.linux_root_access,
            "OS-user access is not enabled: verified local receipt and trusted relay grant are required"
        );
        Ok(())
    }
}
#[path = "agent/platform.rs"]
mod agent_platform;
#[cfg(unix)]
#[path = "agent/install.rs"]
mod install;
#[cfg(windows)]
#[path = "agent/install_windows.rs"]
mod install_windows;
use agent_platform::{LocalStop, require_unprivileged};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OsUserOperation {
    Pair,
    PairStatus,
    WebUpdates(bool),
    WebUpdateStatus,
    OwnerSharing(bool),
    LogoutPair,
    RepairPair,
    #[cfg(windows)]
    RepairPairStdin,
    Verify,
    Runtime,
    Resume,
    #[cfg(windows)]
    ResumeStdin,
    Probe,
}
#[cfg(any(target_os = "linux", windows))]
impl OsUserOperation {
    fn runtime_mode(self) -> Option<ai_commander::full_runtime_client::RuntimeMode> {
        use ai_commander::full_runtime_client::RuntimeMode;
        match self {
            Self::Runtime => Some(RuntimeMode::Once),
            Self::Resume => Some(RuntimeMode::Resume),
            #[cfg(windows)]
            Self::ResumeStdin => Some(RuntimeMode::ResumeStdin),
            Self::Probe => Some(RuntimeMode::Probe),
            _ => None,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RemoteMode {
    Foreground,
    ResumeOnly,
    Logout,
}
fn remote_mode(flag: &str) -> Result<RemoteMode> {
    match flag {
        "--resume-only" => Ok(RemoteMode::ResumeOnly),
        "--logout" => Ok(RemoteMode::Logout),
        _ => anyhow::bail!("expected remote [--resume-only | --logout] [--prefix ABS]"),
    }
}
fn installed_remote_args(args: &[String]) -> Result<(Vec<String>, RemoteMode)> {
    match args {
        [] => Ok((vec![], RemoteMode::Foreground)),
        [flag] => Ok((vec![], remote_mode(flag)?)),
        [pflag, prefix] if pflag == "--prefix" => {
            Ok((vec![pflag.clone(), prefix.clone()], RemoteMode::Foreground))
        }
        [flag, pflag, prefix] if pflag == "--prefix" => {
            Ok((vec![pflag.clone(), prefix.clone()], remote_mode(flag)?))
        }
        [pflag, prefix, flag] if pflag == "--prefix" => {
            Ok((vec![pflag.clone(), prefix.clone()], remote_mode(flag)?))
        }
        _ => anyhow::bail!("expected remote [--resume-only | --logout] [--prefix ABS]"),
    }
}
const LOCAL_MCP_USAGE: &str = "Local stdio MCP (no cloud account or pairing):\n  agent mcp --confirm-local-os-user-access [--cwd ABS] [--allow-dir ABS]... [--max-file-mb 1..=32] [--allow-url-read]\n  agent mcp --confirm-local-linux-root-access [--cwd ABS] [--allow-dir ABS]... [--max-file-mb 1..=32] [--allow-url-read] (actual Linux root only; machine-wide OS privileges)\n  agent setup --client <claude|claude-code|cursor|windsurf|vscode|codex> [--remove] [--print] [--cwd ABS] [--allow-dir ABS]... [--max-file-mb 1..=32] [--allow-url-read]\nThe explicit flag authorizes the current local OS account for this subprocess. No privilege elevation, user switching or cloud credentials. Stdout is reserved for MCP JSON-RPC.";

#[cfg(any(target_os = "linux", windows))]
fn run_local_mcp_cli(args: &[String]) -> Result<()> {
    use ai_commander::local_mcp_runtime::{
        LocalAccessMode, LocalMcpOptions, run_local_mcp_with_options,
    };
    let mut mode = None;
    let mut cwd = None;
    let mut allowed_dirs = Vec::new();
    let mut allow_url_read = false;
    let mut max_file_mb = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--confirm-local-os-user-access" | "--confirm-local-linux-root-access" => {
                ensure!(
                    mode.is_none(),
                    "exactly one explicit local MCP consent flag required"
                );
                if arg == "--confirm-local-linux-root-access" {
                    ensure!(
                        cfg!(target_os = "linux"),
                        "Linux-root local MCP mode is unsupported on this platform"
                    );
                    mode = Some(LocalAccessMode::LinuxRoot);
                } else {
                    mode = Some(LocalAccessMode::OrdinaryAccount);
                }
            }
            "--cwd" => {
                ensure!(cwd.is_none(), "duplicate --cwd");
                let path =
                    PathBuf::from(it.next().context("--cwd requires an absolute directory")?);
                ensure!(path.is_absolute(), "local MCP cwd must be absolute");
                cwd = Some(path);
            }
            "--allow-dir" => {
                let path = PathBuf::from(
                    it.next()
                        .context("--allow-dir requires an absolute directory")?,
                );
                ensure!(path.is_absolute(), "local MCP --allow-dir must be absolute");
                allowed_dirs.push(path);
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
            "--allow-url-read" => {
                ensure!(!allow_url_read, "duplicate --allow-url-read");
                allow_url_read = true;
            }
            _ => anyhow::bail!("unknown local MCP option; {LOCAL_MCP_USAGE}"),
        }
    }
    run_local_mcp_with_options(LocalMcpOptions {
        mode: mode.context(LOCAL_MCP_USAGE)?,
        cwd,
        allowed_dirs,
        allow_url_read,
        max_file_mb,
    })
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some(mode) if mode == ai_commander::pdf_worker::MODE => {
            ensure!(args.len() == 2, "invalid internal worker arguments");
            ai_commander::pdf_worker::entry()
        }
        Some("version" | "--version") => {
            ensure!(args.len() == 2, "usage: ai-commander version");
            if let Some(version) = option_env!("AIC_RELEASE_VERSION")
                .filter(|version| ai_commander::wire::valid_release_version(version))
            {
                println!("AI Commander {version}");
            } else {
                println!(
                    "AI Commander v{} (development build)",
                    env!("CARGO_PKG_VERSION")
                );
            }
            Ok(())
        }
        Some("--help") => {
            #[cfg(unix)]
            println!(
                "{USAGE}\n\n{}\n\n{LOCAL_MCP_USAGE}\n\nInstalled Linux commands: ai-commander version | ai-commander update",
                install::HELP
            );
            #[cfg(windows)]
            println!(
                "{USAGE}\n\nWindows x64 foreground device mode: use direct run and logout with an explicit absolute private local NTFS state directory.\n\n{}\n\n{LOCAL_MCP_USAGE}",
                install_windows::HELP
            );
            Ok(())
        }
        #[cfg(any(target_os = "linux", windows))]
        Some("mcp") => run_local_mcp_cli(&args[2..]),
        #[cfg(any(target_os = "linux", windows))]
        Some("setup") => ai_commander::local_mcp_setup::run_setup_cli(&args[2..]),
        #[cfg(not(any(target_os = "linux", windows)))]
        Some("setup") => anyhow::bail!("local MCP setup unsupported on this platform"),
        #[cfg(target_os = "linux")]
        Some("update") => ai_commander::linux_update::run_installed_update(&args[2..]),
        #[cfg(not(target_os = "linux"))]
        Some("update") => anyhow::bail!("use the supported platform installer to update"),
        #[cfg(not(any(target_os = "linux", windows)))]
        Some("mcp") => anyhow::bail!("local MCP unsupported on this platform"),
        #[cfg(unix)]
        Some("install") => install::install(&args[2..]),
        #[cfg(windows)]
        Some("install") => install_windows::install(&args[2..]),
        #[cfg(unix)]
        Some("upgrade") => install::upgrade(&args[2..]),
        #[cfg(windows)]
        Some("upgrade") => install_windows::upgrade(&args[2..]),
        #[cfg(any(target_os = "linux", windows))]
        Some("apply-update") => ai_commander::auto_update::apply_update_cli(&args[2..]),
        #[cfg(windows)]
        Some("upgrade-tray") => install_windows::upgrade_tray(&args[2..]),
        #[cfg(windows)]
        Some("--set-installer-locale") => install_windows::set_installer_locale(&args[2..]),
        Some("remote") => {
            if let Some(operation) = match args.get(2).map(String::as_str) {
                Some("--allow-web-updates") => Some(OsUserOperation::WebUpdates(true)),
                Some("--disable-web-updates") => Some(OsUserOperation::WebUpdates(false)),
                Some("--web-update-status") => Some(OsUserOperation::WebUpdateStatus),
                Some("--enable-owner-sharing") => Some(OsUserOperation::OwnerSharing(true)),
                Some("--disable-owner-sharing") => Some(OsUserOperation::OwnerSharing(false)),
                Some("--pair-os-user") => Some(OsUserOperation::Pair),
                Some("--status-os-user-pair") => Some(OsUserOperation::PairStatus),
                Some("--logout-os-user") => Some(OsUserOperation::LogoutPair),
                Some("--repair-os-user-pair") => Some(OsUserOperation::RepairPair),
                Some("--verify-os-user") => Some(OsUserOperation::Verify),
                Some("--run-os-user") => Some(OsUserOperation::Runtime),
                Some("--resume-os-user") => Some(OsUserOperation::Resume),
                Some("--probe-os-user-ready") => Some(OsUserOperation::Probe),
                _ => None,
            } {
                let message = match operation {
                    OsUserOperation::Pair => "expected remote --pair-os-user --prefix ABS",
                    OsUserOperation::WebUpdates(true) => {
                        "expected remote --allow-web-updates --prefix ABS"
                    }
                    OsUserOperation::WebUpdates(false) => {
                        "expected remote --disable-web-updates --prefix ABS"
                    }
                    OsUserOperation::WebUpdateStatus => {
                        "expected remote --web-update-status --prefix ABS"
                    }
                    OsUserOperation::OwnerSharing(true) => {
                        "expected remote --enable-owner-sharing --confirm-owner-managed-sharing --prefix ABS"
                    }
                    OsUserOperation::OwnerSharing(false) => {
                        "expected remote --disable-owner-sharing --prefix ABS"
                    }
                    OsUserOperation::PairStatus => {
                        "expected remote --status-os-user-pair --prefix ABS"
                    }
                    OsUserOperation::LogoutPair => "expected remote --logout-os-user --prefix ABS",
                    OsUserOperation::RepairPair => {
                        "expected remote --repair-os-user-pair --prefix ABS"
                    }
                    #[cfg(windows)]
                    OsUserOperation::RepairPairStdin => unreachable!(),
                    OsUserOperation::Verify => "expected remote --verify-os-user --prefix ABS",
                    OsUserOperation::Runtime => "expected remote --run-os-user --prefix ABS",
                    OsUserOperation::Resume => "expected remote --resume-os-user --prefix ABS",
                    #[cfg(windows)]
                    OsUserOperation::ResumeStdin => unreachable!(),
                    OsUserOperation::Probe => "expected remote --probe-os-user-ready --prefix ABS",
                };
                #[cfg(windows)]
                let (operation, tail) = if matches!(
                    operation,
                    OsUserOperation::Resume | OsUserOperation::RepairPair
                ) && args.len() == 6
                    && args[5] == "--stop-on-stdin"
                {
                    let op = if operation == OsUserOperation::Resume {
                        OsUserOperation::ResumeStdin
                    } else {
                        OsUserOperation::RepairPairStdin
                    };
                    (op, &args[3..5])
                } else {
                    (operation, &args[3..])
                };
                #[cfg(not(windows))]
                let tail = &args[3..];
                let tail = if operation == OsUserOperation::OwnerSharing(true) {
                    let [confirm, tail @ ..] = tail else {
                        anyhow::bail!("{message}")
                    };
                    ensure!(confirm == "--confirm-owner-managed-sharing", "{message}");
                    tail
                } else {
                    tail
                };
                let [flag, prefix] = tail else {
                    anyhow::bail!("{message}");
                };
                ensure!(
                    flag == "--prefix" && Path::new(prefix).is_absolute(),
                    "{message}"
                );
                #[cfg(target_os = "linux")]
                return install::dormant_pair_operation(Path::new(prefix), operation);
                #[cfg(windows)]
                return install_windows::dormant_pair_operation(Path::new(prefix), operation);
                #[cfg(not(any(target_os = "linux", windows)))]
                anyhow::bail!("OS-user native runtime unsupported on this platform");
            }
            let (local, mode) = installed_remote_args(&args[2..])?;
            if mode == RemoteMode::Logout {
                #[cfg(unix)]
                let r = install::remote(&local, true)?;
                #[cfg(windows)]
                let r = install_windows::remote(&local, true)?;
                let options = LocalOptions::parse(&r.args[4..])?;
                options.require_restricted()?;
                let base = validate_relay(&r.args[1], options.allow_remote_https)?;
                #[cfg(unix)]
                {
                    confirmed_logout(base, r.store)
                }
                #[cfg(windows)]
                {
                    let result = confirmed_logout(base, r.store.clone());
                    drop(r);
                    result
                }
            } else {
                #[cfg(unix)]
                {
                    let r = install::remote(&local, false)?;
                    run(r.args, Some(r.store), mode == RemoteMode::ResumeOnly)
                }
                #[cfg(windows)]
                {
                    let r = install_windows::remote(&local, false)?;
                    let result = run(
                        r.args.clone(),
                        Some(r.store.clone()),
                        mode == RemoteMode::ResumeOnly,
                    );
                    drop(r);
                    result
                }
            }
        }
        Some("logout") => {
            require_unprivileged("logout as the dedicated non-root device user")?;
            let options = LocalOptions::parse(args.get(4..).context(USAGE)?)?;
            options.require_restricted()?;
            ensure!(
                !options.allow_write
                    && options.commands.is_empty()
                    && options.review_commands.is_empty()
                    && options.additional_roots.is_empty(),
                "logout accepts only state path and remote HTTPS opt-in"
            );
            let base = validate_relay(
                args.get(2).context("missing exact relay origin")?,
                options.allow_remote_https,
            )?;
            let root = Path::new(args.get(3).context("missing authorized root")?);
            let state = options
                .state
                .context("logout requires existing --state-dir")?;
            ensure!(
                std::fs::symlink_metadata(&state)?.is_dir(),
                "logout requires existing private device state"
            );
            let store = Arc::new(Store::open_for_root(&state, root)?);
            confirmed_logout(base, store)
        }
        #[cfg(unix)]
        Some("service") => install::service(&args[2..]),
        #[cfg(unix)]
        Some("uninstall") => install::uninstall(&args[2..]),
        #[cfg(windows)]
        Some("uninstall") => install_windows::uninstall(&args[2..]),
        #[cfg(windows)]
        Some("service") => install_windows::service(&args[2..]),
        _ => run(args, None, false),
    }
}
fn validate_relay(raw: &str, allow_remote_https: bool) -> Result<Url> {
    let base = Url::parse(raw)?;
    ensure!(
        matches!(base.scheme(), "http" | "https")
            && base.username().is_empty()
            && base.password().is_none()
            && base.query().is_none()
            && base.fragment().is_none()
            && base.path() == "/",
        "relay must be an HTTP(S) origin without credentials, path, query or fragment"
    );
    ensure!(
        raw == base.as_str() || raw == base.as_str().trim_end_matches('/'),
        "relay requires an exact canonical HTTP(S) origin"
    );
    if !matches!(base.host_str(), Some("127.0.0.1" | "[::1]")) {
        ensure!(
            allow_remote_https && base.scheme() == "https",
            "non-loopback relay requires explicit --allow-remote-https and HTTPS"
        );
        let host = base.host_str().context("missing relay hostname")?;
        ensure!(
            host.len() <= 253
                && host.parse::<std::net::IpAddr>().is_err()
                && host.split('.').all(|label| !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')),
            "remote relay requires a canonical DNS hostname"
        );
    }
    ensure!(
        base.scheme() == "https" || !ai_commander::tls_client::explicit_ca(),
        "explicit TLS CA requires HTTPS; no plaintext fallback"
    );
    Ok(base)
}
// Explicit local owner pairing only. Never construct an Executor or WSS
// connection here; the returned record remains dormant until a separately
// verified relay handshake and execution policy are available.
#[tokio::main]
async fn perform_os_user_pair(
    base: Url,
    name: &str,
    receipt: &OsUserReceiptV3,
) -> Result<OsUserPairRecord> {
    perform_os_user_pair_async(base, name, receipt).await
}

#[cfg(windows)]
#[tokio::main]
async fn perform_os_user_pair_stdin(
    base: Url,
    name: &str,
    receipt: &OsUserReceiptV3,
) -> Result<OsUserPairRecord> {
    let mut stop = LocalStop::stdin_pipe()?;
    tokio::select! {
        biased;
        _ = stop.wait() => anyhow::bail!("Local OS-user pairing cancelled; existing local pairing retained."),
        result = perform_os_user_pair_async(base, name, receipt) => result,
    }
}

async fn perform_os_user_pair_async(
    base: Url,
    name: &str,
    receipt: &OsUserReceiptV3,
) -> Result<OsUserPairRecord> {
    use ai_commander::wire::{
        FullPairPollRequest, FullPairPollResponse, FullPairStartRequest, FullPairStartResponse,
        PairPendingError,
    };
    use reqwest::StatusCode;
    use tokio::time::{Instant, timeout_at};

    async fn bounded_response(mut response: reqwest::Response) -> Result<Vec<u8>> {
        const LIMIT: usize = 8192;
        ensure!(
            response.content_length().is_none_or(|n| n <= LIMIT as u64),
            "full-account pairing response exceeds size bound"
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                chunk.len() <= LIMIT - bytes.len(),
                "full-account pairing response exceeds size bound"
            );
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    ensure!(
        base.origin().ascii_serialization() == receipt.relay_origin(),
        "local OS-user relay origin changed"
    );
    let http = ai_commander::tls_client::http_builder(
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5)),
    )?
    .build()?;
    let verifier = secret();
    let code_challenge = challenge(&verifier);
    let mode = receipt.wire_access_mode();
    let response = http
        .post(base.join("/device/start")?)
        .json(&FullPairStartRequest {
            name,
            code_challenge: &code_challenge,
            requested_access: mode,
        })
        .send()
        .await?;
    ensure!(
        response.status() == StatusCode::OK,
        "full-account pairing start refused (HTTP {})",
        response.status()
    );
    let start: FullPairStartResponse = serde_json::from_slice(&bounded_response(response).await?)
        .map_err(|_| {
        anyhow::anyhow!("relay did not return the exact full-account start response")
    })?;
    ensure!(
        start.valid_for(mode),
        "invalid full-account pairing start response"
    );
    println!("Pairing code: {}", start.user_code);
    println!(
        "Approve the requested full-account mode and trusted client in the relay owner session. This device remains inactive."
    );
    let deadline = Instant::now() + Duration::from_secs(start.expires_in);
    loop {
        ensure!(Instant::now() < deadline, "full-account pairing expired");
        timeout_at(
            deadline,
            tokio::time::sleep(Duration::from_secs(start.interval)),
        )
        .await
        .context("full-account pairing expired")?;
        let (status, bytes) = timeout_at(deadline, async {
            let response = http
                .post(base.join("/device/poll")?)
                .json(&FullPairPollRequest {
                    device_code: &start.device_code,
                    code_verifier: &verifier,
                    requested_access: mode,
                })
                .send()
                .await?;
            let status = response.status();
            // Never print or parse arbitrary remote error bodies.
            let bytes = if matches!(status, StatusCode::OK | StatusCode::CONFLICT) {
                bounded_response(response).await?
            } else {
                Vec::new()
            };
            Ok::<_, anyhow::Error>((status, bytes))
        })
        .await
        .context("full-account pairing expired")??;
        if status == StatusCode::CONFLICT {
            let pending: PairPendingError = serde_json::from_slice(&bytes)
                .map_err(|_| anyhow::anyhow!("invalid full-account pairing pending response"))?;
            ensure!(
                pending.error == "authorization_pending",
                "full-account pairing conflict refused"
            );
            continue;
        }
        ensure!(
            status == StatusCode::OK,
            "full-account pairing poll refused (HTTP {status})"
        );
        let approved: FullPairPollResponse = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("relay did not return the exact full-account grant"))?;
        return OsUserPairRecord::from_approved_poll(receipt, approved);
    }
}

// One-shot negotiation proof only. Never enter the legacy ready loop or
// construct a Store/Executor/History, even after the relay verifies the grant.
#[tokio::main]
async fn verify_os_user_pair(
    base: Url,
    receipt: &OsUserReceiptV3,
    paired: &OsUserPairRecord,
) -> Result<()> {
    use ai_commander::wire::{
        FULL_GRANT_HANDSHAKE_HEADER, FULL_GRANT_HANDSHAKE_VERSION, FULL_GRANT_MAX_FRAME,
        FULL_GRANT_TIMEOUT_SECS, FullGrantFrame, FullGrantStatus,
    };
    paired.validate_local_binding(receipt)?;
    ensure!(
        base.origin().ascii_serialization() == receipt.relay_origin(),
        "local OS-user relay origin changed"
    );
    let mut u = base.join("/agent")?;
    u.set_scheme(if base.scheme() == "https" {
        "wss"
    } else {
        "ws"
    })
    .map_err(|_| anyhow::anyhow!("invalid scheme"))?;
    let mut request = u.as_str().into_client_request()?;
    let mut auth = HeaderValue::from_str(&format!("Bearer {}", paired.device_token()))?;
    auth.set_sensitive(true);
    request.headers_mut().insert("authorization", auth);
    request.headers_mut().insert(
        FULL_GRANT_HANDSHAKE_HEADER,
        HeaderValue::from_static(FULL_GRANT_HANDSHAKE_VERSION),
    );
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(FULL_GRANT_MAX_FRAME))
        .max_frame_size(Some(FULL_GRANT_MAX_FRAME));
    let connector = ai_commander::tls_client::websocket_connector()?;
    let (mut socket, _) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        connect_async_tls_with_config(request, Some(ws_config), false, connector),
    )
    .await
    .context("dormant grant connection timed out")?
    .map_err(|_| anyhow::anyhow!("dormant grant connection refused"))?;
    let device_id = paired.device_id();
    let access_grant = paired.access_grant().clone();
    let client_nonce = secret();
    tokio::time::timeout(Duration::from_secs(FULL_GRANT_TIMEOUT_SECS), async {
        let hello = FullGrantFrame::Hello {
            device_id,
            access_grant: access_grant.clone(),
            client_nonce: client_nonce.clone(),
        };
        socket
            .send(Message::Text(serde_json::to_string(&hello)?.into()))
            .await
            .map_err(|_| anyhow::anyhow!("dormant hello failed"))?;
        let challenge = match socket.next().await {
            Some(Ok(Message::Text(t))) => serde_json::from_str::<FullGrantFrame>(&t)
                .map_err(|_| anyhow::anyhow!("invalid dormant challenge"))?,
            _ => anyhow::bail!("missing dormant challenge"),
        };
        ensure!(challenge.valid(), "invalid dormant challenge fields");
        let FullGrantFrame::Challenge {
            device_id: actual_device,
            access_grant: actual_grant,
            client_nonce: actual_nonce,
            server_nonce,
        } = challenge
        else {
            anyhow::bail!("expected dormant challenge")
        };
        ensure!(
            actual_device == device_id
                && actual_grant == access_grant
                && actual_nonce == client_nonce,
            "dormant challenge did not match the local grant"
        );
        let confirm = FullGrantFrame::Confirm {
            device_id,
            access_grant: access_grant.clone(),
            client_nonce: client_nonce.clone(),
            server_nonce: server_nonce.clone(),
        };
        socket
            .send(Message::Text(serde_json::to_string(&confirm)?.into()))
            .await
            .map_err(|_| anyhow::anyhow!("dormant confirmation failed"))?;
        let verified = match socket.next().await {
            Some(Ok(Message::Text(t))) => serde_json::from_str::<FullGrantFrame>(&t)
                .map_err(|_| anyhow::anyhow!("invalid dormant verification"))?,
            _ => anyhow::bail!("missing dormant verification"),
        };
        ensure!(
            verified.valid()
                && verified
                    == (FullGrantFrame::Verified {
                        device_id,
                        access_grant,
                        client_nonce,
                        server_nonce,
                        status: FullGrantStatus::PendingActivation,
                    }),
            "dormant verification did not match the local grant"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("dormant grant negotiation timed out")??;
    // Drop the one-shot connection; no legacy frame is ever consumed.
    Ok(())
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::main]
async fn run_os_user_runtime(
    base: Url,
    local: ai_commander::full_runtime_client::ValidatedOsUserLaunch,
    paired: &OsUserPairRecord,
    recheck: impl FnMut() -> Result<()>,
    mode: ai_commander::full_runtime_client::RuntimeMode,
) -> Result<()> {
    ai_commander::full_runtime_client::run(base, local, paired, recheck, mode).await
}

// Exact local pairing status is informational. Unknown or unauthenticated
// responses never imply revocation and never authorize local mutation.
fn print_os_user_pair_status(revoked: Option<bool>) {
    let state = match revoked {
        None => "unpaired",
        Some(true) => "revoked",
        Some(false) => "paired",
    };
    println!("Verified OS-user pairing status: {state}.");
}

async fn bounded_device_pair_response(mut response: reqwest::Response) -> Result<Vec<u8>> {
    const LIMIT: usize = 4096;
    ensure!(
        response.status() == reqwest::StatusCode::OK
            && response.content_length().is_none_or(|n| n <= LIMIT as u64),
        "OS-user pairing status or revocation was not authenticated; local pairing retained"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("OS-user pairing response interrupted")?
    {
        ensure!(
            chunk.len() <= LIMIT - bytes.len(),
            "OS-user pairing response exceeds bound"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Current installed/locked local pairing only. The browser owner is
/// authenticated by the relay using the durable device credential; caller
/// supplies no owner ID or policy. Native consent remains independent.
#[tokio::main]
async fn query_sharing_policy_owner(
    base: Url,
    paired: &OsUserPairRecord,
    receipt: &OsUserReceiptV3,
) -> Result<ai_commander::wire::SharingPolicyOwnerResponse> {
    use ai_commander::wire::{SharingPolicyOwnerRequest, SharingPolicyOwnerResponse};
    ensure!(
        base.scheme() == "https" && base.origin().ascii_serialization() == receipt.relay_origin(),
        "standing sharing requires the exact HTTPS relay origin"
    );
    let http = ai_commander::tls_client::http_builder(
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5)),
    )?
    .build()?;
    let request = SharingPolicyOwnerRequest {
        device_id: paired.device_id(),
        access_grant: paired.access_grant().clone(),
    };
    let response = http
        .post(base.join("/device/sharing-policy/owner")?)
        .bearer_auth(paired.device_token())
        .json(&request)
        .send()
        .await
        .map_err(|_| {
            anyhow::anyhow!("authenticated sharing owner unavailable; personal pairing retained")
        })?;
    let raw = bounded_device_pair_response(response).await.map_err(|_| {
        anyhow::anyhow!("authenticated sharing owner refused; personal pairing retained")
    })?;
    let owner: SharingPolicyOwnerResponse = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("invalid authenticated sharing owner response"))?;
    ensure!(
        owner.matches(&request, receipt.relay_origin()),
        "authenticated sharing owner binding mismatch"
    );
    Ok(owner)
}

#[tokio::main]
async fn query_os_user_pair_status(base: Url, paired: &OsUserPairRecord) -> Result<bool> {
    use ai_commander::wire::{DeviceStatusReceipt, DeviceStatusRequest};
    let http = ai_commander::tls_client::http_builder(
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5)),
    )?
    .build()?;
    let request = DeviceStatusRequest {
        device_id: paired.device_id(),
        request_id: uuid::Uuid::new_v4(),
    };
    let response = http
        .post(base.join("/device/status")?)
        .bearer_auth(paired.device_token())
        .json(&request)
        .send()
        .await
        .context("OS-user pairing status unavailable; local pairing retained")?;
    let receipt: DeviceStatusReceipt =
        serde_json::from_slice(&bounded_device_pair_response(response).await?)
            .map_err(|_| anyhow::anyhow!("invalid authenticated OS-user pairing status receipt"))?;
    ensure!(
        receipt.device_id == request.device_id && receipt.request_id == request.request_id,
        "OS-user pairing status receipt mismatch; local pairing retained"
    );
    Ok(receipt.revoked)
}

#[tokio::main]
async fn confirm_os_user_pair_logout(base: Url, paired: &OsUserPairRecord) -> Result<()> {
    use ai_commander::wire::{SelfRevoke, SelfRevokeReceipt};
    let http = ai_commander::tls_client::http_builder(
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5)),
    )?
    .build()?;
    let request = SelfRevoke {
        device_id: paired.device_id(),
        request_id: uuid::Uuid::new_v4(),
    };
    let response = http
        .post(base.join("/device/self-revoke")?)
        .bearer_auth(paired.device_token())
        .json(&request)
        .send()
        .await
        .context("OS-user logout not confirmed; local pairing retained")?;
    let receipt: SelfRevokeReceipt =
        serde_json::from_slice(&bounded_device_pair_response(response).await?)
            .map_err(|_| anyhow::anyhow!("invalid authenticated OS-user logout receipt"))?;
    ensure!(
        receipt.revoked
            && receipt.device_id == request.device_id
            && receipt.request_id == request.request_id,
        "OS-user logout receipt mismatch; local pairing retained"
    );
    Ok(())
}

#[tokio::main]
async fn confirmed_logout(base: Url, store: Arc<Store>) -> Result<()> {
    let Some(credential) = store.load(base.as_str())? else {
        println!("No saved device credential; no remote logout requested.");
        return Ok(());
    };
    let client = ai_commander::tls_client::http_builder(
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5)),
    )?
    .build()?;
    let request = ai_commander::wire::SelfRevoke {
        device_id: credential.device_id,
        request_id: uuid::Uuid::new_v4(),
    };
    let mut response = client
        .post(base.join("/device/self-revoke")?)
        .bearer_auth(&credential.device_token)
        .json(&request)
        .send()
        .await
        .context("remote logout not confirmed; local credential retained")?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "remote logout not confirmed (HTTP {}); local credential retained",
        response.status()
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("remote logout not confirmed; local credential retained")?
    {
        ensure!(
            bytes.len() + chunk.len() <= 4096,
            "invalid logout receipt size; local credential retained"
        );
        bytes.extend_from_slice(&chunk);
    }
    let receipt: ai_commander::wire::SelfRevokeReceipt = serde_json::from_slice(&bytes)
        .context("invalid logout receipt; local credential retained")?;
    ensure!(
        receipt.revoked
            && receipt.device_id == request.device_id
            && receipt.request_id == request.request_id,
        "remote logout receipt mismatch; local credential retained"
    );
    store.remove_confirmed(&credential).context(
        "server confirmed device revocation; local cleanup failed, inspect state before retry",
    )?;
    println!(
        "Device authorization revoked; saved credential removed. Other local state retained. Pair again only on an explicit next start."
    );
    Ok(())
}
fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.trim().is_empty() && name.len() <= 128 && !name.chars().any(char::is_control),
        "invalid device name"
    );
    Ok(())
}
#[tokio::main]
async fn run(args: Vec<String>, preopened: Option<Arc<Store>>, resume_only: bool) -> Result<()> {
    let options = LocalOptions::parse(args.get(4..).context(USAGE)?)?;
    options.require_restricted()?;
    let base = validate_relay(
        args.get(1)
            .context("agent BASE_URL AUTHORIZED_ROOT DEVICE_NAME")?,
        options.allow_remote_https,
    )?;
    require_unprivileged("run test agent as a dedicated non-root user")?;
    let additional = !options.additional_roots.is_empty();
    let installed = preopened.is_some();
    if additional {
        ensure!(
            (!resume_only || installed) && options.state.is_some(),
            "additional roots require an explicit local launch policy and private state"
        );
    }
    let root = Executor::new(Path::new(args.get(2).context("missing authorized root")?))?;
    let name = args.get(3).context("missing device name")?;
    validate_name(name)?;
    let store = if let Some(store) = preopened {
        let expected = options
            .state
            .as_ref()
            .context("missing installed state path")?
            .canonicalize()?;
        ensure!(
            store.history_file().parent() == Some(expected.as_path()),
            "installed state path mismatch"
        );
        Some(store)
    } else {
        options
            .state
            .as_ref()
            .map(|p| Store::open_for_root(p, root.root_path()))
            .transpose()?
            .map(Arc::new)
    };
    let root = if additional {
        let store = store
            .as_ref()
            .context("additional roots require private state")?;
        let mut roots = vec![(root.root_path().to_owned(), options.allow_write)];
        roots.extend(options.additional_roots);
        let state = store.history_file();
        let exe = std::env::current_exe()?;
        let protected = [
            state
                .parent()
                .context("missing protected state")?
                .to_owned(),
            exe.parent()
                .context("missing executable parent")?
                .to_owned(),
        ];
        let policy = LocalPolicy::selected(
            roots.clone(),
            options.commands,
            options.review_commands,
            &protected,
        )?;
        if installed {
            ensure!(
                Path::new(&args[2]) == root.root_path()
                    && policy
                        .roots()
                        .iter()
                        .zip(&roots)
                        .all(|(grant, (path, _))| grant.path() == path),
                "stored authorized root path changed"
            );
            root.with_installed_local_policy(policy, Arc::clone(store))?
        } else {
            root.with_local_policy(policy, Arc::clone(store))?
        }
    } else {
        let root = root
            .with_write(options.allow_write)
            .with_commands(options.commands)
            .with_review_commands(options.review_commands);
        if let Some(store) = &store {
            root.with_store(Arc::clone(store))?
        } else {
            root
        }
    };
    // An explicitly enabled boot service may reconnect with existing local
    // authorization only. Missing, malformed, or wrong-origin state must fail
    // before even preparing the networking client; never emit a pairing code.
    let resumed = if resume_only {
        Some(
            store
                .as_ref()
                .context("resume-only requires installed private device state")?
                .load(base.as_str())?
                .context(
                    "resume-only requires an existing valid device credential; pair in the foreground first",
                )?,
        )
    } else {
        None
    };
    let http = ai_commander::tls_client::http_builder(
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5)),
    )?
    .build()?;
    let mut history = History::open_for_store(store.clone())?;
    let previous = if resume_only {
        resumed
    } else {
        store
            .as_ref()
            .map(|s| s.load(base.as_str()))
            .transpose()?
            .flatten()
    };
    let credential = if let Some(c) = previous {
        c
    } else {
        let verifier = secret();
        let p: Value = http
            .post(base.join("/device/start")?)
            .json(&json!({"name":name,"code_challenge":challenge(&verifier)}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        println!(
            "Pairing code: {}",
            p["user_code"].as_str().context("missing code")?
        );
        let device_code = p["device_code"].as_str().context("missing device code")?;
        let until = tokio::time::Instant::now() + Duration::from_secs(300);
        let c = loop {
            ensure!(tokio::time::Instant::now() < until, "pairing expired");
            tokio::time::sleep(Duration::from_secs(2)).await;
            let r = http
                .post(base.join("/device/poll")?)
                .json(&json!({"device_code":device_code,"code_verifier":verifier}))
                .send()
                .await?;
            if r.status().as_u16() == 409 {
                continue;
            }
            let v: Value = r.error_for_status()?.json().await?;
            break Credential {
                relay: base.to_string(),
                device_id: serde_json::from_value(v["device_id"].clone())?,
                device_token: v["device_token"]
                    .as_str()
                    .context("missing device token")?
                    .to_owned(),
            };
        };
        if let Some(store) = &store {
            store.save(&c)?;
        }
        c
    };
    let mut u = base.join("/agent")?;
    u.set_scheme(if base.scheme() == "https" {
        "wss"
    } else {
        "ws"
    })
    .map_err(|_| anyhow::anyhow!("invalid scheme"))?;
    let connector = ai_commander::tls_client::websocket_connector()?;
    let mut signals = LocalStop::new()?;
    let mut ever_ready = false;
    let mut seen = SeenJobs::default();
    let mut retry = Duration::from_secs(1);
    let mut conflicts_since: Option<tokio::time::Instant> = None;
    loop {
        let mut ready = false;
        let result = once(
            &u,
            &credential,
            connector.clone(),
            &root,
            &mut history,
            &mut seen,
            &mut ready,
            &mut signals,
        )
        .await;
        if ready {
            // No previous process/search handles survive transport loss.
            // A failure to confirm cleanup is terminal rather than unsafe reuse.
            root.disconnect()?;
            ever_ready = true;
            retry = Duration::from_secs(1);
            conflicts_since = None;
        }
        let next = result?;
        match next {
            Next::Stop => break,
            Next::Denied if ever_ready => {
                eprintln!("Device authorization ended; agent stopped");
                break;
            }
            Next::Denied => {
                anyhow::bail!("device authorization rejected; never pairing automatically")
            }
            Next::Conflict if !ever_ready => {
                anyhow::bail!("device already connected; refusing duplicate session")
            }
            Next::Conflict => {
                let since = conflicts_since.get_or_insert_with(tokio::time::Instant::now);
                // A previous generation may be waiting for its heartbeat to
                // expire. Never evict it or accept a job while conflict exists.
                ensure!(
                    since.elapsed() < Duration::from_secs(30),
                    "device remains connected elsewhere; refusing duplicate session"
                );
            }
            Next::Retry => {}
        }
        eprintln!(
            "Relay temporarily unavailable; retrying existing device in {}s",
            retry.as_secs()
        );
        tokio::select! {
            biased;
            _=signals.wait()=>break,
            _=tokio::time::sleep(retry)=>{}
        }
        retry = (retry * 2).min(Duration::from_secs(10));
    }
    Ok(())
}
// Larger than the relay's entire retained journal (512 calls). The
// authoritative relay never replays old jobs; this is defense in depth
// across connection generations without imposing a lifetime call quota.
const MAX_JOB_IDS: usize = 8192;
#[derive(Default)]
struct SeenJobs {
    ids: HashSet<uuid::Uuid>,
    order: VecDeque<uuid::Uuid>,
}
impl SeenJobs {
    fn accept(&mut self, id: uuid::Uuid) -> bool {
        if !self.ids.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > MAX_JOB_IDS {
            if let Some(expired) = self.order.pop_front() {
                self.ids.remove(&expired);
            }
        }
        true
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(25);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Next {
    Retry,
    Conflict,
    Denied,
    Stop,
}
fn classify_error(error: WsError) -> Result<Next> {
    use std::io::ErrorKind;
    use tokio_tungstenite::tungstenite::error::ProtocolError;
    match error {
        WsError::Http(response) => match response.status().as_u16() {
            401 | 403 => Ok(Next::Denied),
            409 => Ok(Next::Conflict),
            429 | 502 | 503 | 504 => Ok(Next::Retry),
            status => {
                anyhow::bail!("relay WebSocket authentication/setup rejected (HTTP {status})")
            }
        },
        WsError::Io(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::TimedOut
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::NotConnected
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
                    | ErrorKind::WouldBlock
                    | ErrorKind::Interrupted
            ) =>
        {
            Ok(Next::Retry)
        }
        WsError::ConnectionClosed
        | WsError::AlreadyClosed
        | WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => Ok(Next::Retry),
        // TLS certificate/hostname errors, web protocol errors, unexpected
        // responses and policy violations fail closed rather than looping.
        _ => anyhow::bail!("relay WebSocket identity or protocol validation failed"),
    }
}
fn classify_close(frame: Option<CloseFrame>) -> Result<Next> {
    match frame.map(|f| u16::from(f.code)) {
        Some(CLOSE_REVOKED) => Ok(Next::Denied),
        Some(CLOSE_SHUTDOWN) => Ok(Next::Stop),
        Some(CLOSE_DUPLICATE) => Ok(Next::Conflict),
        None | Some(1000 | 1001 | 1006 | 1011 | 1012 | 1013) => Ok(Next::Retry),
        _ => anyhow::bail!("relay closed the WebSocket for an unexpected policy/protocol reason"),
    }
}
async fn once(
    u: &Url,
    credential: &Credential,
    connector: Option<tokio_tungstenite::Connector>,
    root: &Executor,
    history: &mut History,
    seen: &mut SeenJobs,
    ready: &mut bool,
    signals: &mut LocalStop,
) -> Result<Next> {
    let mut request = u.as_str().into_client_request()?;
    let mut auth = HeaderValue::from_str(&format!("Bearer {}", credential.device_token))?;
    auth.set_sensitive(true);
    request.headers_mut().insert("authorization", auth);
    if matches!(std::env::consts::OS, "linux" | "windows") {
        request.headers_mut().insert(
            "x-aic-platform",
            HeaderValue::from_static(std::env::consts::OS),
        );
    }
    // A release build may opt in to a self-reported, read-only dashboard label.
    // Never infer a published tag from Cargo metadata or local configuration.
    if let Some(version) = option_env!("AIC_RELEASE_VERSION")
        .filter(|version| ai_commander::wire::valid_release_version(version))
    {
        request
            .headers_mut()
            .insert("x-aic-release-version", HeaderValue::from_static(version));
    }
    let config = WebSocketConfig::default()
        .max_message_size(Some(2 * 1024 * 1024))
        .max_frame_size(Some(2 * 1024 * 1024));
    let connection = tokio::select! {
        biased;
        _=signals.wait()=>return Ok(Next::Stop),
        result=tokio::time::timeout(CONNECT_TIMEOUT,connect_async_tls_with_config(request,Some(config),false,connector))=>result,
    };
    let (mut socket, _) = match connection {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => return classify_error(e),
        Err(_) => return Ok(Next::Retry),
    };
    let handshake = tokio::select! {
        biased;
        _=signals.wait()=>return Ok(Next::Stop),
        result=tokio::time::timeout(CONNECT_TIMEOUT,socket.next())=>result,
    };
    let frame = match handshake {
        Ok(Some(Ok(frame))) => frame,
        Ok(Some(Err(e))) => return classify_error(e),
        _ => return Ok(Next::Retry),
    };
    let text = match frame {
        Message::Text(t) => t,
        Message::Close(c) => return classify_close(c),
        _ => anyhow::bail!("invalid relay ready handshake"),
    };
    let v: Value = serde_json::from_str(&text).context("invalid relay ready message")?;
    ensure!(
        v["status"] == "ready"
            && v["device_id"].as_str() == Some(credential.device_id.to_string().as_str()),
        "relay did not confirm device identity"
    );
    *ready = true;
    println!("Device ready (isolated test agent)");
    let mut stopping = false;
    loop {
        let timeout = if stopping {
            Duration::from_secs(8)
        } else {
            HEARTBEAT_TIMEOUT
        };
        let frame = tokio::select! {
            biased;
            _=signals.wait()=>return Ok(Next::Stop),
            frame=tokio::time::timeout(timeout,socket.next())=>frame,
        };
        let message = match frame {
            Ok(Some(Ok(m))) => m,
            Ok(Some(Err(e))) => {
                return if stopping {
                    Ok(Next::Stop)
                } else {
                    classify_error(e)
                };
            }
            _ => return Ok(if stopping { Next::Stop } else { Next::Retry }),
        };
        match message {
            Message::Text(_t) if stopping => return Ok(Next::Stop),
            Message::Text(t) => {
                let job: Job = serde_json::from_str(&t).context("invalid relay job")?;
                let started = std::time::Instant::now();
                let duplicate = !seen.accept(job.id);
                let result = if duplicate {
                    ai_commander::wire::fail("duplicate job ID; not executed again")
                } else {
                    match job.tool.as_str() {
                        "ping" => ai_commander::wire::ok("pong"),
                        "shutdown" => {
                            stopping = true;
                            ai_commander::wire::ok("Remote agent shutdown requested")
                        }
                        name if HISTORY_TOOLS.contains(&name) => history.call(name, &job.args),
                        "read_file" if job.args["isUrl"].as_bool().unwrap_or(false) => {
                            ai_commander::url_read::read(&job.args).await
                        }
                        "start_process" if job.review_once => root.invoke_reviewed_start(&job.args),
                        _ => root.invoke(&job.tool, &job.args),
                    }
                };
                let r = Reply { id: job.id, result };
                if let Err(e) = history.record(&job.tool, &job.args, &r.result, started.elapsed()) {
                    eprintln!("Local history could not be persisted: {e}");
                }
                // No automatic resubmission after a write may have executed.
                match tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    socket.send(Message::Text(serde_json::to_string(&r)?.into())),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        return if stopping {
                            Ok(Next::Stop)
                        } else {
                            classify_error(e)
                        };
                    }
                    Err(_) => return Ok(if stopping { Next::Stop } else { Next::Retry }),
                }
            }
            Message::Ping(p) => {
                match tokio::time::timeout(CONNECT_TIMEOUT, socket.send(Message::Pong(p))).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        return if stopping {
                            Ok(Next::Stop)
                        } else {
                            classify_error(e)
                        };
                    }
                    Err(_) => return Ok(if stopping { Next::Stop } else { Next::Retry }),
                }
            }
            Message::Pong(_) => {}
            Message::Close(c) => {
                return if stopping {
                    Ok(Next::Stop)
                } else {
                    classify_close(c)
                };
            }
            _ => anyhow::bail!("unexpected relay WebSocket frame"),
        }
    }
}

#[cfg(test)]
mod local_options_tests {
    use super::*;
    #[test]
    fn bounded_dedupe_does_not_reexecute_recent_id() {
        let mut ids = SeenJobs::default();
        let first = uuid::Uuid::new_v4();
        assert!(ids.accept(first));
        assert!(!ids.accept(first));
        for _ in 0..MAX_JOB_IDS {
            assert!(ids.accept(uuid::Uuid::new_v4()));
        }
        assert_eq!(ids.ids.len(), MAX_JOB_IDS);
        assert_eq!(ids.order.len(), MAX_JOB_IDS);
        let last = *ids.order.back().unwrap();
        assert!(!ids.accept(last));
    }
    #[test]
    fn retry_only_transient_and_terminal_auth_policy() {
        use std::io::{Error, ErrorKind};
        use tokio_tungstenite::tungstenite::{http::Response, protocol::frame::coding::CloseCode};
        assert_eq!(
            classify_error(WsError::Io(Error::from(ErrorKind::ConnectionRefused))).unwrap(),
            Next::Retry
        );
        assert!(classify_error(WsError::Io(Error::from(ErrorKind::InvalidData))).is_err());
        for (code, expected) in [
            (401, Next::Denied),
            (403, Next::Denied),
            (409, Next::Conflict),
            (503, Next::Retry),
        ] {
            let response = Response::builder().status(code).body(None).unwrap();
            assert_eq!(
                classify_error(WsError::Http(response.into())).unwrap(),
                expected
            );
        }
        for (code, expected) in [
            (CLOSE_REVOKED, Next::Denied),
            (CLOSE_SHUTDOWN, Next::Stop),
            (CLOSE_DUPLICATE, Next::Conflict),
            (1001, Next::Retry),
        ] {
            assert_eq!(
                classify_close(Some(CloseFrame {
                    code: CloseCode::from(code),
                    reason: "".into()
                }))
                .unwrap(),
                expected
            );
        }
        assert!(
            classify_close(Some(CloseFrame {
                code: CloseCode::Policy,
                reason: "".into()
            }))
            .is_err()
        );
    }
    #[test]
    fn installed_remote_modes_are_explicit_and_disjoint() {
        use RemoteMode::*;
        for (args, mode, expected) in [
            (vec![], Foreground, vec![]),
            (vec!["--prefix", "/p"], Foreground, vec!["--prefix", "/p"]),
            (vec!["--resume-only"], ResumeOnly, vec![]),
            (
                vec!["--resume-only", "--prefix", "/p"],
                ResumeOnly,
                vec!["--prefix", "/p"],
            ),
            (
                vec!["--prefix", "/p", "--resume-only"],
                ResumeOnly,
                vec!["--prefix", "/p"],
            ),
            (vec!["--logout"], Logout, vec![]),
            (
                vec!["--prefix", "/p", "--logout"],
                Logout,
                vec!["--prefix", "/p"],
            ),
        ] {
            let (local, parsed) =
                installed_remote_args(&args.iter().map(|x| x.to_string()).collect::<Vec<_>>())
                    .unwrap();
            assert_eq!(parsed, mode);
            assert_eq!(local, expected);
        }
        for args in [
            vec!["--prefix"],
            vec!["--bogus"],
            vec!["--resume-only", "--logout"],
            vec!["--resume-only", "--resume-only"],
            vec!["--logout", "--prefix", "/p", "--resume-only"],
        ] {
            assert!(
                installed_remote_args(&args.iter().map(|x| x.to_string()).collect::<Vec<_>>())
                    .is_err()
            );
        }
    }
    #[test]
    fn consumes_command_as_value_and_does_not_reinterpret_flag() {
        let args = ["--allow-command", "--allow-write"].map(String::from);
        let p = LocalOptions::parse(&args).unwrap();
        assert!(!p.allow_write);
        assert_eq!(p.commands, vec!["--allow-write"]);
        let args = ["--allow-command", "--allow-remote-https"].map(String::from);
        let p = LocalOptions::parse(&args).unwrap();
        assert!(!p.allow_remote_https);
    }
    #[test]
    fn review_only_is_explicit_and_disjoint() {
        let args = ["--review-command", "printf 'proof'"].map(String::from);
        let p = LocalOptions::parse(&args).unwrap();
        assert!(p.commands.is_empty());
        assert_eq!(p.review_commands, vec!["printf 'proof'"]);
        assert!(!p.allow_write && !p.allow_remote_https);
        for args in [
            vec!["--review-command"],
            vec!["--review-command", "echo x", "--allow-command", "echo x"],
            vec!["--allow-command", "echo x", "--review-command", "echo x"],
            vec!["--review-command", "echo x", "--review-command", "echo x"],
            vec!["--review-command", ""],
        ] {
            assert!(
                LocalOptions::parse(&args.iter().map(|x| x.to_string()).collect::<Vec<_>>())
                    .is_err()
            );
        }
    }
    #[test]
    fn local_policy_additional_root_flags_require_absolute_paths() {
        let absolute = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let options = LocalOptions::parse(&[
            "--allow-root-read".into(),
            absolute.clone(),
            "--allow-root-write".into(),
            absolute.clone(),
        ])
        .unwrap();
        assert_eq!(
            options.additional_roots,
            vec![
                (PathBuf::from(&absolute), false),
                (PathBuf::from(&absolute), true)
            ]
        );
        assert!(!options.allow_write);
        assert!(LocalOptions::parse(&["--allow-root-read".into(), "relative".into()]).is_err());
        assert!(LocalOptions::parse(&["--allow-root-write".into()]).is_err());
        let command =
            LocalOptions::parse(&["--allow-command".into(), "--allow-root-read".into()]).unwrap();
        assert!(command.additional_roots.is_empty());
    }
    #[test]
    fn os_user_consent_is_explicit_disjoint_and_nonactivating() {
        for args in [
            vec!["--access-mode", "os-user", "--confirm-os-user-access"],
            vec!["--confirm-os-user-access", "--access-mode", "os-user"],
            vec![
                "--access-mode",
                "os-user",
                "--confirm-os-user-access",
                "--allow-remote-https",
            ],
        ] {
            let options =
                LocalOptions::parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                    .unwrap();
            assert!(options.os_user_access && options.confirm_os_user_access);
            assert!(options.require_restricted().is_err());
        }
        let absolute = std::env::temp_dir().canonicalize().unwrap();
        let absolute = absolute.to_str().unwrap();
        for extra in [
            vec!["--allow-write"],
            vec!["--allow-command", "echo ok"],
            vec!["--review-command", "echo ok"],
            vec!["--allow-root-read", absolute],
            vec!["--allow-root-write", absolute],
            vec!["--access-mode", "os-user"],
            vec!["--confirm-os-user-access"],
        ] {
            let mut args = vec!["--access-mode", "os-user", "--confirm-os-user-access"];
            args.extend(extra);
            assert!(
                LocalOptions::parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                    .is_err()
            );
        }
        for args in [
            vec!["--access-mode"],
            vec!["--access-mode", "os-user"],
            vec!["--confirm-os-user-access"],
            vec!["--access-mode", "restricted", "--confirm-os-user-access"],
            vec!["--access-mode", "OS-USER", "--confirm-os-user-access"],
        ] {
            assert!(
                LocalOptions::parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                    .is_err()
            );
        }
        for args in [
            vec![],
            vec!["--allow-write"],
            vec!["--allow-command", "--access-mode"],
            vec!["--review-command", "--confirm-os-user-access"],
        ] {
            let options =
                LocalOptions::parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                    .unwrap();
            assert!(!options.os_user_access && !options.confirm_os_user_access);
            options.require_restricted().unwrap();
        }
        assert_eq!(launch_version(&[]), 1);
        assert!(validate_launch_version(3, &[]).is_err());
    }
    #[test]
    fn linux_root_consent_is_distinct_and_install_only() {
        let args = ["--access-mode", "linux-root", "--confirm-linux-root-access"].map(String::from);
        #[cfg(target_os = "linux")]
        {
            let options = LocalOptions::parse(&args).unwrap();
            assert!(options.linux_root_access && !options.os_user_access);
            assert!(options.require_restricted().is_err());
        }
        #[cfg(not(target_os = "linux"))]
        assert!(LocalOptions::parse(&args).is_err());
        for values in [
            vec!["--access-mode", "linux-root"],
            vec!["--confirm-linux-root-access"],
            vec!["--access-mode", "linux-root", "--confirm-os-user-access"],
            vec!["--access-mode", "os-user", "--confirm-linux-root-access"],
            vec![
                "--access-mode",
                "linux-root",
                "--confirm-linux-root-access",
                "--allow-write",
            ],
            vec![
                "--access-mode",
                "linux-root",
                "--confirm-linux-root-access",
                "--access-mode",
                "os-user",
            ],
        ] {
            assert!(
                LocalOptions::parse(&values.iter().map(|x| x.to_string()).collect::<Vec<_>>())
                    .is_err()
            );
        }
        assert!(require_restricted_launch(4, None).is_err());
        assert!(require_restricted_launch(3, None).is_err());
    }

    #[test]
    fn rejects_duplicate_and_missing_or_unknown_options() {
        for args in [
            vec!["--allow-write", "--allow-write"],
            vec!["--allow-remote-https", "--allow-remote-https"],
            vec!["--state-dir"],
            vec!["--allow-command"],
            vec!["--bogus"],
            vec!["--state-dir", "--allow-write"],
        ] {
            assert!(
                LocalOptions::parse(&args.iter().map(|x| x.to_string()).collect::<Vec<_>>())
                    .is_err()
            );
        }
    }
}
