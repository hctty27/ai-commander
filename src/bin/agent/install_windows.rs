//! Windows stopped-artifact local installation. No downloads, privilege
//! elevation, background service, upgrade, or remote relay mutation.
use super::{LocalOptions, require_unprivileged, validate_name, validate_relay};
use ai_commander::agent_state::{MappedArtifact, WindowsInstallPrefix};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const STATE: &str = "state";
const MAX_CONFIG: usize = 2 * 1024 * 1024;
pub const HELP: &str = "Windows x64 local installation (non-admin, fixed local NTFS):\n  agent.exe install --prefix ABS --sha256 HEX --relay URL --root ABS --name NAME [--allow-write] [--allow-remote-https] [--allow-command EXACT_COMMAND]... [--review-command EXACT_COMMAND]... [--reinstall]\n  agent.exe uninstall --prefix ABS  # stop the installed device; invoke a separate artifact, not the installed executable\nVerify the artifact checksum independently. Direct foreground run and logout are supported; Windows installed remote, upgrade and service commands are not implemented yet. Uninstall retains private state, launch configuration and remote authorization.";

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    version: u32,
    relay: String,
    root: PathBuf,
    name: String,
    sha256: String,
    allow_write: bool,
    #[serde(default)]
    allow_remote_https: bool,
    commands: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    review_commands: Vec<String>,
}

fn text_path(path: &Path) -> Result<&str> {
    let text = path.to_str().context("installation paths must be UTF-8")?;
    ensure!(
        !text.chars().any(char::is_control),
        "control characters in installation path"
    );
    Ok(text)
}

fn validate_digest(value: &str) -> Result<String> {
    ensure!(
        value.len() == 64 && value.bytes().all(|x| x.is_ascii_hexdigit()),
        "--sha256 must be 64 hexadecimal characters"
    );
    Ok(value.to_ascii_lowercase())
}

impl Launch {
    fn local_flags(&self, prefix: &Path) -> Result<Vec<String>> {
        let mut flags = vec![
            "--state-dir".into(),
            text_path(&prefix.join(STATE))?.to_owned(),
        ];
        if self.allow_write {
            flags.push("--allow-write".into());
        }
        if self.allow_remote_https {
            flags.push("--allow-remote-https".into());
        }
        for command in &self.commands {
            flags.push("--allow-command".into());
            flags.push(command.clone());
        }
        for command in &self.review_commands {
            flags.push("--review-command".into());
            flags.push(command.clone());
        }
        Ok(flags)
    }
}

fn validate_config(config: &Launch, prefix: &WindowsInstallPrefix) -> Result<()> {
    ensure!(
        config.version == 1,
        "unsupported launch configuration version"
    );
    ensure!(
        validate_relay(&config.relay, config.allow_remote_https)?.as_str() == config.relay,
        "relay must use canonical URL"
    );
    ensure!(
        prefix.root()? == config.root.as_path(),
        "authorized root path changed"
    );
    validate_name(&config.name)?;
    ensure!(
        validate_digest(&config.sha256)? == config.sha256,
        "invalid stored checksum"
    );
    LocalOptions::parse(&config.local_flags(prefix.path())?)?;
    Ok(())
}

fn get_config(prefix: &WindowsInstallPrefix) -> Result<Launch> {
    let bytes = prefix.read_launch()?;
    let config: Launch = serde_json::from_slice(&bytes).context("invalid launch configuration")?;
    validate_config(&config, prefix)?;
    Ok(config)
}

fn installation_args(args: &[String]) -> Result<(PathBuf, Launch, bool)> {
    let (mut prefix, mut sha, mut relay, mut root, mut name) = (None, None, None, None, None);
    let mut flags = Vec::new();
    let mut reinstall = false;
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--allow-write" | "--allow-remote-https" => flags.push(flag.clone()),
            "--allow-command" | "--review-command" => {
                flags.push(flag.clone());
                flags.push(iter.next().context("missing exact command")?.clone());
            }
            "--reinstall" => {
                ensure!(!reinstall, "duplicate --reinstall");
                reinstall = true;
            }
            "--prefix" | "--sha256" | "--relay" | "--root" | "--name" => {
                let slot = match flag.as_str() {
                    "--prefix" => &mut prefix,
                    "--sha256" => &mut sha,
                    "--relay" => &mut relay,
                    "--root" => &mut root,
                    _ => &mut name,
                };
                ensure!(slot.is_none(), "duplicate {flag}");
                *slot = Some(
                    iter.next()
                        .with_context(|| format!("missing value for {flag}"))?
                        .clone(),
                );
            }
            _ => anyhow::bail!("unknown install option {flag}"),
        }
    }
    let prefix = PathBuf::from(prefix.context("missing --prefix")?);
    let root = PathBuf::from(root.context("missing --root")?);
    ensure!(
        prefix.is_absolute() && root.is_absolute(),
        "--prefix and --root must be absolute"
    );
    text_path(&prefix)?;
    text_path(&root)?;
    let options = LocalOptions::parse(&flags)?;
    let name = name.context("missing --name")?;
    validate_name(&name)?;
    let config = Launch {
        version: 1,
        relay: validate_relay(
            &relay.context("missing --relay")?,
            options.allow_remote_https,
        )?
        .to_string(),
        root,
        name,
        sha256: validate_digest(&sha.context("missing --sha256")?)?,
        allow_write: options.allow_write,
        allow_remote_https: options.allow_remote_https,
        commands: options.commands,
        review_commands: options.review_commands,
    };
    Ok((prefix, config, reinstall))
}

pub fn install(args: &[String]) -> Result<()> {
    require_unprivileged("install as a dedicated non-admin device user")?;
    let (path, mut config, reinstall) = installation_args(args)?;
    // Verify actual current mapped image from a held local source before
    // creating or changing anything in the installation prefix.
    let source = MappedArtifact::open()?;
    ensure!(
        source.digest()? == config.sha256,
        "artifact checksum mismatch; nothing installed"
    );
    let prefix = if reinstall {
        let mut prefix = WindowsInstallPrefix::open_existing(&path)?;
        prefix.bind_root(&config.root)?;
        prefix
    } else {
        WindowsInstallPrefix::create(&path, &config.root)?
    };
    config.root = prefix.root()?.to_owned();
    validate_config(&config, &prefix)?;
    let serialized = serde_json::to_vec_pretty(&config)?;
    ensure!(
        serialized.len() <= MAX_CONFIG,
        "launch configuration too large"
    );
    if reinstall {
        let old = get_config(&prefix)?;
        ensure!(
            old == config,
            "reinstall requires exactly the same verified artifact and local authorization"
        );
        let _lock = prefix.lock_state(false)?;
        prefix.ensure_idle()?;
        ensure!(
            get_config(&prefix)? == old,
            "launch configuration changed before lock"
        );
        ensure!(
            prefix.binary_absent()?,
            "reinstall requires a previously removed executable"
        );
        prefix.publish_binary(&source, &config.sha256)?;
    } else {
        let _lock = prefix.lock_state(true)?;
        prefix.publish_launch(&serialized)?;
        prefix.publish_binary(&source, &config.sha256)?;
    }
    println!(
        "Verified Windows agent installed at {}. Direct foreground run requires explicit local arguments. Installed remote, upgrade and service are not implemented yet. No device was started.",
        prefix.path().join("agent.exe").display()
    );
    Ok(())
}

pub fn uninstall(args: &[String]) -> Result<()> {
    require_unprivileged("uninstall as a dedicated non-admin device user")?;
    let path = match args {
        [flag, path] if flag == "--prefix" => Path::new(path),
        _ => anyhow::bail!(
            "Windows uninstall requires explicit --prefix ABS from a separate artifact"
        ),
    };
    ensure!(path.is_absolute(), "--prefix must be absolute");
    text_path(path)?;
    let mut prefix = WindowsInstallPrefix::open_existing(path)?;
    let bytes = prefix.read_launch()?;
    let config: Launch = serde_json::from_slice(&bytes).context("invalid launch configuration")?;
    prefix.bind_root(&config.root)?;
    validate_config(&config, &prefix)?;
    let _lock = prefix.lock_state(false)?;
    prefix.ensure_idle()?;
    ensure!(
        get_config(&prefix)? == config,
        "launch configuration changed before lock"
    );
    let removed = prefix.uninstall_binary(&config.sha256)?;
    if removed {
        println!(
            "Verified Windows installed executable removed. Private launch/state files are kept; server authorization is unchanged. No other files were removed."
        );
    } else {
        println!(
            "Verified Windows executable already absent. Private launch/state files are kept; server authorization is unchanged."
        );
    }
    Ok(())
}
