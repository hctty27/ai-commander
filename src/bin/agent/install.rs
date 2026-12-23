// User-local installer for an already-obtained, independently verified static
// agent artifact. No downloads, sudo, daemon spawning, or server mutations.
use super::{LocalOptions, validate_name, validate_relay};
use ai_commander::agent_state::Store;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
const BINARY: &str = "agent";
const CONFIG: &str = "launch.json";
const STATE: &str = "state";
const MAX_BINARY: u64 = 512 * 1024 * 1024;
const MAX_CONFIG: u64 = 2 * 1024 * 1024;
pub const HELP: &str = "Local installation (Linux x86_64, non-root):\n  agent install --prefix ABS --sha256 HEX --relay URL --root ABS --name NAME [--allow-write] [--allow-remote-https] [--allow-command EXACT_COMMAND]... [--reinstall]\n  installed-agent remote [--prefix ABS]\n  installed-agent remote --logout [--prefix ABS]\n  agent service [--prefix ABS]       # print systemd user unit only\n  agent uninstall [--prefix ABS]     # remove verified executable only; keep state and authorization\nVerify the artifact checksum independently before executing it. Loopback by default; named HTTPS requires explicit local opt-in.";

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
}
pub struct Remote {
    pub args: Vec<String>,
    pub store: Arc<Store>,
}
fn nonroot() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "install and run as a dedicated non-root user"
    );
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "this installer is for Linux x86_64"
    );
    Ok(())
}
fn private(metadata: &fs::Metadata, dir: bool) -> Result<()> {
    ensure!(
        metadata.uid() == unsafe { libc::geteuid() }
            && metadata.permissions().mode() & 0o077 == 0
            && if dir {
                metadata.is_dir()
            } else {
                metadata.is_file()
            },
        "installation paths must be private regular files/directories owned by this user"
    );
    Ok(())
}
fn text_path(p: &Path) -> Result<&str> {
    let v = p.to_str().context("installation paths must be UTF-8")?;
    ensure!(
        !v.chars().any(char::is_control),
        "control characters in installation path"
    );
    Ok(v)
}
fn prefix_path(raw: &Path) -> Result<PathBuf> {
    ensure!(raw.is_absolute(), "--prefix must be absolute");
    text_path(raw)?;
    let name = raw
        .file_name()
        .context("prefix requires a final directory name")?;
    let parent = raw
        .parent()
        .context("prefix requires a parent")?
        .canonicalize()
        .context("prefix parent must exist")?;
    ensure!(parent.is_dir(), "prefix parent must be a directory");
    let p = parent.join(name);
    text_path(&p)?;
    Ok(p)
}
fn canonical_root(raw: &Path) -> Result<PathBuf> {
    ensure!(raw.is_absolute(), "--root must be absolute");
    let root = raw.canonicalize().context("authorized root must exist")?;
    ensure!(
        root.is_dir() && root != Path::new("/"),
        "authorized root must be a dedicated directory"
    );
    text_path(&root)?;
    Ok(root)
}
fn separated(prefix: &Path, root: &Path) -> Result<()> {
    ensure!(
        !prefix.starts_with(root) && !root.starts_with(prefix),
        "installation directory and authorized root must not overlap"
    );
    Ok(())
}
fn open_private(p: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    private(&f.metadata()?, false)?;
    Ok(f)
}
fn validate_digest(value: &str) -> Result<String> {
    ensure!(
        value.len() == 64 && value.bytes().all(|x| x.is_ascii_hexdigit()),
        "--sha256 must be 64 hexadecimal characters"
    );
    Ok(value.to_ascii_lowercase())
}
fn copy_hash(src: &mut File, mut out: Option<&mut File>) -> Result<String> {
    let m = src.metadata()?;
    ensure!(
        m.is_file() && m.len() > 0 && m.len() <= MAX_BINARY,
        "artifact is not a bounded regular file"
    );
    src.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut bytes = vec![0; 128 * 1024];
    let mut total = 0u64;
    loop {
        let n = src.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        ensure!(total <= MAX_BINARY, "artifact exceeds size bound");
        hasher.update(&bytes[..n]);
        if let Some(out) = out.as_mut() {
            out.write_all(&bytes[..n])?;
        }
    }
    ensure!(total == m.len(), "artifact changed during read");
    Ok(format!("{:x}", hasher.finalize()))
}
fn validate_config(config: &Launch, prefix: &Path) -> Result<()> {
    ensure!(
        config.version == 1,
        "unsupported launch configuration version"
    );
    ensure!(
        validate_relay(&config.relay, config.allow_remote_https)?.as_str() == config.relay,
        "relay must use canonical URL"
    );
    ensure!(
        canonical_root(&config.root)? == config.root,
        "authorized root path changed"
    );
    separated(prefix, &config.root)?;
    validate_name(&config.name)?;
    ensure!(
        validate_digest(&config.sha256)? == config.sha256,
        "invalid stored checksum"
    );
    let flags = config.local_flags(prefix)?;
    LocalOptions::parse(&flags)?;
    Ok(())
}
impl Launch {
    fn local_flags(&self, prefix: &Path) -> Result<Vec<String>> {
        let mut flags = vec![
            "--state-dir".to_owned(),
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
        Ok(flags)
    }
    fn args(&self, prefix: &Path) -> Result<Vec<String>> {
        let mut args = vec![
            text_path(&prefix.join(BINARY))?.to_owned(),
            self.relay.clone(),
            text_path(&self.root)?.to_owned(),
            self.name.clone(),
        ];
        args.extend(self.local_flags(prefix)?);
        Ok(args)
    }
}
fn get_config(prefix: &Path) -> Result<Launch> {
    private(&fs::symlink_metadata(prefix)?, true)?;
    let mut f = open_private(&prefix.join(CONFIG))
        .context("missing or unsafe local launch configuration")?;
    let mut buf = vec![];
    (&mut f).take(MAX_CONFIG + 1).read_to_end(&mut buf)?;
    ensure!(
        buf.len() as u64 <= MAX_CONFIG,
        "launch configuration exceeds size bound"
    );
    let cfg: Launch = serde_json::from_slice(&buf).context("invalid launch configuration")?;
    validate_config(&cfg, prefix)?;
    Ok(cfg)
}
fn lock_state(prefix: &Path, config: &Launch, create: bool) -> Result<Arc<Store>> {
    let state = prefix.join(STATE);
    if !create {
        private(&fs::symlink_metadata(&state)?, true)?;
    }
    Ok(Arc::new(Store::open_for_root(&state, &config.root)?))
}
fn verify_binary(prefix: &Path, cfg: &Launch) -> Result<File> {
    let mut bin =
        open_private(&prefix.join(BINARY)).context("missing or unsafe installed executable")?;
    ensure!(
        bin.metadata()?.permissions().mode() & 0o100 != 0,
        "installed executable is not executable"
    );
    ensure!(
        copy_hash(&mut bin, None)? == cfg.sha256,
        "installed executable checksum mismatch"
    );
    Ok(bin)
}
// Publish a new file without clobbering even an unexpectedly created target.
fn publish(
    prefix: &Path,
    filename: &str,
    mode: u32,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let temp = prefix.join(format!(".install-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)?;
    let result = (|| {
        write(&mut file)?;
        file.sync_all()?;
        fs::hard_link(&temp, prefix.join(filename))
            .context("destination already exists or cannot be published")?;
        fs::remove_file(&temp)?;
        File::open(prefix)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
fn installation_args(args: &[String]) -> Result<(PathBuf, Launch, bool)> {
    let mut prefix = None;
    let mut sha = None;
    let mut relay = None;
    let mut root = None;
    let mut name = None;
    let mut local = Vec::new();
    let mut reinstall = false;
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--allow-write" | "--allow-remote-https" => local.push(flag.clone()),
            "--allow-command" => {
                local.push(flag.clone());
                local.push(iter.next().context("missing exact command")?.clone());
            }
            "--reinstall" => {
                ensure!(!reinstall, "duplicate --reinstall");
                reinstall = true;
            }
            "--prefix" | "--sha256" | "--relay" | "--root" | "--name" => {
                let value = iter
                    .next()
                    .with_context(|| format!("missing value for {flag}"))?
                    .clone();
                let slot = match flag.as_str() {
                    "--prefix" => &mut prefix,
                    "--sha256" => &mut sha,
                    "--relay" => &mut relay,
                    "--root" => &mut root,
                    _ => &mut name,
                };
                ensure!(slot.is_none(), "duplicate {flag}");
                *slot = Some(value);
            }
            _ => anyhow::bail!("unknown install option {flag}"),
        }
    }
    let prefix = prefix_path(Path::new(&prefix.context("missing --prefix")?))?;
    let opts = LocalOptions::parse(&local)?;
    let cfg = Launch {
        version: 1,
        relay: validate_relay(&relay.context("missing --relay")?, opts.allow_remote_https)?
            .to_string(),
        root: canonical_root(Path::new(&root.context("missing --root")?))?,
        name: name.context("missing --name")?,
        sha256: validate_digest(&sha.context("missing --sha256")?)?,
        allow_write: opts.allow_write,
        allow_remote_https: opts.allow_remote_https,
        commands: opts.commands,
    };
    validate_config(&cfg, &prefix)?;
    Ok((prefix, cfg, reinstall))
}
pub fn install(args: &[String]) -> Result<()> {
    nonroot()?;
    let (prefix, cfg, reinstall) = installation_args(args)?;
    // Open the executable inode actually running, not a path that may have
    // been replaced since process start. Verify before making any changes.
    let mut source = File::open("/proc/self/exe").context("Linux /proc/self/exe is required")?;
    ensure!(
        copy_hash(&mut source, None)? == cfg.sha256,
        "artifact checksum mismatch; nothing installed"
    );
    if reinstall {
        let old = get_config(&prefix)?;
        ensure!(
            old == cfg,
            "reinstall requires exactly the same verified artifact and local authorization"
        );
        let _lock = lock_state(&prefix, &old, false)?;
        ensure!(
            matches!(fs::symlink_metadata(prefix.join(BINARY)),Err(ref e) if e.kind()==std::io::ErrorKind::NotFound),
            "reinstall requires a previously removed executable"
        );
        publish(&prefix, BINARY, 0o700, |out| {
            ensure!(
                copy_hash(&mut source, Some(out))? == cfg.sha256,
                "artifact changed before copy"
            );
            Ok(())
        })?;
    } else {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&prefix)
            .context("installation prefix must not already exist")?;
        let _lock = lock_state(&prefix, &cfg, true)?;
        let bytes = serde_json::to_vec_pretty(&cfg)?;
        ensure!(
            bytes.len() as u64 <= MAX_CONFIG,
            "launch configuration too large"
        );
        publish(&prefix, CONFIG, 0o600, |f| {
            f.write_all(&bytes)?;
            Ok(())
        })?;
        publish(&prefix, BINARY, 0o700, |out| {
            ensure!(
                copy_hash(&mut source, Some(out))? == cfg.sha256,
                "artifact changed before copy"
            );
            Ok(())
        })?;
        File::open(prefix.parent().context("prefix parent")?)?.sync_all()?;
    }
    println!(
        "Verified agent installed at {}. Run its remote subcommand to pair or reconnect. No device was started.",
        prefix.join(BINARY).display()
    );
    Ok(())
}
fn selected_prefix(args: &[String]) -> Result<PathBuf> {
    match args {
        [] => prefix_path(
            std::env::current_exe()?
                .parent()
                .context("executable parent")?,
        ),
        [flag, prefix] if flag == "--prefix" => prefix_path(Path::new(prefix)),
        _ => anyhow::bail!("expected only optional --prefix ABS"),
    }
}
pub fn remote(args: &[String]) -> Result<Remote> {
    nonroot()?;
    let prefix = selected_prefix(args)?;
    let cfg = get_config(&prefix)?;
    // Hold state lock through verification AND the entire running device.
    let store = lock_state(&prefix, &cfg, false)?;
    let bin = verify_binary(&prefix, &cfg)?;
    let running = File::open("/proc/self/exe")?.metadata()?;
    let installed = bin.metadata()?;
    ensure!(
        running.dev() == installed.dev() && running.ino() == installed.ino(),
        "remote must be invoked using the installed executable"
    );
    Ok(Remote {
        args: cfg.args(&prefix)?,
        store,
    })
}
pub fn uninstall(args: &[String]) -> Result<()> {
    nonroot()?;
    let prefix = selected_prefix(args)?;
    let cfg = get_config(&prefix)?;
    let _lock = lock_state(&prefix, &cfg, false)?;
    let path = prefix.join(BINARY);
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            verify_binary(&prefix, &cfg)?;
            fs::remove_file(&path)?;
            File::open(&prefix)?.sync_all()?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    println!(
        "Installed executable removed. Private launch/state files are kept; server authorization is unchanged. Revoke the device from its dashboard if desired. No other files were removed."
    );
    Ok(())
}
fn unit_arg(raw: &str) -> Result<String> {
    // systemd rejects certain special characters even inside a quoted
    // executable path after specifier expansion. Restrict generated service
    // paths to a verified conservative alphabet; arbitrary UTF-8 paths can
    // still be used directly through the installed foreground remote command.
    ensure!(raw.starts_with('/') && raw.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'/'|b'.'|b'_'|b'-'|b' ')),
        "systemd service paths must use ASCII letters, digits, slash, dot, underscore, hyphen or space; choose a service-safe prefix or run remote in the foreground");
    Ok(format!(r#""{raw}""#))
}
pub fn service(args: &[String]) -> Result<()> {
    nonroot()?;
    let prefix = selected_prefix(args)?;
    let cfg = get_config(&prefix)?;
    let binary = unit_arg(text_path(&prefix.join(BINARY))?)?;
    let dir = unit_arg(text_path(&prefix)?)?;
    verify_binary(&prefix, &cfg)?;
    println!(
        "[Unit]\nDescription=AI Commander independent device agent\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart={binary} remote --prefix {dir}\nRestart=no\nUMask=0077\nNoNewPrivileges=true\nKillMode=control-group\nTimeoutStopSec=30\n\n[Install]\nWantedBy=default.target"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn digest_requires_exact_hex() {
        assert!(validate_digest("abcd").is_err());
        assert_eq!(validate_digest(&"AB".repeat(32)).unwrap(), "ab".repeat(32));
    }
    #[test]
    fn unit_argument_rejects_unrepresentable_executable_paths() {
        assert_eq!(unit_arg("/a path/bin").unwrap(), r#""/a path/bin""#);
        for bad in [
            "/a%path", "/a$path", "/a\\path", "/a\"path", "/a\npath", "relative", "/中文",
        ] {
            assert!(unit_arg(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn rejects_overlapping_prefix_and_root() {
        assert!(separated(Path::new("/a/b"), Path::new("/a")).is_err());
        assert!(separated(Path::new("/a"), Path::new("/a/b")).is_err());
        assert!(separated(Path::new("/a/b"), Path::new("/a/c")).is_ok());
    }
}
