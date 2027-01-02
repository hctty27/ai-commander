// User-local installer for an already-obtained, independently verified static
// agent artifact. No downloads, sudo, daemon spawning, or server mutations.
#[cfg(target_os = "linux")]
use super::run_os_user_runtime;
use super::{
    LaunchRoot, LocalOptions, OsUserOperation, canonical_launch_roots, confirm_os_user_pair_logout,
    create_linux_root_receipt, create_os_user_receipt, deserialize_os_user_receipt,
    launch_root_flags, launch_version, perform_os_user_pair, print_os_user_pair_status,
    query_os_user_pair_status, require_restricted_launch, validate_dormant_os_user_receipt,
    validate_installed_scope, validate_intended_launch_scope, validate_launch_version,
    validate_name, validate_relay, verify_os_user_pair,
};
use ai_commander::{
    agent_state::{OsUserPairRecord, Store},
    local_policy::os_user::{LegacyScope, OsUserReceiptV3},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::Arc,
};
const BINARY: &str = "agent";
const CONFIG: &str = "launch.json";
const STATE: &str = "state";
const UPGRADE: &str = ".upgrade.json";
const MAX_BINARY: u64 = 512 * 1024 * 1024;
const MAX_CONFIG: u64 = 2 * 1024 * 1024;
pub const HELP: &str = "Local installation (Linux x86_64, same locally confirmed account):\n  agent install --prefix ABS --sha256 HEX --relay URL --root ABS --name NAME [--allow-write] [--allow-remote-https] [--allow-command EXACT_COMMAND]... [--review-command EXACT_COMMAND]... [--allow-root-read ABS_DIR | --allow-root-write ABS_DIR]... [--reinstall]\n  agent upgrade --prefix ABS --sha256 HEX [--from-sha256 HEX] # stopped device, verified replacement; retry same artifact after interruption\n  installed-agent remote [--prefix ABS]\n  installed-agent remote --logout [--prefix ABS]\n  agent service [--prefix ABS]       # print systemd user unit only\n  agent service --system [--prefix ABS] # print system boot unit after foreground pairing, no system changes\n  agent uninstall [--prefix ABS]     # remove verified executable only; keep state and authorization\nVerify the artifact checksum independently before executing it. Loopback by default; named HTTPS requires explicit local opt-in.";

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    additional_roots: Vec<LaunchRoot>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_os_user_receipt"
    )]
    os_user_grant: Option<OsUserReceiptV3>,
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
// Root is admitted only by the distinct Linux-root receipt. Ordinary legacy
// install, upgrade, uninstall, direct launch and service commands retain their
// prior nonroot guard. An installed root profile may never run under another UID.
fn local_root_identity() -> Result<()> {
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "this installer is for Linux x86_64"
    );
    ensure!(
        unsafe {
            libc::getuid() == 0
                && libc::geteuid() == 0
                && libc::getgid() == 0
                && libc::getegid() == 0
        },
        "Linux-root installation requires the actual root account"
    );
    Ok(())
}
fn root_trusted_ancestors(path: &Path) -> Result<()> {
    local_root_identity()?;
    // Root service/executable state must never be reachable via an ancestor
    // modifiable by an ordinary account. Canonical spelling checked separately.
    ensure!(
        path.is_absolute(),
        "root installation path must be absolute"
    );
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        ensure!(
            metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == 0
                && metadata.permissions().mode() & 0o022 == 0,
            "unsafe root installation path ancestor"
        );
    }
    Ok(())
}
fn local_profile_guard(config: &Launch) -> Result<()> {
    if config
        .os_user_grant
        .as_ref()
        .is_some_and(OsUserReceiptV3::is_linux_root)
    {
        ensure!(
            config.version == 4,
            "root receipt requires Linux-root launch"
        );
        local_root_identity()
    } else {
        nonroot()
    }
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
    if unsafe { libc::geteuid() } == 0 {
        ensure!(p == raw, "root installation path must be canonical");
        root_trusted_ancestors(&parent)?;
    }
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
    let metadata = f.metadata()?;
    private(&metadata, false)?;
    ensure!(
        metadata.nlink() == 1,
        "installation file must have a single link"
    );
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
    require_restricted_launch(config.version, config.os_user_grant.as_ref())?;
    validate_launch_version(config.version, &config.additional_roots)?;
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
        require_restricted_launch(self.version, self.os_user_grant.as_ref())?;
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
        for command in &self.review_commands {
            flags.push("--review-command".into());
            flags.push(command.clone());
        }
        launch_root_flags(&self.additional_roots, &mut flags)?;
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
fn lock_primary_state(prefix: &Path, config: &Launch, create: bool) -> Result<Arc<Store>> {
    let state = prefix.join(STATE);
    if !create {
        private(&fs::symlink_metadata(&state)?, true)?;
    }
    Ok(Arc::new(Store::open_for_root(&state, &config.root)?))
}
fn lock_state(prefix: &Path, config: &Launch, create: bool) -> Result<Arc<Store>> {
    let store = lock_primary_state(prefix, config, create)?;
    validate_installed_scope(
        prefix,
        &config.root,
        config.allow_write,
        &config.additional_roots,
        &config.commands,
        &config.review_commands,
        &store,
    )?;
    Ok(store)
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
            "--allow-write"
            | "--allow-remote-https"
            | "--confirm-os-user-access"
            | "--confirm-linux-root-access" => local.push(flag.clone()),
            "--access-mode" => {
                local.push(flag.clone());
                local.push(iter.next().context("missing access mode")?.clone());
            }
            "--allow-command" | "--review-command" => {
                local.push(flag.clone());
                local.push(iter.next().context("missing exact command")?.clone());
            }
            "--allow-root-read" | "--allow-root-write" => {
                local.push(flag.clone());
                local.push(
                    iter.next()
                        .context("missing absolute additional root")?
                        .clone(),
                );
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
    ensure!(
        !(opts.os_user_access || opts.linux_root_access) || !reinstall,
        "OS-user consent requires a fresh installation; no reinstall or migration"
    );
    let additional_roots = canonical_launch_roots(opts.additional_roots)?;
    let relay =
        validate_relay(&relay.context("missing --relay")?, opts.allow_remote_https)?.to_string();
    let root = canonical_root(Path::new(&root.context("missing --root")?))?;
    let os_user_grant = if opts.os_user_access {
        Some(create_os_user_receipt(&root, &relay)?)
    } else if opts.linux_root_access {
        local_root_identity()?;
        Some(create_linux_root_receipt(&root, &relay)?)
    } else {
        None
    };
    let cfg = Launch {
        version: os_user_grant
            .as_ref()
            .map(|receipt| receipt.launch_version() as u32)
            .unwrap_or_else(|| launch_version(&additional_roots)),
        relay,
        root,
        name: name.context("missing --name")?,
        sha256: validate_digest(&sha.context("missing --sha256")?)?,
        allow_write: opts.allow_write,
        allow_remote_https: opts.allow_remote_https,
        commands: opts.commands,
        review_commands: opts.review_commands,
        additional_roots,
        os_user_grant,
    };
    local_profile_guard(&cfg)?;
    if cfg.os_user_grant.is_some() {
        validate_dormant_config(&cfg)?;
    } else {
        validate_intended_launch_scope(&prefix, &cfg.root, &cfg.additional_roots)?;
        validate_config(&cfg, &prefix)?;
    }
    Ok((prefix, cfg, reinstall))
}
fn validate_dormant_config(config: &Launch) -> Result<()> {
    local_profile_guard(config)?;
    let receipt = config
        .os_user_grant
        .as_ref()
        .context("missing local OS-user receipt")?;
    ensure!(
        validate_relay(&config.relay, config.allow_remote_https)?.as_str() == config.relay,
        "relay must use canonical URL"
    );
    validate_name(&config.name)?;
    ensure!(
        validate_digest(&config.sha256)? == config.sha256,
        "invalid stored checksum"
    );
    validate_dormant_os_user_receipt(
        config.version,
        receipt,
        &config.root,
        &config.relay,
        LegacyScope {
            allow_write: config.allow_write,
            commands: config.commands.len(),
            review_commands: config.review_commands.len(),
            additional_roots: config.additional_roots.len(),
        },
    )
}

fn dormant_open_at(
    parent: &File,
    name: &std::ffi::CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> Result<File> {
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn dormant_publish_at(
    prefix: &File,
    filename: &str,
    mode: libc::mode_t,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let temp = CString::new(format!(".install-{}.tmp", uuid::Uuid::new_v4()))?;
    let destination = CString::new(filename)?;
    let mut file = dormant_open_at(
        prefix,
        &temp,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        mode,
    )?;
    let same_named = |name: &std::ffi::CStr, expected: &fs::Metadata| -> Result<()> {
        let named = dormant_open_at(
            prefix,
            name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0,
        )?;
        let metadata = named.metadata()?;
        private(&metadata, false)?;
        ensure!(
            metadata.dev() == expected.dev() && metadata.ino() == expected.ino(),
            "dormant installation file identity changed"
        );
        Ok(())
    };
    let result = (|| {
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        write(&mut file)?;
        file.sync_all()?;
        let expected = file.metadata()?;
        ensure!(
            expected.nlink() == 1,
            "dormant temporary file acquired extra link"
        );
        private(&expected, false)?;
        same_named(&temp, &expected)?;
        let fd = prefix.as_raw_fd();
        if unsafe { libc::linkat(fd, temp.as_ptr(), fd, destination.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        same_named(&destination, &expected)?;
        same_named(&temp, &expected)?;
        if unsafe { libc::unlinkat(fd, temp.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        ensure!(
            file.metadata()?.nlink() == 1,
            "dormant published file acquired extra link"
        );
        same_named(&destination, &expected)?;
        prefix.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        if let Ok(expected) = file.metadata() {
            if same_named(&temp, &expected).is_ok() {
                let _ = unsafe { libc::unlinkat(prefix.as_raw_fd(), temp.as_ptr(), 0) };
            }
        }
    }
    result
}

// This fresh install creates no state, credentials, capabilities, or
// network connection. Hold the actual ordinary cwd identity while publishing
// the private receipt/executable; cwd is not an authorization root.
fn install_dormant(prefix: &Path, config: &Launch, source: &mut File) -> Result<()> {
    validate_dormant_config(config)?;
    let anchor = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&config.root)?;
    let check_anchor = || -> Result<()> {
        let held = anchor.metadata()?;
        let named = fs::symlink_metadata(&config.root)?;
        ensure!(
            named.is_dir() && held.dev() == named.dev() && held.ino() == named.ino(),
            "OS-user working directory changed"
        );
        Ok(())
    };
    check_anchor()?;
    let bytes = serde_json::to_vec_pretty(config)?;
    ensure!(
        bytes.len() as u64 <= MAX_CONFIG,
        "launch configuration too large"
    );
    let parent = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(prefix.parent().context("prefix parent")?)?;
    let name = CString::new(prefix.file_name().context("prefix name")?.as_bytes())?;
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("installation prefix must not already exist");
    }
    let prefix_dir = dormant_open_at(
        &parent,
        &name,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )?;
    let check_prefix = || -> Result<()> {
        if config.version == 4 {
            root_trusted_ancestors(prefix)?;
        }
        let held = prefix_dir.metadata()?;
        let named = fs::symlink_metadata(prefix)?;
        private(&held, true)?;
        private(&named, true)?;
        ensure!(
            held.permissions().mode() & 0o777 == 0o700,
            "dormant installation prefix must be owner-only mode 0700"
        );
        ensure!(
            held.dev() == named.dev() && held.ino() == named.ino(),
            "dormant installation prefix identity changed"
        );
        Ok(())
    };
    check_anchor()?;
    check_prefix()?;
    dormant_publish_at(&prefix_dir, CONFIG, 0o600, |f| {
        f.write_all(&bytes)?;
        Ok(())
    })?;
    check_prefix()?;
    dormant_publish_at(&prefix_dir, BINARY, 0o700, |out| {
        ensure!(
            copy_hash(source, Some(out))? == config.sha256,
            "artifact changed before copy"
        );
        Ok(())
    })?;
    check_anchor()?;
    check_prefix()?;
    parent.sync_all()?;
    println!(
        "Verified dormant OS-user installation. No state, credential or device was started; trusted relay grant required."
    );
    Ok(())
}

fn dormant_absent_at(prefix: &File, name: &str) -> Result<bool> {
    let name = CString::new(name)?;
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    let status = unsafe {
        libc::fstatat(
            prefix.as_raw_fd(),
            name.as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if status == 0 {
        return Ok(false);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::NotFound {
        Ok(true)
    } else {
        Err(error.into())
    }
}

fn dormant_named_private(prefix: &File, name: &str, mode: u32) -> Result<File> {
    let file = dormant_open_at(
        prefix,
        &CString::new(name)?,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    )?;
    let m = file.metadata()?;
    private(&m, false)?;
    ensure!(
        m.nlink() == 1 && m.permissions().mode() & 0o777 == mode,
        "invalid private installed file"
    );
    Ok(file)
}
fn dormant_same_named(prefix: &File, name: &str, old: &File, mode: u32) -> Result<()> {
    let m = dormant_named_private(prefix, name, mode)?.metadata()?;
    let expected = old.metadata()?;
    ensure!(
        m.dev() == expected.dev() && m.ino() == expected.ino(),
        "installed file identity changed"
    );
    Ok(())
}
fn dormant_remove_named(prefix: &File, name: &str, old: &File, mode: u32) -> Result<()> {
    dormant_same_named(prefix, name, old, mode)?;
    let name = CString::new(name)?;
    ensure!(
        unsafe { libc::unlinkat(prefix.as_raw_fd(), name.as_ptr(), 0) } == 0,
        "could not safely remove verified private entry"
    );
    prefix.sync_all()?;
    Ok(())
}
fn dormant_replace_named(
    prefix: &File,
    name: &str,
    old: &File,
    mode: u32,
    write: impl FnOnce(&mut File) -> Result<()>,
    recheck: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let temp = format!(".replace-{}.tmp", uuid::Uuid::new_v4());
    dormant_publish_at(prefix, &temp, mode, write)?;
    let staged = dormant_named_private(prefix, &temp, mode)?;
    let result = (|| {
        recheck()?;
        dormant_same_named(prefix, name, old, mode)?;
        dormant_same_named(prefix, &temp, &staged, mode)?;
        let temp_name = CString::new(temp.as_str())?;
        let target = CString::new(name)?;
        let fd = prefix.as_raw_fd();
        ensure!(
            unsafe { libc::renameat(fd, temp_name.as_ptr(), fd, target.as_ptr()) } == 0,
            "could not atomically replace verified private entry"
        );
        dormant_same_named(prefix, name, &staged, mode)?;
        prefix.sync_all()?;
        Ok(())
    })();
    if result.is_err() && dormant_same_named(prefix, &temp, &staged, mode).is_ok() {
        let _ = dormant_remove_named(prefix, &temp, &staged, mode);
    }
    result
}
fn dormant_backup_pair(prefix: &File, bytes: &[u8]) -> Result<()> {
    let backup = format!(".revoked-pair-{}.json", uuid::Uuid::new_v4());
    dormant_publish_at(prefix, &backup, 0o600, |f| {
        f.write_all(bytes)?;
        Ok(())
    })
}
pub(super) fn dormant_pair_operation(raw_prefix: &Path, operation: OsUserOperation) -> Result<()> {
    let status_only = operation == OsUserOperation::PairStatus;
    if unsafe { libc::geteuid() } == 0 {
        local_root_identity()?;
    } else {
        nonroot()?;
    }
    let prefix = prefix_path(raw_prefix)?;
    if unsafe { libc::geteuid() } == 0 {
        root_trusted_ancestors(&prefix)?;
    }
    let prefix_dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&prefix)?;
    let check_named = || -> Result<()> {
        if unsafe { libc::geteuid() } == 0 {
            root_trusted_ancestors(&prefix)?;
        }
        let held = prefix_dir.metadata()?;
        let named = fs::symlink_metadata(&prefix)?;
        private(&held, true)?;
        private(&named, true)?;
        ensure!(
            held.permissions().mode() & 0o777 == 0o700
                && held.dev() == named.dev()
                && held.ino() == named.ino(),
            "dormant installation prefix identity changed"
        );
        Ok(())
    };
    check_named()?;
    // Serialize local pairing attempts without creating a lock/state file.
    if !status_only {
        ensure!(
            unsafe { libc::flock(prefix_dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "another process is pairing or running this installation; stop it locally first"
        );
    }
    // Status takes no write lock: it only reads held immutable files and
    // revalidates exact identity/bytes before returning the remote status.
    const PAIR: &str = "os-user-pair.json";
    let pair_present = !dormant_absent_at(&prefix_dir, PAIR)?;
    match operation {
        OsUserOperation::Pair => ensure!(!pair_present, "fresh pairing requires no existing pair"),
        OsUserOperation::PairStatus | OsUserOperation::LogoutPair | OsUserOperation::RepairPair => {
            ()
        }
        _ => ensure!(pair_present, "missing verified pair record"),
    }
    let check_absent = || -> Result<()> {
        for name in [STATE, UPGRADE] {
            ensure!(
                dormant_absent_at(&prefix_dir, name)?,
                "fresh dormant pairing requires no existing pair record, state, or upgrade"
            );
        }
        ensure!(
            dormant_absent_at(&prefix_dir, PAIR)? != pair_present,
            "pair presence changed during operation"
        );
        Ok(())
    };
    check_absent()?;
    let open_named = |name: &str| -> Result<File> {
        dormant_open_at(
            &prefix_dir,
            &CString::new(name)?,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0,
        )
    };
    let mut launch = open_named(CONFIG)?;
    let launch_metadata = launch.metadata()?;
    private(&launch_metadata, false)?;
    ensure!(
        launch_metadata.nlink() == 1 && launch_metadata.permissions().mode() & 0o777 == 0o600,
        "invalid private dormant launch file"
    );
    let mut bytes = Vec::new();
    (&mut launch).take(MAX_CONFIG + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_CONFIG,
        "launch configuration exceeds size bound"
    );
    let config: Launch = serde_json::from_slice(&bytes).context("invalid launch configuration")?;
    validate_dormant_config(&config)?;
    let receipt = config
        .os_user_grant
        .as_ref()
        .context("missing local OS-user receipt")?;
    let anchor = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&config.root)?;
    let check_anchor = || -> Result<()> {
        let held = anchor.metadata()?;
        let named = fs::symlink_metadata(&config.root)?;
        ensure!(
            named.is_dir() && held.dev() == named.dev() && held.ino() == named.ino(),
            "OS-user working directory changed"
        );
        Ok(())
    };
    let mut binary = open_named(BINARY)?;
    let binary_metadata = binary.metadata()?;
    let check_binary_identity = |file: &File| -> Result<()> {
        let named = open_named(BINARY)?.metadata()?;
        let actual = File::open("/proc/self/exe")?.metadata()?;
        let held = file.metadata()?;
        private(&held, false)?;
        ensure!(
            held.nlink() == 1
                && held.permissions().mode() & 0o777 == 0o700
                && held.dev() == binary_metadata.dev()
                && held.ino() == binary_metadata.ino()
                && held.dev() == named.dev()
                && held.ino() == named.ino()
                && held.dev() == actual.dev()
                && held.ino() == actual.ino(),
            "pairing requires the actual installed executable"
        );
        Ok(())
    };
    let check_binary = |file: &mut File| -> Result<()> {
        check_binary_identity(file)?;
        ensure!(
            copy_hash(file, None)? == config.sha256,
            "installed executable checksum mismatch"
        );
        Ok(())
    };
    let check_launch = || -> Result<()> {
        let mut named = open_named(CONFIG)?;
        let metadata = named.metadata()?;
        private(&metadata, false)?;
        ensure!(
            metadata.nlink() == 1
                && metadata.permissions().mode() & 0o777 == 0o600
                && metadata.dev() == launch_metadata.dev()
                && metadata.ino() == launch_metadata.ino(),
            "dormant launch identity changed"
        );
        let mut current = Vec::new();
        (&mut named)
            .take(MAX_CONFIG + 1)
            .read_to_end(&mut current)?;
        ensure!(current == bytes, "dormant launch changed during pairing");
        validate_dormant_config(&config)
    };
    check_anchor()?;
    check_binary(&mut binary)?;
    check_launch()?;
    let base = validate_relay(&config.relay, config.allow_remote_https)?;
    if pair_present {
        let read_pair = || -> Result<(File, Vec<u8>)> {
            let mut file = open_named(PAIR)?;
            let metadata = file.metadata()?;
            private(&metadata, false)?;
            ensure!(
                metadata.nlink() == 1 && metadata.permissions().mode() & 0o777 == 0o600,
                "invalid private dormant pair record"
            );
            let mut bytes = Vec::new();
            (&mut file).take(8193).read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() <= 8192,
                "dormant pair record exceeds size bound"
            );
            Ok((file, bytes))
        };
        let (held_pair, original_pair) = read_pair()?;
        let paired: OsUserPairRecord = serde_json::from_slice(&original_pair)
            .map_err(|_| anyhow::anyhow!("invalid dormant pair record"))?;
        paired.validate_local_binding(receipt)?;
        let recheck = || -> Result<()> {
            check_named()?;
            check_anchor()?;
            check_binary_identity(&binary)?;
            check_launch()?;
            check_absent()?;
            let (named_pair, current_pair) = read_pair()?;
            let held = held_pair.metadata()?;
            let named = named_pair.metadata()?;
            ensure!(
                held.dev() == named.dev()
                    && held.ino() == named.ino()
                    && original_pair == current_pair,
                "dormant pair record changed during negotiation"
            );
            Ok(())
        };
        #[cfg(target_os = "linux")]
        if matches!(
            operation,
            OsUserOperation::WebUpdates(_) | OsUserOperation::WebUpdateStatus
        ) {
            use ai_commander::agent_state::{
                WEB_UPDATE_CONSENT_FILE as name, WEB_UPDATE_CONSENT_LIMIT as limit,
            };
            recheck()?;
            if let OsUserOperation::WebUpdates(enabled) = operation {
                let bytes = paired.web_update_decision(enabled)?;
                let write = |out: &mut File| -> Result<()> {
                    out.write_all(&bytes)?;
                    Ok(())
                };
                if dormant_absent_at(&prefix_dir, name)? {
                    dormant_publish_at(&prefix_dir, name, 0o600, write)?;
                } else {
                    let (old, previous) = dormant_read_small(&prefix_dir, name, 0o600, limit)?;
                    if previous != bytes {
                        dormant_replace_named(&prefix_dir, name, &old, 0o600, write, recheck)?;
                    }
                }
                let (saved, actual) = dormant_read_small(&prefix_dir, name, 0o600, limit)?;
                dormant_same_named(&prefix_dir, name, &saved, 0o600)?;
                ensure!(actual == bytes, "web update permission not saved");
            }
            let allowed = paired.web_updates_allowed(&prefix);
            recheck()?;
            if let OsUserOperation::WebUpdates(enabled) = operation {
                ensure!(
                    allowed == enabled,
                    "web update permission could not be verified"
                );
            }
            println!(
                "Web updates: {}.",
                if allowed { "enabled" } else { "disabled" }
            );
            return Ok(());
        }
        if operation == OsUserOperation::PairStatus {
            let revoked = query_os_user_pair_status(base, &paired)?;
            recheck()?;
            check_binary(&mut binary)?;
            print_os_user_pair_status(Some(revoked));
            return Ok(());
        }
        if operation == OsUserOperation::LogoutPair {
            recheck()?;
            confirm_os_user_pair_logout(base, &paired)?;
            recheck()?;
            let mut current_binary = open_named(BINARY)?;
            check_binary(&mut current_binary)?;
            dormant_backup_pair(&prefix_dir, &original_pair)?;
            recheck()?;
            dormant_remove_named(&prefix_dir, PAIR, &held_pair, 0o600)?;
            check_named()?;
            ensure!(
                dormant_absent_at(&prefix_dir, PAIR)?,
                "local pair removal not confirmed"
            );
            println!(
                "Verified OS-user device revocation and local unpair. Existing local consent retained."
            );
            return Ok(());
        }
        if operation == OsUserOperation::RepairPair {
            ensure!(
                query_os_user_pair_status(base.clone(), &paired)?,
                "existing device is still paired; explicitly logout first"
            );
            recheck()?;
            let replacement = perform_os_user_pair(base.clone(), &config.name, receipt)?;
            ensure!(
                replacement.device_id() != paired.device_id(),
                "repair must use a distinct newly approved device"
            );
            verify_os_user_pair(base, receipt, &replacement)?;
            recheck()?;
            let replacement_bytes = replacement.private_bytes(receipt)?;
            dormant_backup_pair(&prefix_dir, &original_pair)?;
            let mut current_binary = open_named(BINARY)?;
            check_binary(&mut current_binary)?;
            dormant_replace_named(
                &prefix_dir,
                PAIR,
                &held_pair,
                0o600,
                |out| {
                    out.write_all(&replacement_bytes)?;
                    Ok(())
                },
                recheck,
            )?;
            let (_, current_pair) = read_pair()?;
            ensure!(
                current_pair == replacement_bytes,
                "repaired pair record mismatch"
            );
            check_named()?;
            check_launch()?;
            println!(
                "Verified OS-user pairing repaired. Existing local consent retained; native runtime remains stopped."
            );
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if let Some(mode) = operation.runtime_mode() {
            if mode != ai_commander::full_runtime_client::RuntimeMode::Probe
                && ai_commander::auto_update::recover_incomplete(&prefix)?
            {
                // Recovery replaced the mapped executable and launch receipt.
                // Re-enter the verified original runtime from disk rather than
                // continuing with stale hashes/handles from the failed image.
                let resume = mode == ai_commander::full_runtime_client::RuntimeMode::Resume;
                drop(held_pair);
                drop(binary);
                drop(prefix_dir);
                return ai_commander::auto_update::exec_resume(&prefix, resume);
            }
            let local = ai_commander::full_runtime_client::ValidatedOsUserLaunch::from_installed(
                config.version,
                receipt,
                &config.root,
                receipt.relay_origin(),
                LegacyScope {
                    allow_write: config.allow_write,
                    commands: config.commands.len(),
                    review_commands: config.review_commands.len(),
                    additional_roots: config.additional_roots.len(),
                },
                &prefix,
            )?;
            run_os_user_runtime(base, local, &paired, recheck, mode)?;
            // The updater owns the pending journal during its bounded probe.
            // A probe must exit once after the real readiness handshake; applying
            // the same journal here recursively spawns more probes and prevents
            // the parent from committing or rolling back its own transaction.
            if mode != ai_commander::full_runtime_client::RuntimeMode::Probe
                && ai_commander::auto_update::has_pending_update(&prefix)
            {
                let resume = mode == ai_commander::full_runtime_client::RuntimeMode::Resume;
                drop(held_pair);
                drop(binary);
                drop(prefix_dir);
                match ai_commander::auto_update::apply_update_with_probe(
                    &prefix,
                    ai_commander::auto_update::run_readiness_probe,
                )? {
                    ai_commander::auto_update::ApplyResult::Applied { version, sequence } => {
                        println!("Updated to {version} (sequence {sequence}); restarting.");
                    }
                    ai_commander::auto_update::ApplyResult::RolledBack { reason } => {
                        eprintln!("Update rolled back to previous version: {reason}");
                    }
                }
                return ai_commander::auto_update::exec_resume(&prefix, resume);
            }
            check_binary(&mut binary)?;
            return Ok(());
        }
        verify_os_user_pair(base, receipt, &paired)?;
        recheck()?;
        check_binary(&mut binary)?;
        println!("Dormant grant verified. Device remains inactive; no tool access was enabled.");
        return Ok(());
    }
    if matches!(
        operation,
        OsUserOperation::PairStatus | OsUserOperation::LogoutPair
    ) {
        check_named()?;
        check_launch()?;
        check_binary(&mut binary)?;
        check_absent()?;
        print_os_user_pair_status(None);
        return Ok(());
    }
    let paired = perform_os_user_pair(base.clone(), &config.name, receipt)?;
    if operation == OsUserOperation::RepairPair {
        verify_os_user_pair(base, receipt, &paired)?;
    }
    // Revalidate local consent and actual held objects before recording the
    // owner-approved dormant credential. Never enter the ordinary Store.
    check_named()?;
    check_anchor()?;
    check_binary(&mut binary)?;
    check_launch()?;
    check_absent()?;
    let pair_bytes = paired.private_bytes(receipt)?;
    dormant_publish_at(&prefix_dir, PAIR, 0o600, |out| {
        out.write_all(&pair_bytes)?;
        Ok(())
    })?;
    check_named()?;
    if operation == OsUserOperation::RepairPair {
        println!(
            "Verified OS-user pairing repaired. Existing local consent retained; native runtime remains stopped."
        );
    } else {
        println!(
            "Verified dormant pairing receipt saved. No device connection or tool access was enabled."
        );
    }
    Ok(())
}

pub fn install(args: &[String]) -> Result<()> {
    let (prefix, cfg, reinstall) = installation_args(args)?;
    // Open the executable inode actually running, not a path that may have
    // been replaced since process start. Verify before making any changes.
    let mut source = File::open("/proc/self/exe").context("Linux /proc/self/exe is required")?;
    ensure!(
        copy_hash(&mut source, None)? == cfg.sha256,
        "artifact checksum mismatch; nothing installed"
    );
    if cfg.os_user_grant.is_some() {
        return install_dormant(&prefix, &cfg, &mut source);
    }
    if reinstall {
        let old = get_config(&prefix)?;
        ensure!(
            old == cfg,
            "reinstall requires exactly the same verified artifact and local authorization"
        );
        let _lock = lock_state(&prefix, &old, false)?;
        ensure_idle_upgrade(&prefix)?;
        ensure!(
            get_config(&prefix)? == old,
            "launch configuration changed before lock"
        );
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
// Upgrades need two separately durable replacements. Publish a private
// recovery record first; normal lifecycle operations refuse it. Retrying the
// same independently verified artifact completes any authorized partial state.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpgradeJournal {
    old: Launch,
    new_sha256: String,
}
fn journal_exists(prefix: &Path) -> Result<bool> {
    match fs::symlink_metadata(prefix.join(UPGRADE)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn ensure_idle_upgrade(prefix: &Path) -> Result<()> {
    ensure!(
        !journal_exists(prefix)?,
        "interrupted upgrade: retry upgrade with the same verified artifact before other lifecycle operations"
    );
    Ok(())
}
fn read_journal(prefix: &Path) -> Result<UpgradeJournal> {
    let mut buf = Vec::new();
    open_private(&prefix.join(UPGRADE))?
        .take(MAX_CONFIG + 1025)
        .read_to_end(&mut buf)?;
    ensure!(
        buf.len() as u64 <= MAX_CONFIG + 1024,
        "upgrade journal exceeds size bound"
    );
    let journal: UpgradeJournal = serde_json::from_slice(&buf)?;
    validate_config(&journal.old, prefix)?;
    ensure!(
        validate_digest(&journal.new_sha256)? == journal.new_sha256
            && journal.new_sha256 != journal.old.sha256,
        "invalid upgrade journal digest"
    );
    Ok(journal)
}
fn same_inode(p: &Path, f: &File) -> Result<()> {
    let path = fs::symlink_metadata(p)?;
    let opened = f.metadata()?;
    private(&path, false)?;
    ensure!(
        path.nlink() == 1
            && opened.nlink() == 1
            && path.dev() == opened.dev()
            && path.ino() == opened.ino(),
        "installation file changed during operation"
    );
    Ok(())
}
fn replace_verified(
    prefix: &Path,
    filename: &str,
    old: Option<&File>,
    mode: u32,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let temp = prefix.join(format!(".upgrade-{}.tmp", uuid::Uuid::new_v4()));
    let dest = prefix.join(filename);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)?;
    let result = (|| {
        write(&mut file)?;
        file.sync_all()?;
        if let Some(old) = old {
            same_inode(&dest, old)?;
        } else {
            ensure!(!journal_exists(prefix)?, "upgrade journal already exists");
        }
        fs::rename(&temp, &dest)?;
        File::open(prefix)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
const LINUX_V022_AGENT_SHA256: &str =
    "f3a635995410c4e1701c9764a8f921d485f6eef19e72da557909e7017ee49b52";
const LINUX_V023_AGENT_SHA256: &str =
    "aa66bb1028cc3cf4ee67c550f52f998422213fb68b84132ae64d9b2320b4bda9";
const LINUX_V030_AGENT_SHA256: &str =
    "5df29d17b13633af1fce6412f0d661dfda7482d2673e3489f6fa2d2632fe7bcb";
const LINUX_V031_AGENT_SHA256: &str =
    "fc60879ae4ae5aef3b8d147176fb0935d2259e9b3a67b5cdf18438fb5d6d9b87";
const LINUX_V032_AGENT_SHA256: &str =
    "f355f6a891204e984f5015379bd23b3817aa6cbfc4fa4d6d997299999a9f7900";
const LINUX_V033_AGENT_SHA256: &str =
    "79b26c698aab13e86963aa6c7c5e31e148018808c66253951455db4f26fa2fc7";
const LINUX_V034_AGENT_SHA256: &str =
    "833c21fd35bb3c0e996bef0216639058751e516ceedff3d5e3e9e3298ab9c4e9";
const LINUX_V035_AGENT_SHA256: &str =
    "6a05d9bca3bbb5dc5e9046114ed2691dbf21f4e7784ee8e6ddcd489de5cc3ecc";
const LINUX_V036_AGENT_SHA256: &str =
    "1946ec1d57dacb46012bceaf4b5638471983de8c808e8df0b379608b799d11e1";
const LINUX_V037_AGENT_SHA256: &str =
    "b7a3fa9055acb4e95266f15b8e25ae7d77f190e4274e775d64f8366444834710";
const LINUX_V039_AGENT_SHA256: &str =
    "040409d3fe1c5ac038dc8fd798189942db19da3affa4989e560d3cb006a1d026";
const LINUX_V038_AGENT_SHA256: &str =
    "c7ae067e0e6d991c639ffd19399c4eb620b0b75a5fcf044277940798d199d5aa";
// linux-agent-v0.3.10: exact publisher-signed inner Agent digest from the
// official release manifest, verified against the released archive and sums.
const LINUX_V0310_AGENT_SHA256: &str =
    "9ba7b362e2675203667e5f4d4a6ba6abed1071949c74ff0a1b2074e44296e639";
// linux-agent-v0.3.11: exact publisher-signed inner Agent digest, verified
// against the official released archive before admitting this historical pin.
const LINUX_V0311_AGENT_SHA256: &str =
    "2251a323cf86d13ed6d8fc55c219da6eaa4d0eeb54b1cbcdf947af14f8bcefcb";
// linux-agent-v0.4.0: exact publisher-signed inner Agent digest, verified
// against the official released archive before admitting this historical pin.
const LINUX_V040_AGENT_SHA256: &str =
    "ec099381ef956c435c7baa0d6a3cb2dc253555c6e4b032a6f9de9f443d2b0fc8";
// linux-agent-v0.4.1: exact publisher-signed inner Agent digest, verified
// against the official released archive before admitting this historical pin.
const LINUX_V041_AGENT_SHA256: &str =
    "903bbba36b96b64698d4288255baa6d6f8111b69657296d64f74f618844e0744";
// linux-agent-v0.4.2: publisher-signed inner Agent digest verified against
// the official released archive and manifest before this historical pin.
const LINUX_V042_AGENT_SHA256: &str =
    "716aac5c19f80b2621862f052f08bfc2a9f73ccad2fb81e366451f2ae5d49bdb";
// linux-agent-v0.4.3: exact publisher-signed inner Agent digest, verified
// against the official released archive and manifest before admission.
const LINUX_V043_AGENT_SHA256: &str =
    "a8cd1dbd31c67cc03c2f38c399d5ef52ca669ac347e40d6322b2e7716133a6d8";
// linux-agent-v0.5.0: exact publisher-signed inner Agent digest, verified
// against the official released archive and manifest before admission.
const LINUX_V050_AGENT_SHA256: &str =
    "84a0c98cec734997ad62140cf9a99422875945ce4f4150c82103bd18582615c3";
// linux-agent-v0.5.1: independently verified publisher-signed archive
// and exact inner Agent digest; retain all historical source pins.
const LINUX_V051_AGENT_SHA256: &str =
    "1c2222270373ee2b7ba6d113853e151c4dae539e1e3a2304e901744d7dde5e6a";
// linux-agent-v0.5.2: publisher-signed manifest and archive independently
// verified, including the inner executable size and SHA-256.
const LINUX_V052_AGENT_SHA256: &str =
    "bbb9f333bc52767f21e329b38d1c87c486436710901dca830672e38f886902f4";
// linux-agent-v0.6.0: publisher-pinned Ed25519 manifest verified with the
// existing release verifier, including the signed inner executable digest.
const LINUX_V060_AGENT_SHA256: &str =
    "54b6f0fa364cfee664f8c311c4c7e97650a9b8780ba359030181726150434763";
// linux-agent-v0.7.0: exact inner Agent digest from the independently
// verified publisher-signed release manifest and archive (sequence 14680064).
const LINUX_V070_AGENT_SHA256: &str =
    "efdaff826bf06930742d114ccecbf0ecc09368276132e24e6c18e39cbe9515b3";
const OS_PAIR_FILE: &str = "os-user-pair.json";

fn known_os_user_upgrade_source(sha: &str) -> bool {
    matches!(
        sha,
        LINUX_V022_AGENT_SHA256
            | LINUX_V023_AGENT_SHA256
            | LINUX_V030_AGENT_SHA256
            | LINUX_V031_AGENT_SHA256
            | LINUX_V032_AGENT_SHA256
            | LINUX_V033_AGENT_SHA256
            | LINUX_V034_AGENT_SHA256
            | LINUX_V035_AGENT_SHA256
            | LINUX_V036_AGENT_SHA256
            | LINUX_V037_AGENT_SHA256
            | LINUX_V038_AGENT_SHA256
            | LINUX_V039_AGENT_SHA256
            | LINUX_V0310_AGENT_SHA256
            | LINUX_V0311_AGENT_SHA256
            | LINUX_V040_AGENT_SHA256
            | LINUX_V041_AGENT_SHA256
            | LINUX_V042_AGENT_SHA256
            | LINUX_V043_AGENT_SHA256
            | LINUX_V050_AGENT_SHA256
            | LINUX_V051_AGENT_SHA256
            | LINUX_V052_AGENT_SHA256
            | LINUX_V060_AGENT_SHA256
            | LINUX_V070_AGENT_SHA256
    )
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OsUserUpgradePairStamp {
    dev: u64,
    ino: u64,
    sha256: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OsUserUpgradeJournal {
    old: Launch,
    new_sha256: String,
    pair: Option<OsUserUpgradePairStamp>,
}

fn dormant_read_small(prefix: &File, name: &str, mode: u32, limit: u64) -> Result<(File, Vec<u8>)> {
    let mut file = dormant_named_private(prefix, name, mode)?;
    let mut bytes = Vec::new();
    (&mut file).take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "private installed metadata exceeds bound"
    );
    Ok((file, bytes))
}
fn os_user_upgrade_pair_stamp(
    prefix: &File,
    receipt: &OsUserReceiptV3,
) -> Result<Option<OsUserUpgradePairStamp>> {
    if dormant_absent_at(prefix, OS_PAIR_FILE)? {
        return Ok(None);
    }
    let (file, raw) = dormant_read_small(prefix, OS_PAIR_FILE, 0o600, 8192)?;
    let record: OsUserPairRecord = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("invalid protected pair record"))?;
    record.validate_local_binding(receipt)?;
    let m = file.metadata()?;
    dormant_same_named(prefix, OS_PAIR_FILE, &file, 0o600)?;
    Ok(Some(OsUserUpgradePairStamp {
        dev: m.dev(),
        ino: m.ino(),
        sha256: format!("{:x}", Sha256::digest(&raw)),
    }))
}

// Separate v3/v4 stopped upgrade. Lock the same private directory as native
// runtime and preserve exact local receipt and private paired state. Never
// enter the legacy Store or authorize pairing during image replacement.
fn upgrade_os_user(prefix: &Path, digest: &str, from: &str, source: &mut File) -> Result<()> {
    let prefix_dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(prefix)?;
    let check_prefix = || -> Result<()> {
        if unsafe { libc::geteuid() } == 0 {
            root_trusted_ancestors(prefix)?;
        } else {
            nonroot()?;
        }
        let held = prefix_dir.metadata()?;
        let named = fs::symlink_metadata(prefix)?;
        private(&held, true)?;
        private(&named, true)?;
        ensure!(
            held.permissions().mode() & 0o777 == 0o700
                && held.dev() == named.dev()
                && held.ino() == named.ino(),
            "private installation prefix changed"
        );
        ensure!(
            dormant_absent_at(&prefix_dir, STATE)?,
            "legacy state not permitted"
        );
        Ok(())
    };
    check_prefix()?;
    ensure!(
        unsafe { libc::flock(prefix_dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "agent is running or pairing; stop locally before upgrade"
    );
    let (current_file, current_raw) = dormant_read_small(&prefix_dir, CONFIG, 0o600, MAX_CONFIG)?;
    let current: Launch = serde_json::from_slice(&current_raw)?;
    validate_dormant_config(&current)?;
    let receipt = current
        .os_user_grant
        .as_ref()
        .context("missing private OS-user consent")?;
    let anchor = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&current.root)?;
    let wanted_pair = os_user_upgrade_pair_stamp(&prefix_dir, receipt)?;
    let check_shared = || -> Result<()> {
        check_prefix()?;
        validate_dormant_config(&current)?;
        let held = anchor.metadata()?;
        let named = fs::symlink_metadata(&current.root)?;
        ensure!(
            named.is_dir() && held.dev() == named.dev() && held.ino() == named.ino(),
            "local OS-user working directory changed"
        );
        ensure!(
            os_user_upgrade_pair_stamp(&prefix_dir, receipt)? == wanted_pair,
            "paired identity or private receipt changed"
        );
        Ok(())
    };
    let check_current = || -> Result<()> {
        check_shared()?;
        dormant_same_named(&prefix_dir, CONFIG, &current_file, 0o600)?;
        let (_, raw) = dormant_read_small(&prefix_dir, CONFIG, 0o600, MAX_CONFIG)?;
        ensure!(raw == current_raw, "launch bytes changed during upgrade");
        Ok(())
    };
    check_current()?;
    let mut installed = dormant_named_private(&prefix_dir, BINARY, 0o700)?;
    let installed_sha = copy_hash(&mut installed, None)?;
    ensure!(
        installed_sha == from,
        "installed executable changed since upgrade confirmation"
    );
    let journal_present = !dormant_absent_at(&prefix_dir, UPGRADE)?;
    if !journal_present && current.sha256 == digest && installed_sha == digest {
        check_current()?;
        dormant_same_named(&prefix_dir, BINARY, &installed, 0o700)?;
        println!("Verified OS-user agent already at requested checksum; no changes.");
        return Ok(());
    }
    if !journal_present {
        ensure!(
            known_os_user_upgrade_source(&current.sha256) && installed_sha == current.sha256,
            "OS-user upgrade requires an exact verified previous Linux release image"
        );
        let journal = OsUserUpgradeJournal {
            old: current.clone(),
            new_sha256: digest.to_owned(),
            pair: wanted_pair.clone(),
        };
        let raw = serde_json::to_vec(&journal)?;
        ensure!(
            raw.len() as u64 <= MAX_CONFIG + 1024,
            "OS-user upgrade journal too large"
        );
        check_current()?;
        dormant_same_named(&prefix_dir, BINARY, &installed, 0o700)?;
        dormant_publish_at(&prefix_dir, UPGRADE, 0o600, |out| {
            out.write_all(&raw)?;
            Ok(())
        })?;
    }
    let (journal_file, journal_raw) =
        dormant_read_small(&prefix_dir, UPGRADE, 0o600, MAX_CONFIG + 1024)?;
    let journal: OsUserUpgradeJournal = serde_json::from_slice(&journal_raw)?;
    validate_dormant_config(&journal.old)?;
    ensure!(
        known_os_user_upgrade_source(&journal.old.sha256)
            && journal.new_sha256 == digest
            && journal.old.sha256 != digest
            && journal.pair == wanted_pair,
        "interrupted upgrade requires same verified OS-user artifact and unchanged pair"
    );
    let mut next = journal.old.clone();
    next.sha256 = digest.to_owned();
    validate_dormant_config(&next)?;
    ensure!(
        current == journal.old || current == next,
        "OS-user launch policy changed"
    );
    ensure!(
        (current == journal.old && installed_sha == journal.old.sha256) || installed_sha == digest,
        "unexpected image during ordered OS-user upgrade recovery"
    );
    let next_raw = serde_json::to_vec_pretty(&next)?;
    ensure!(
        next_raw.len() as u64 <= MAX_CONFIG,
        "new launch exceeds bound"
    );
    let check_journal = || -> Result<()> {
        dormant_same_named(&prefix_dir, UPGRADE, &journal_file, 0o600)?;
        let (_, raw) = dormant_read_small(&prefix_dir, UPGRADE, 0o600, MAX_CONFIG + 1024)?;
        ensure!(raw == journal_raw, "upgrade journal changed");
        Ok(())
    };
    if installed_sha != digest {
        dormant_replace_named(
            &prefix_dir,
            BINARY,
            &installed,
            0o700,
            |out| {
                ensure!(
                    copy_hash(source, Some(out))? == digest,
                    "verified artifact changed"
                );
                Ok(())
            },
            || {
                check_current()?;
                check_journal()?;
                Ok(())
            },
        )?;
    }
    let mut final_binary = dormant_named_private(&prefix_dir, BINARY, 0o700)?;
    ensure!(
        copy_hash(&mut final_binary, None)? == digest,
        "upgraded executable mismatch"
    );
    if current != next {
        dormant_replace_named(
            &prefix_dir,
            CONFIG,
            &current_file,
            0o600,
            |out| {
                out.write_all(&next_raw)?;
                Ok(())
            },
            || {
                check_current()?;
                check_journal()?;
                dormant_same_named(&prefix_dir, BINARY, &final_binary, 0o700)?;
                Ok(())
            },
        )?;
    }
    check_shared()?;
    check_journal()?;
    let (_, final_raw) = dormant_read_small(&prefix_dir, CONFIG, 0o600, MAX_CONFIG)?;
    ensure!(final_raw == next_raw, "upgraded launch receipt mismatch");
    dormant_same_named(&prefix_dir, BINARY, &final_binary, 0o700)?;
    dormant_remove_named(&prefix_dir, UPGRADE, &journal_file, 0o600)?;
    println!(
        "Verified OS-user agent upgraded. Existing local consent and pairing retained; no device was started."
    );
    Ok(())
}

pub fn upgrade(args: &[String]) -> Result<()> {
    let (mut prefix, mut digest, mut from_digest) = (None, None, None);
    let mut preserve_os_user = false;
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        if flag == "--preserve-os-user" {
            ensure!(!preserve_os_user, "duplicate --preserve-os-user");
            preserve_os_user = true;
            continue;
        }
        let slot = match flag.as_str() {
            "--prefix" => &mut prefix,
            "--sha256" => &mut digest,
            "--from-sha256" => &mut from_digest,
            _ => anyhow::bail!("unknown upgrade option {flag}"),
        };
        ensure!(slot.is_none(), "duplicate {flag}");
        *slot = Some(iter.next().context("missing upgrade option value")?.clone());
    }
    let prefix = prefix_path(Path::new(&prefix.context("missing --prefix")?))?;
    let digest = validate_digest(&digest.context("missing --sha256")?)?;
    let from_digest = from_digest.as_deref().map(validate_digest).transpose()?;
    let mut source = File::open("/proc/self/exe")?;
    ensure!(
        copy_hash(&mut source, None)? == digest,
        "artifact checksum mismatch; nothing upgraded"
    );
    if preserve_os_user {
        return upgrade_os_user(
            &prefix,
            &digest,
            from_digest
                .as_deref()
                .context("OS-user upgrade requires exact --from-sha256")?,
            &mut source,
        );
    }
    nonroot()?;
    let initial = get_config(&prefix)?;
    let _lock = lock_state(&prefix, &initial, false)?;
    let current = get_config(&prefix)?;
    ensure!(
        current == initial,
        "launch configuration changed before lock"
    );
    let journal_path = prefix.join(UPGRADE);
    let mut installed = open_private(&prefix.join(BINARY))?;
    ensure!(
        installed.metadata()?.permissions().mode() & 0o100 != 0,
        "installed executable is not executable"
    );
    let installed_digest = copy_hash(&mut installed, None)?;
    // Optional compare-and-swap for a version-aware online wrapper. Under
    // the same live-state lock, refuse a race before touching the journal.
    // During journal recovery the caller observes the actual binary, which
    // may already be the new artifact; existing journal rules still apply.
    ensure!(
        from_digest
            .as_deref()
            .is_none_or(|expected| expected == installed_digest),
        "installed executable changed since upgrade confirmation"
    );
    let journal = if journal_exists(&prefix)? {
        let journal = read_journal(&prefix)?;
        ensure!(
            journal.new_sha256 == digest,
            "interrupted upgrade requires the same verified artifact"
        );
        journal
    } else {
        ensure!(
            installed_digest == current.sha256,
            "installed executable checksum mismatch"
        );
        if current.sha256 == digest {
            println!("Verified agent already at requested checksum; no changes.");
            return Ok(());
        }
        let journal = UpgradeJournal {
            old: current.clone(),
            new_sha256: digest.clone(),
        };
        let bytes = serde_json::to_vec(&journal)?;
        ensure!(
            bytes.len() as u64 <= MAX_CONFIG + 1024,
            "upgrade journal exceeds size bound"
        );
        // Ensure the replacement launch policy fits before publishing a journal.
        let mut new = current.clone();
        new.sha256 = digest.clone();
        ensure!(
            serde_json::to_vec_pretty(&new)?.len() as u64 <= MAX_CONFIG,
            "launch configuration too large"
        );
        replace_verified(&prefix, UPGRADE, None, 0o600, |out| {
            out.write_all(&bytes)?;
            Ok(())
        })?;
        journal
    };
    let mut next = journal.old.clone();
    next.sha256 = digest.clone();
    validate_config(&next, &prefix)?;
    ensure!(
        current == journal.old || current == next,
        "upgrade journal policy does not match stored configuration"
    );
    // Only the three ordered states are recoverable; refuse a manually
    // replaced or reverted unexpected executable/configuration.
    ensure!(
        (current == journal.old && installed_digest == journal.old.sha256)
            || installed_digest == next.sha256,
        "unexpected installed checksum during upgrade"
    );
    if installed_digest != next.sha256 {
        replace_verified(&prefix, BINARY, Some(&installed), 0o700, |out| {
            ensure!(
                copy_hash(&mut source, Some(out))? == digest,
                "artifact changed before copy"
            );
            Ok(())
        })?;
    }
    if current != next {
        let old = open_private(&prefix.join(CONFIG))?;
        ensure!(
            get_config(&prefix)? == current,
            "launch configuration changed during upgrade"
        );
        let bytes = serde_json::to_vec_pretty(&next)?;
        ensure!(
            bytes.len() as u64 <= MAX_CONFIG,
            "launch configuration too large"
        );
        replace_verified(&prefix, CONFIG, Some(&old), 0o600, |out| {
            out.write_all(&bytes)?;
            Ok(())
        })?;
    }
    ensure!(
        get_config(&prefix)? == next,
        "final upgraded configuration mismatch"
    );
    verify_binary(&prefix, &next)?;
    let receipt = open_private(&journal_path)?;
    same_inode(&journal_path, &receipt)?;
    fs::remove_file(&journal_path)?;
    File::open(&prefix)?.sync_all()?;
    println!(
        "Verified agent upgraded. Local authorization and state retained. No device was started."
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
pub fn remote(args: &[String], logout: bool) -> Result<Remote> {
    nonroot()?;
    let prefix = selected_prefix(args)?;
    let cfg = get_config(&prefix)?;
    // Hold state lock through verification AND the entire running device.
    let store = if logout {
        lock_primary_state(&prefix, &cfg, false)?
    } else {
        lock_state(&prefix, &cfg, false)?
    };
    ensure_idle_upgrade(&prefix)?;
    ensure!(
        get_config(&prefix)? == cfg,
        "launch configuration changed before lock"
    );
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
    let _lock = lock_primary_state(&prefix, &cfg, false)?;
    ensure_idle_upgrade(&prefix)?;
    ensure!(
        get_config(&prefix)? == cfg,
        "launch configuration changed before lock"
    );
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
fn system_unit(prefix: &Path, uid: u32, gid: u32) -> Result<String> {
    ensure!(
        uid != 0 && gid != 0,
        "system service account must have nonzero uid and gid"
    );
    let binary = unit_arg(text_path(&prefix.join(BINARY))?)?;
    let dir = unit_arg(text_path(prefix)?)?;
    Ok(format!(
        "[Unit]\nDescription=AI Commander independent device agent\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=simple\nUser={uid}\nGroup={gid}\nExecStart={binary} remote --resume-only --prefix {dir}\nRestart=no\nUMask=0077\nNoNewPrivileges=true\nKillMode=control-group\nTimeoutStopSec=30\n\n[Install]\nWantedBy=multi-user.target"
    ))
}
pub fn service(args: &[String]) -> Result<()> {
    nonroot()?;
    let (system, local) = match args {
        [flag, rest @ ..] if flag == "--system" => (true, rest),
        _ => (false, args),
    };
    let prefix = selected_prefix(local)?;
    let cfg = get_config(&prefix)?;
    ensure_idle_upgrade(&prefix)?;
    if system {
        // Print only after foreground pairing and shutdown. The same state is
        // revalidated by resume-only on every boot. Never emit credentials.
        let store = lock_state(&prefix, &cfg, false)?;
        ensure_idle_upgrade(&prefix)?;
        ensure!(
            get_config(&prefix)? == cfg,
            "launch configuration changed before lock"
        );
        verify_binary(&prefix, &cfg)?;
        ensure!(
            store.load(&cfg.relay)?.is_some(),
            "pair in the foreground and stop the agent before preparing its system service"
        );
        println!(
            "{}",
            system_unit(&prefix, unsafe { libc::geteuid() }, unsafe {
                libc::getegid()
            },)?
        );
        return Ok(());
    }
    let _scope_lock = if cfg.additional_roots.is_empty() {
        None
    } else {
        let store = lock_state(&prefix, &cfg, false)?;
        ensure!(
            get_config(&prefix)? == cfg,
            "launch configuration changed before lock"
        );
        Some(store)
    };
    let binary = unit_arg(text_path(&prefix.join(BINARY))?)?;
    let dir = unit_arg(text_path(&prefix)?)?;
    verify_binary(&prefix, &cfg)?;
    ensure_idle_upgrade(&prefix)?;
    println!(
        "[Unit]\nDescription=AI Commander independent device agent\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart={binary} remote --prefix {dir}\nRestart=no\nUMask=0077\nNoNewPrivileges=true\nKillMode=control-group\nTimeoutStopSec=30\n\n[Install]\nWantedBy=default.target"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_policy_launch_v1_serialization_and_v2_consistency() -> Result<()> {
        let original = serde_json::json!({
            "version": 1, "relay": "http://127.0.0.1:9/", "root": "primary",
            "name": "synthetic", "sha256": "a".repeat(64), "allow_write": false,
            "allow_remote_https": false, "commands": ["echo exact"]
        });
        let legacy: Launch = serde_json::from_value(original.clone())?;
        assert_eq!(serde_json::to_value(&legacy)?, original);
        let mut null_receipt = original.clone();
        null_receipt["os_user_grant"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Launch>(null_receipt).is_err());
        // Deserialization of a local v3-shaped receipt is not authority.
        let mut record = original.clone();
        record["os_user_grant"] = serde_json::json!({
            "access_mode":"os-user", "consent_version":1,
            "consent_subject":"uid:123", "cwd":"primary",
            "relay_origin":"http://127.0.0.1:9"
        });
        let injected: Launch = serde_json::from_value(record.clone())?;
        assert!(injected.local_flags(Path::new("prefix")).is_err());
        record["version"] = 3.into();
        let dormant: Launch = serde_json::from_value(record)?;
        assert!(dormant.local_flags(Path::new("prefix")).is_err());
        // Exact historic v1 struct field order and pretty JSON bytes; the
        // omitted empty optional root field must not change the old format.
        let v1_bytes = format!(
            "{{\n  \"version\": 1,\n  \"relay\": \"http://127.0.0.1:9/\",\n  \"root\": \"primary\",\n  \"name\": \"synthetic\",\n  \"sha256\": \"{}\",\n  \"allow_write\": false,\n  \"allow_remote_https\": false,\n  \"commands\": [\n    \"echo exact\"\n  ]\n}}",
            "a".repeat(64)
        );
        assert_eq!(serde_json::to_vec_pretty(&legacy)?, v1_bytes.as_bytes());
        assert!(legacy.additional_roots.is_empty());
        validate_launch_version(legacy.version, &legacy.additional_roots)?;
        let absolute = std::env::temp_dir().canonicalize()?;
        let mut selected = legacy.clone();
        selected.additional_roots = vec![LaunchRoot {
            path: absolute,
            writable: true,
        }];
        assert!(validate_launch_version(selected.version, &selected.additional_roots).is_err());
        selected.version = 2;
        validate_launch_version(selected.version, &selected.additional_roots)?;
        let bytes = serde_json::to_vec(&selected)?;
        let decoded: Launch = serde_json::from_slice(&bytes)?;
        assert_eq!(decoded, selected);
        let flags = selected.local_flags(Path::new("prefix"))?;
        assert_eq!(flags[flags.len() - 2], "--allow-root-write");
        assert_eq!(selected.commands, legacy.commands);
        assert!(validate_launch_version(2, &[]).is_err());
        Ok(())
    }

    #[test]
    fn linux_stopped_upgrade_sources_include_exact_published_images() {
        for pin in [
            LINUX_V022_AGENT_SHA256,
            LINUX_V023_AGENT_SHA256,
            LINUX_V030_AGENT_SHA256,
            LINUX_V031_AGENT_SHA256,
            LINUX_V032_AGENT_SHA256,
            LINUX_V033_AGENT_SHA256,
            LINUX_V034_AGENT_SHA256,
            LINUX_V035_AGENT_SHA256,
            LINUX_V036_AGENT_SHA256,
            LINUX_V037_AGENT_SHA256,
            LINUX_V038_AGENT_SHA256,
            LINUX_V039_AGENT_SHA256,
            LINUX_V0310_AGENT_SHA256,
            LINUX_V0311_AGENT_SHA256,
            LINUX_V040_AGENT_SHA256,
            LINUX_V041_AGENT_SHA256,
            LINUX_V042_AGENT_SHA256,
            LINUX_V043_AGENT_SHA256,
            LINUX_V050_AGENT_SHA256,
            LINUX_V051_AGENT_SHA256,
            LINUX_V052_AGENT_SHA256,
            LINUX_V060_AGENT_SHA256,
            LINUX_V070_AGENT_SHA256,
        ] {
            assert!(known_os_user_upgrade_source(pin));
        }
        assert!(!known_os_user_upgrade_source(&"a".repeat(64)));
        assert!(known_os_user_upgrade_source(
            "efdaff826bf06930742d114ccecbf0ecc09368276132e24e6c18e39cbe9515b3"
        ));
        assert!(!known_os_user_upgrade_source(
            "efdaff826bf06930742d114ccecbf0ecc09368276132e24e6c18e39cbe9515b4"
        ));
        assert!(known_os_user_upgrade_source(
            "54b6f0fa364cfee664f8c311c4c7e97650a9b8780ba359030181726150434763"
        ));
        assert!(!known_os_user_upgrade_source(
            "54b6f0fa364cfee664f8c311c4c7e97650a9b8780ba359030181726150434764"
        ));
        assert!(known_os_user_upgrade_source(
            "bbb9f333bc52767f21e329b38d1c87c486436710901dca830672e38f886902f4"
        ));
        assert!(!known_os_user_upgrade_source(
            "bbb9f333bc52767f21e329b38d1c87c486436710901dca830672e38f886902f5"
        ));
        assert!(known_os_user_upgrade_source(
            "9ba7b362e2675203667e5f4d4a6ba6abed1071949c74ff0a1b2074e44296e639"
        ));
        assert!(!known_os_user_upgrade_source(
            "9ba7b362e2675203667e5f4d4a6ba6abed1071949c74ff0a1b2074e44296e638"
        ));
        assert!(known_os_user_upgrade_source(
            "2251a323cf86d13ed6d8fc55c219da6eaa4d0eeb54b1cbcdf947af14f8bcefcb"
        ));
        assert!(!known_os_user_upgrade_source(
            "2251a323cf86d13ed6d8fc55c219da6eaa4d0eeb54b1cbcdf947af14f8bcefca"
        ));
        assert!(known_os_user_upgrade_source(
            "ec099381ef956c435c7baa0d6a3cb2dc253555c6e4b032a6f9de9f443d2b0fc8"
        ));
        assert!(!known_os_user_upgrade_source(
            "ec099381ef956c435c7baa0d6a3cb2dc253555c6e4b032a6f9de9f443d2b0fc9"
        ));
        assert!(known_os_user_upgrade_source(
            "903bbba36b96b64698d4288255baa6d6f8111b69657296d64f74f618844e0744"
        ));
        assert!(!known_os_user_upgrade_source(
            "903bbba36b96b64698d4288255baa6d6f8111b69657296d64f74f618844e0745"
        ));
        assert!(known_os_user_upgrade_source(
            "716aac5c19f80b2621862f052f08bfc2a9f73ccad2fb81e366451f2ae5d49bdb"
        ));
        assert!(!known_os_user_upgrade_source(
            "716aac5c19f80b2621862f052f08bfc2a9f73ccad2fb81e366451f2ae5d49bdc"
        ));
        assert!(known_os_user_upgrade_source(
            "a8cd1dbd31c67cc03c2f38c399d5ef52ca669ac347e40d6322b2e7716133a6d8"
        ));
        assert!(!known_os_user_upgrade_source(
            "a8cd1dbd31c67cc03c2f38c399d5ef52ca669ac347e40d6322b2e7716133a6d9"
        ));
    }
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
    fn system_unit_uses_fixed_nonroot_identity_and_reconnect_only() {
        let unit = system_unit(Path::new("/a path"), 1001, 1002).unwrap();
        assert_eq!(
            unit,
            "[Unit]\nDescription=AI Commander independent device agent\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=simple\nUser=1001\nGroup=1002\nExecStart=\"/a path/agent\" remote --resume-only --prefix \"/a path\"\nRestart=no\nUMask=0077\nNoNewPrivileges=true\nKillMode=control-group\nTimeoutStopSec=30\n\n[Install]\nWantedBy=multi-user.target"
        );
        assert!(system_unit(Path::new("/valid"), 0, 1001).is_err());
        assert!(system_unit(Path::new("/valid"), 1001, 0).is_err());
        assert!(system_unit(Path::new("/bad%path"), 1001, 1001).is_err());
    }
    #[test]
    fn rejects_overlapping_prefix_and_root() {
        assert!(separated(Path::new("/a/b"), Path::new("/a")).is_err());
        assert!(separated(Path::new("/a"), Path::new("/a/b")).is_err());
        assert!(separated(Path::new("/a/b"), Path::new("/a/c")).is_ok());
    }
}
