//! Windows stopped-artifact local installation. No downloads, privilege
//! elevation, background service, or remote relay mutation.
use super::{
    LaunchRoot, LocalOptions, OsUserOperation, canonical_launch_roots, confirm_os_user_pair_logout,
    create_os_user_receipt, deserialize_os_user_receipt, launch_root_flags, launch_version,
    perform_os_user_pair, perform_os_user_pair_stdin, print_os_user_pair_status,
    query_os_user_pair_status, query_sharing_policy_owner, require_restricted_launch,
    require_unprivileged, run_os_user_runtime, validate_dormant_os_user_receipt,
    validate_installed_scope, validate_intended_launch_scope, validate_launch_version,
    validate_name, validate_relay, verify_os_user_pair,
};
use ai_commander::agent_state::{
    BoundInstalledExecutable, MappedArtifact, OsUserPairRecord, Store, WindowsInstallPrefix,
};
use ai_commander::local_policy::os_user::{LegacyScope, OsUserReceiptV3};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

const STATE: &str = "state";
const BINARY: &str = "agent.exe";
const MAX_CONFIG: usize = 2 * 1024 * 1024;
pub const HELP: &str = "Windows x64 local installation (non-admin, fixed local NTFS):\n  agent.exe install --prefix ABS --sha256 HEX --relay URL --root ABS --name NAME [--allow-write] [--allow-remote-https] [--allow-command EXACT_COMMAND]... [--review-command EXACT_COMMAND]... [--allow-root-read ABS_DIR | --allow-root-write ABS_DIR]... [--reinstall]\n  agent.exe upgrade --prefix ABS --sha256 HEX [--from-sha256 HEX]  # stopped device; mandatory observed-image CAS for v3 OS-user; retry exact target after interruption\n  installed-agent.exe remote [--prefix ABS]\n  installed-agent.exe remote --logout [--prefix ABS]\n  installed-agent.exe remote --enable-owner-sharing --confirm-owner-managed-sharing --prefix ABS # stopped, explicit local OS-account sharing consent, owner web grants <=90 days\n  installed-agent.exe remote --disable-owner-sharing --prefix ABS # stopped, local standing permission revoke\n  agent.exe service [--prefix ABS]  # print Windows interactive task XML only\n  agent.exe service --boot [--prefix ABS]  # paired stopped device; print password-based BootTrigger XML only\n  agent.exe uninstall --prefix ABS  # stop the installed device; invoke a separate artifact, not the installed executable\nVerify the artifact checksum independently. Direct foreground run and logout are supported; Windows service prints a task definition only. Boot mode requires local administrator registration, standard account credentials and batch logon permission; actual reboot is not yet verified. Uninstall retains private state, launch configuration and remote authorization.";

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
        require_restricted_launch(self.version, self.os_user_grant.as_ref())?;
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
        launch_root_flags(&self.additional_roots, &mut flags)?;
        Ok(flags)
    }
}

impl Launch {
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

fn validate_config(config: &Launch, prefix: &WindowsInstallPrefix) -> Result<()> {
    require_restricted_launch(config.version, config.os_user_grant.as_ref())?;
    validate_launch_version(config.version, &config.additional_roots)?;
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

fn lock_scope(prefix: &WindowsInstallPrefix, config: &Launch, create: bool) -> Result<Arc<Store>> {
    let store = prefix.lock_state(create)?;
    validate_installed_scope(
        prefix.path(),
        &config.root,
        config.allow_write,
        &config.additional_roots,
        &config.commands,
        &config.review_commands,
        &store,
    )?;
    Ok(store)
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
            "--allow-write" | "--allow-remote-https" | "--confirm-os-user-access" => {
                flags.push(flag.clone())
            }
            "--access-mode" => {
                flags.push(flag.clone());
                flags.push(iter.next().context("missing access mode")?.clone());
            }
            "--allow-command" | "--review-command" => {
                flags.push(flag.clone());
                flags.push(iter.next().context("missing exact command")?.clone());
            }
            "--allow-root-read" | "--allow-root-write" => {
                flags.push(flag.clone());
                flags.push(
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
    ensure!(
        !options.os_user_access || !reinstall,
        "OS-user consent requires a fresh installation; no reinstall or migration"
    );
    let additional_roots = canonical_launch_roots(options.additional_roots)?;
    if !options.os_user_access {
        validate_intended_launch_scope(&prefix, &root, &additional_roots)?;
    }
    let name = name.context("missing --name")?;
    validate_name(&name)?;
    let relay = validate_relay(
        &relay.context("missing --relay")?,
        options.allow_remote_https,
    )?
    .to_string();
    let (root, os_user_grant) = if options.os_user_access {
        let root = WindowsInstallPrefix::dormant_anchor_path(&root)?;
        let receipt = create_os_user_receipt(&root, &relay)?;
        (root, Some(receipt))
    } else {
        (root, None)
    };
    let config = Launch {
        version: if os_user_grant.is_some() {
            3
        } else {
            launch_version(&additional_roots)
        },
        relay,
        root,
        name,
        sha256: validate_digest(&sha.context("missing --sha256")?)?,
        allow_write: options.allow_write,
        allow_remote_https: options.allow_remote_https,
        commands: options.commands,
        review_commands: options.review_commands,
        additional_roots,
        os_user_grant,
    };
    if config.os_user_grant.is_some() {
        validate_dormant_config(&config)?;
    }
    Ok((prefix, config, reinstall))
}

fn validate_dormant_config(config: &Launch) -> Result<()> {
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

fn install_dormant(path: &Path, config: &Launch, source: &MappedArtifact) -> Result<()> {
    validate_dormant_config(config)?;
    let receipt = config
        .os_user_grant
        .as_ref()
        .context("missing local OS-user receipt")?;
    let serialized = serde_json::to_vec_pretty(config)?;
    ensure!(
        serialized.len() <= MAX_CONFIG,
        "launch configuration too large"
    );
    let prefix =
        WindowsInstallPrefix::create_dormant(path, &config.root, receipt.relay_origin(), receipt)?;
    // No Store/state directory or credentials are created.
    prefix.publish_launch(&serialized)?;
    prefix.publish_binary(source, &config.sha256)?;
    println!(
        "Verified dormant OS-user installation. No state, credential or device was started; trusted relay grant required."
    );
    Ok(())
}

pub(super) fn dormant_pair_operation(raw_prefix: &Path, operation: OsUserOperation) -> Result<()> {
    require_unprivileged("pair as the dedicated non-admin device user")?;
    ensure!(raw_prefix.is_absolute(), "--prefix must be absolute");
    text_path(raw_prefix)?;
    let mut prefix = WindowsInstallPrefix::open_existing(raw_prefix)?;
    let launch = prefix.launch_record()?;
    let config: Launch =
        serde_json::from_slice(launch.bytes()).context("invalid launch configuration")?;
    validate_dormant_config(&config)?;
    let receipt = config
        .os_user_grant
        .as_ref()
        .context("missing local OS-user receipt")?;
    prefix.bind_dormant_anchor(&config.root, receipt.relay_origin(), receipt)?;
    let _binary = prefix.bind_running_executable(&config.sha256)?;
    let base = validate_relay(&config.relay, config.allow_remote_https)?;
    let recheck_launch = || -> Result<()> {
        validate_dormant_config(&config)?;
        ensure!(
            prefix.read_launch()?.as_slice() == launch.bytes(),
            "dormant launch changed during pairing operation"
        );
        prefix.recheck_bound_executable(&_binary)?;
        Ok(())
    };
    if operation == OsUserOperation::PairStatus {
        // Informational only, including while the actual runtime owns the
        // launch range lock. Exact held private receipts are read, never changed.
        if prefix.dormant_pair_present()? {
            let held = prefix.dormant_pair_record()?;
            let paired: OsUserPairRecord = serde_json::from_slice(held.bytes())
                .map_err(|_| anyhow::anyhow!("invalid dormant pair record"))?;
            paired.validate_local_binding(receipt)?;
            let revoked = query_os_user_pair_status(base, &paired)?;
            recheck_launch()?;
            prefix.recheck_dormant_pair(&held)?;
            print_os_user_pair_status(Some(revoked));
        } else {
            recheck_launch()?;
            ensure!(
                !prefix.dormant_pair_present()?,
                "local pairing changed during status check"
            );
            print_os_user_pair_status(None);
        }
        return Ok(());
    }
    let repairing = matches!(
        operation,
        OsUserOperation::RepairPair | OsUserOperation::RepairPairStdin
    );
    let logging_out = operation == OsUserOperation::LogoutPair;
    let verify = if repairing || logging_out {
        prefix.dormant_pair_present()?
    } else {
        operation != OsUserOperation::Pair
    };
    let lock = prefix.lock_dormant_pair(verify, &launch)?;
    if let OsUserOperation::OwnerSharing(enabled) = operation {
        use ai_commander::workspace_consent as sharing;
        let held = prefix.dormant_pair_record()?;
        let paired: OsUserPairRecord = serde_json::from_slice(held.bytes())
            .map_err(|_| anyhow::anyhow!("invalid dormant pair record"))?;
        paired.validate_local_binding(receipt)?;
        recheck_launch()?;
        prefix.recheck_dormant_pair(&held)?;
        let previous = prefix.read_workspace_consent()?;
        let owner = if enabled {
            Some(query_sharing_policy_owner(base, &paired, receipt)?)
        } else {
            None
        };
        let now = sharing::unix_now()?;
        let decision =
            sharing::decision(previous.as_deref(), &paired, receipt, owner.as_ref(), now)?;
        recheck_launch()?;
        prefix.recheck_dormant_pair(&held)?;
        prefix.write_workspace_consent(previous.as_deref(), &decision)?;
        let saved = prefix
            .read_workspace_consent()?
            .context("standing sharing policy not saved")?;
        recheck_launch()?;
        prefix.recheck_dormant_pair(&held)?;
        ensure!(
            saved == decision
                && sharing::active(&saved, &paired, receipt, now)?.is_some() == enabled,
            "standing sharing permission could not be verified"
        );
        println!(
            "Owner-managed sharing: {}.",
            if enabled { "enabled" } else { "disabled" }
        );
        return Ok(());
    }
    if matches!(
        operation,
        OsUserOperation::WebUpdates(_) | OsUserOperation::WebUpdateStatus
    ) {
        let held = prefix.dormant_pair_record()?;
        let paired: OsUserPairRecord = serde_json::from_slice(held.bytes())
            .map_err(|_| anyhow::anyhow!("invalid dormant pair record"))?;
        paired.validate_local_binding(receipt)?;
        recheck_launch()?;
        prefix.recheck_dormant_pair(&held)?;
        if let OsUserOperation::WebUpdates(enabled) = operation {
            prefix.write_web_update_consent(&paired.web_update_decision(enabled)?)?;
        }
        let allowed = paired.web_updates_allowed(raw_prefix);
        recheck_launch()?;
        prefix.recheck_dormant_pair(&held)?;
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
    if logging_out {
        if !verify {
            print_os_user_pair_status(None);
            return Ok(());
        }
        let held = prefix.dormant_pair_logout_record()?;
        let paired: OsUserPairRecord = serde_json::from_slice(held.bytes())
            .map_err(|_| anyhow::anyhow!("invalid dormant pair record"))?;
        paired.validate_local_binding(receipt)?;
        confirm_os_user_pair_logout(base, &paired)?;
        recheck_launch()?;
        prefix.archive_revoked_dormant_pair(&lock, held)?;
        println!(
            "Verified OS-user device revocation and local unpair. Existing local consent retained."
        );
        return Ok(());
    }
    if repairing {
        let old = if verify {
            let held = prefix.dormant_pair_record()?;
            let paired: OsUserPairRecord = serde_json::from_slice(held.bytes())
                .map_err(|_| anyhow::anyhow!("invalid dormant pair record"))?;
            paired.validate_local_binding(receipt)?;
            ensure!(
                query_os_user_pair_status(base.clone(), &paired)?,
                "Existing device pairing remains valid; explicitly unpair before replacing it."
            );
            recheck_launch()?;
            prefix.recheck_dormant_pair(&held)?;
            Some((held, paired.device_id()))
        } else {
            None
        };
        let paired = if operation == OsUserOperation::RepairPairStdin {
            perform_os_user_pair_stdin(base, &config.name, receipt)?
        } else {
            perform_os_user_pair(base, &config.name, receipt)?
        };
        recheck_launch()?;
        let bytes = paired.private_bytes(receipt)?;
        if let Some((held, old_id)) = old {
            ensure!(
                paired.device_id() != old_id,
                "new pairing reused revoked device identity"
            );
            prefix.replace_revoked_dormant_pair(&lock, held, &bytes)?;
        } else {
            prefix.publish_dormant_pair(&lock, &bytes)?;
        }
        println!(
            "Verified OS-user pairing repaired. Existing local consent retained; native runtime remains stopped."
        );
        return Ok(());
    }
    if verify {
        let held = prefix.dormant_pair_record()?;
        let paired: OsUserPairRecord = serde_json::from_slice(held.bytes())
            .map_err(|_| anyhow::anyhow!("invalid dormant pair record"))?;
        paired.validate_local_binding(receipt)?;
        let recheck = || -> Result<()> {
            validate_dormant_config(&config)?;
            ensure!(
                prefix.read_launch()?.as_slice() == launch.bytes(),
                "dormant launch changed during negotiation"
            );
            prefix.recheck_bound_executable(&_binary)?;
            prefix.recheck_dormant_pair(&held)?;
            Ok(())
        };
        if let Some(mode) = operation.runtime_mode() {
            use ai_commander::auto_update::{self, WindowsRestart};
            use ai_commander::full_runtime_client::RuntimeMode;
            let restart = match mode {
                RuntimeMode::ResumeStdin => WindowsRestart::Tray,
                RuntimeMode::Once => WindowsRestart::Once,
                _ => WindowsRestart::Resume,
            };
            if mode != RuntimeMode::Probe && auto_update::has_pending_update(prefix.path()) {
                let path = prefix.path().to_path_buf();
                drop(held);
                drop(_binary);
                drop(lock);
                drop(launch);
                drop(prefix);
                if restart == WindowsRestart::Tray {
                    std::process::exit(auto_update::TRAY_RECOVER_EXIT_CODE);
                }
                return auto_update::spawn_apply_helper(&path, restart, true);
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
                prefix.path(),
            )?;
            run_os_user_runtime(base, local, &paired, recheck, mode)?;
            if mode != RuntimeMode::Probe && auto_update::has_pending_update(prefix.path()) {
                let prefix_path = prefix.path().to_path_buf();
                drop(held);
                drop(_binary);
                drop(lock);
                drop(launch);
                drop(prefix);
                if restart == WindowsRestart::Tray {
                    std::process::exit(auto_update::TRAY_UPDATE_EXIT_CODE);
                }
                auto_update::spawn_apply_helper(&prefix_path, restart, false)?;
                return Ok(());
            }
            let _recheck = prefix.bind_running_executable(&config.sha256)?;
            return Ok(());
        }
        verify_os_user_pair(base, receipt, &paired)?;
        recheck()?;
        let _recheck = prefix.bind_running_executable(&config.sha256)?;
        println!("Dormant grant verified. Device remains inactive; no tool access was enabled.");
        return Ok(());
    }
    let paired = perform_os_user_pair(base, &config.name, receipt)?;
    // The original launch and executable handles held no-write/no-delete
    // through pairing. Revalidate actual account/consent and named identity.
    validate_dormant_config(&config)?;
    ensure!(
        prefix.read_launch()?.as_slice() == launch.bytes(),
        "dormant launch changed during pairing"
    );
    let _recheck = prefix.bind_running_executable(&config.sha256)?;
    prefix.ensure_fresh_dormant_pair()?;
    let bytes = paired.private_bytes(receipt)?;
    prefix.publish_dormant_pair(&lock, &bytes)?;
    println!(
        "Verified dormant pairing receipt saved. No device connection or tool access was enabled."
    );
    Ok(())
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
    if config.os_user_grant.is_some() {
        return install_dormant(&path, &config, &source);
    }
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
        let _lock = lock_scope(&prefix, &old, false)?;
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
        let _lock = lock_scope(&prefix, &config, true)?;
        prefix.publish_launch(&serialized)?;
        prefix.publish_binary(&source, &config.sha256)?;
    }
    println!(
        "Verified Windows agent installed at {}. Direct foreground run requires explicit local arguments. Run the installed remote subcommand to pair or reconnect. Use service to print task XML only; background runtime remains unverified. No device was started.",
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
    require_restricted_launch(config.version, config.os_user_grant.as_ref())?;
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpgradeJournal {
    old: Launch,
    new_sha256: String,
}

fn decode_journal(bytes: &[u8], prefix: &WindowsInstallPrefix) -> Result<UpgradeJournal> {
    ensure!(
        bytes.len() <= MAX_CONFIG + 1024,
        "upgrade journal exceeds size bound"
    );
    let journal: UpgradeJournal = serde_json::from_slice(bytes)?;
    validate_config(&journal.old, prefix)?;
    ensure!(
        validate_digest(&journal.new_sha256)? == journal.new_sha256
            && journal.new_sha256 != journal.old.sha256,
        "invalid upgrade journal digest"
    );
    Ok(journal)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OsUserUpgradeJournal {
    old: Launch,
    new_sha256: String,
    old_launch_sha256: String,
    pair_fingerprint: String,
}

fn bytes_digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Only an independently verified external artifact can replace a stopped
/// paired v3 executable. The same launch lock held by existing v0.2 runtime
/// prevents overlap. The exclusively held journal then blocks both old and
/// new runtimes while the old launch handle is released for atomic rename.
fn upgrade_os_user(
    mut prefix: WindowsInstallPrefix,
    initial: Launch,
    source: &MappedArtifact,
    digest: &str,
    from_digest: Option<&str>,
    legacy_pair_digest: Option<&str>,
) -> Result<()> {
    let expected = from_digest
        .context("OS-user upgrade requires --from-sha256 for the observed installed executable")?;
    validate_dormant_config(&initial)?;
    let receipt = initial
        .os_user_grant
        .as_ref()
        .context("missing local OS-user receipt")?;
    prefix.bind_dormant_anchor(&initial.root, receipt.relay_origin(), receipt)?;
    let launch = prefix.launch_record()?;
    let current: Launch =
        serde_json::from_slice(launch.bytes()).context("invalid launch configuration")?;
    ensure!(
        current == initial,
        "launch configuration changed before upgrade lock"
    );
    validate_dormant_config(&current)?;
    let lock = prefix.lock_dormant_upgrade(&launch)?;
    let observed_launch = launch.bytes().to_vec();
    ensure!(
        serde_json::to_vec_pretty(&current)? == observed_launch,
        "OS-user upgrade requires the exact canonical stored launch"
    );
    let held_pair = prefix.dormant_upgrade_pair_record()?;
    ensure!(
        legacy_pair_digest.is_none_or(|expected| bytes_digest(held_pair.bytes()) == expected),
        "legacy pairing changed before the exact upgrade"
    );
    let paired: OsUserPairRecord = serde_json::from_slice(held_pair.bytes())
        .map_err(|_| anyhow::anyhow!("invalid dormant pair record"))?;
    paired.validate_local_binding(receipt)?;
    let pair_fingerprint = prefix.dormant_upgrade_pair_fingerprint(&held_pair)?;
    let installed = prefix.installed_executable()?;
    ensure!(
        installed.digest() == expected,
        "installed executable changed since OS-user upgrade confirmation"
    );

    let (journal, journal_handle) = if let Some(handle) = prefix.journal_record()? {
        let journal: OsUserUpgradeJournal =
            serde_json::from_slice(handle.bytes()).context("invalid OS-user upgrade journal")?;
        validate_dormant_config(&journal.old)?;
        ensure!(
            validate_digest(&journal.new_sha256)? == journal.new_sha256
                && journal.new_sha256 == digest
                && journal.new_sha256 != journal.old.sha256
                && validate_digest(&journal.old_launch_sha256)? == journal.old_launch_sha256
                && bytes_digest(&serde_json::to_vec_pretty(&journal.old)?)
                    == journal.old_launch_sha256
                && validate_digest(&journal.pair_fingerprint)? == journal.pair_fingerprint,
            "interrupted OS-user upgrade requires the same verified artifact and valid journal"
        );
        ensure!(
            journal.pair_fingerprint == pair_fingerprint,
            "OS-user upgrade journal pairing receipt changed"
        );
        (journal, handle)
    } else {
        ensure!(
            installed.digest() == current.sha256,
            "installed executable checksum mismatch"
        );
        if current.sha256 == digest {
            println!("Verified Windows OS-user agent already at requested checksum; no changes.");
            return Ok(());
        }
        let journal = OsUserUpgradeJournal {
            old: current.clone(),
            new_sha256: digest.to_owned(),
            old_launch_sha256: bytes_digest(&observed_launch),
            pair_fingerprint: pair_fingerprint.clone(),
        };
        let bytes = serde_json::to_vec(&journal)?;
        ensure!(
            bytes.len() <= MAX_CONFIG + 1024,
            "upgrade journal exceeds size bound"
        );
        let mut next = current.clone();
        next.sha256 = digest.to_owned();
        ensure!(
            serde_json::to_vec_pretty(&next)?.len() <= MAX_CONFIG,
            "launch configuration too large"
        );
        ensure!(
            prefix.dormant_upgrade_pair_fingerprint(&held_pair)? == pair_fingerprint,
            "OS-user pairing receipt changed before journal publication"
        );
        let handle = prefix.publish_journal(&bytes)?;
        (journal, handle)
    };
    let mut next = journal.old.clone();
    next.sha256 = digest.to_owned();
    validate_dormant_config(&next)?;
    let next_bytes = serde_json::to_vec_pretty(&next)?;
    ensure!(
        next_bytes.len() <= MAX_CONFIG,
        "launch configuration too large"
    );
    ensure!(
        (current == journal.old && bytes_digest(&observed_launch) == journal.old_launch_sha256)
            || (current == next && observed_launch == next_bytes),
        "OS-user upgrade journal does not match exact stored launch"
    );
    ensure!(
        (current == journal.old && installed.digest() == journal.old.sha256)
            || installed.digest() == next.sha256,
        "unexpected installed checksum during OS-user upgrade"
    );
    paired.validate_local_binding(
        next.os_user_grant
            .as_ref()
            .context("missing local OS-user receipt")?,
    )?;

    // Held DELETE-access journal with SHARE_READ excludes another upgrader;
    // both old/new runtime check the journal is absent before and after their
    // launch lock. Drop the no-delete launch handles only after this durable
    // exclusion is in place. No new state directory or credential is made.
    drop(lock);
    drop(launch);
    if installed.digest() != next.sha256 {
        prefix.replace_binary(installed, source, digest)?;
    } else {
        drop(installed);
    }
    ensure!(
        prefix.dormant_upgrade_pair_fingerprint(&held_pair)? == pair_fingerprint,
        "OS-user pairing receipt changed during executable replacement"
    );
    if current != next {
        let old = prefix.launch_record()?;
        ensure!(
            old.bytes() == observed_launch.as_slice(),
            "OS-user launch changed during upgrade"
        );
        prefix.replace_launch(old, &next_bytes)?;
    }
    let final_launch = prefix.launch_record()?;
    ensure!(
        final_launch.bytes() == next_bytes.as_slice(),
        "final OS-user launch mismatch"
    );
    validate_dormant_config(&next)?;
    paired.validate_local_binding(
        next.os_user_grant
            .as_ref()
            .context("missing local OS-user receipt")?,
    )?;
    let verified = prefix.installed_executable()?;
    ensure!(
        verified.digest() == digest,
        "final upgraded OS-user executable checksum mismatch"
    );
    ensure!(
        prefix.dormant_upgrade_pair_fingerprint(&held_pair)? == pair_fingerprint,
        "final OS-user pairing receipt changed"
    );
    // Hold final launch/image/pair while removing only the exact journal.
    // No claim of NTFS power-loss metadata durability.
    prefix.finish_journal(journal_handle)?;
    drop(verified);
    drop(final_launch);
    println!(
        "Verified Windows OS-user agent upgraded. Existing local consent and paired credential retained; no device was started."
    );
    Ok(())
}

pub fn set_installer_locale(args: &[String]) -> Result<()> {
    require_unprivileged("set language as the current ordinary installed device user")?;
    ensure!(
        args.len() == 4
            && args[0] == "--prefix"
            && args[2] == "--locale"
            && matches!(args[3].as_str(), "zh" | "en"),
        "expected --set-installer-locale --prefix ABS --locale zh|en"
    );
    let path = PathBuf::from(&args[1]);
    ensure!(
        path.is_absolute(),
        "local preference prefix must be absolute"
    );
    text_path(&path)?;
    let mut prefix = WindowsInstallPrefix::open_existing(&path)?;
    let initial: Launch = serde_json::from_slice(&prefix.read_launch()?)?;
    validate_dormant_config(&initial)?;
    let receipt = initial
        .os_user_grant
        .as_ref()
        .context("missing OS-user receipt")?;
    prefix.bind_dormant_anchor(&initial.root, receipt.relay_origin(), receipt)?;
    let launch = prefix.launch_record()?;
    let current: Launch = serde_json::from_slice(launch.bytes())?;
    ensure!(
        current == initial && serde_json::to_vec_pretty(&current)? == launch.bytes(),
        "local language preference requires exact native stored launch"
    );
    let _lock = prefix.lock_dormant_pair(true, &launch)?;
    let source = MappedArtifact::open()?;
    ensure!(
        std::env::current_exe()?.canonicalize()?
            == prefix.path().join("agent.exe").canonicalize()?
            && source.digest()? == current.sha256,
        "local language preference requires exact installed agent image"
    );
    let _image = prefix.verify_service_executable(&current.sha256)?;
    let pair = prefix.dormant_pair_record()?;
    let paired: OsUserPairRecord = serde_json::from_slice(pair.bytes())
        .map_err(|_| anyhow::anyhow!("invalid dormant pair record"))?;
    paired.validate_local_binding(receipt)?;
    prefix.write_installer_locale(&args[3])?;
    prefix.recheck_dormant_pair(&pair)?;
    println!("Verified local installer language preference; pairing and permissions unchanged.");
    Ok(())
}

pub fn upgrade_tray(args: &[String]) -> Result<()> {
    require_unprivileged("upgrade the tray as the current ordinary device user")?;
    let (mut path, mut tray_source, mut digest, mut from_digest) = (None, None, None, None);
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        let slot = match flag.as_str() {
            "--prefix" => &mut path,
            "--tray-source" => &mut tray_source,
            "--sha256" => &mut digest,
            "--from-sha256" => &mut from_digest,
            _ => anyhow::bail!("unknown tray upgrade option {flag}"),
        };
        ensure!(slot.is_none(), "duplicate {flag}");
        *slot = Some(
            iter.next()
                .context("missing tray upgrade option value")?
                .clone(),
        );
    }
    let path = PathBuf::from(path.context("missing --prefix")?);
    let source_path = PathBuf::from(tray_source.context("missing --tray-source")?);
    ensure!(
        path.is_absolute() && source_path.is_absolute(),
        "tray upgrade requires absolute paths"
    );
    text_path(&path)?;
    text_path(&source_path)?;
    let digest = validate_digest(&digest.context("missing --sha256")?)?;
    let from = from_digest.context("missing --from-sha256 (or absent)")?;
    let expected = if from == "absent" {
        None
    } else {
        Some(validate_digest(&from)?)
    };
    let mut prefix = WindowsInstallPrefix::open_existing(&path)?;
    let initial: Launch = serde_json::from_slice(&prefix.read_launch()?)?;
    validate_dormant_config(&initial)?;
    let receipt = initial
        .os_user_grant
        .as_ref()
        .context("missing OS-user receipt")?;
    prefix.bind_dormant_anchor(&initial.root, receipt.relay_origin(), receipt)?;
    let launch = prefix.launch_record()?;
    let current: Launch = serde_json::from_slice(launch.bytes())?;
    ensure!(
        current == initial && serde_json::to_vec_pretty(&current)? == launch.bytes(),
        "tray upgrade requires exact canonical stored launch"
    );
    let lock = prefix.lock_dormant_pair(true, &launch)?;
    let source = MappedArtifact::open()?;
    ensure!(
        source.digest()? == current.sha256,
        "tray upgrade requires exact current verified agent artifact"
    );
    let _image = prefix.verify_service_executable(&current.sha256)?;
    let pair = prefix.dormant_pair_record()?;
    let paired: OsUserPairRecord = serde_json::from_slice(pair.bytes())
        .map_err(|_| anyhow::anyhow!("invalid dormant pair record"))?;
    paired.validate_local_binding(receipt)?;
    prefix.upgrade_tray(
        &source_path,
        expected.as_deref(),
        &digest,
        &lock,
        &launch,
        &pair,
    )?;
    prefix.recheck_dormant_pair(&pair)?;
    println!(
        "Verified Windows tray artifact; existing local consent and paired credential retained; no device was started."
    );
    Ok(())
}

pub fn upgrade(args: &[String]) -> Result<()> {
    require_unprivileged("upgrade as a dedicated non-admin device user")?;
    let (
        mut path,
        mut digest,
        mut from_digest,
        mut legacy_launch_digest,
        mut legacy_tray_digest,
        mut legacy_pair_digest,
    ) = (None, None, None, None, None, None);
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        let slot = match flag.as_str() {
            "--prefix" => &mut path,
            "--sha256" => &mut digest,
            "--from-sha256" => &mut from_digest,
            "--repair-legacy-launch-sha256" => &mut legacy_launch_digest,
            "--repair-legacy-tray-sha256" => &mut legacy_tray_digest,
            "--repair-legacy-pair-sha256" => &mut legacy_pair_digest,
            _ => anyhow::bail!("unknown upgrade option {flag}"),
        };
        ensure!(slot.is_none(), "duplicate {flag}");
        *slot = Some(iter.next().context("missing upgrade option value")?.clone());
    }
    let path = PathBuf::from(path.context("missing --prefix")?);
    ensure!(path.is_absolute(), "--prefix must be absolute");
    text_path(&path)?;
    let digest = validate_digest(&digest.context("missing --sha256")?)?;
    let from_digest = from_digest.as_deref().map(validate_digest).transpose()?;
    let source = MappedArtifact::open()?;
    ensure!(
        source.digest()? == digest,
        "artifact checksum mismatch; nothing upgraded"
    );
    // This path is called only with the explicit stopped-upgrade option
    // after a release-pinned installer has confirmed the exact old image
    // and launch digest. All normal runtime and upgrade admission stays strict.
    let legacy_pair_digest = legacy_pair_digest
        .as_deref()
        .map(validate_digest)
        .transpose()?;
    ensure!(
        (legacy_tray_digest.is_none() || legacy_launch_digest.is_some())
            && legacy_pair_digest.is_some() == legacy_launch_digest.is_some(),
        "legacy ACL repair requires both confirmed launch and pair digests"
    );
    if let Some(expected_launch) = legacy_launch_digest.as_deref() {
        let expected_launch = validate_digest(expected_launch)?;
        let expected_image = from_digest
            .as_deref()
            .context("legacy ACL repair requires an observed image digest")?;
        let expected_tray = legacy_tray_digest
            .as_deref()
            .map(validate_digest)
            .transpose()?;
        ensure!(
            expected_image != digest,
            "legacy ACL repair requires a distinct verified upgrade"
        );
        let mut prefix = WindowsInstallPrefix::open_existing(&path)?;
        let launch = prefix.legacy_upgrade_launch_record()?;
        ensure!(
            bytes_digest(launch.bytes()) == expected_launch,
            "legacy launch differs from confirmed receipt"
        );
        let initial: Launch = serde_json::from_slice(launch.bytes())
            .context("invalid legacy launch configuration")?;
        validate_dormant_config(&initial)?;
        ensure!(
            initial.sha256 == expected_image
                && serde_json::to_vec_pretty(&initial)? == launch.bytes(),
            "legacy ACL repair requires the exact canonical stored launch and old image digest"
        );
        let receipt = initial
            .os_user_grant
            .as_ref()
            .context("missing local OS-user receipt")?;
        prefix.bind_dormant_anchor(&initial.root, receipt.relay_origin(), receipt)?;
        let pair = prefix.dormant_upgrade_pair_record()?;
        ensure!(
            legacy_pair_digest
                .as_deref()
                .is_some_and(|expected| bytes_digest(pair.bytes()) == expected),
            "legacy pairing differs from confirmed receipt"
        );
        let paired: OsUserPairRecord = serde_json::from_slice(pair.bytes())
            .map_err(|_| anyhow::anyhow!("invalid dormant pair record"))?;
        paired.validate_local_binding(receipt)?;
        prefix.tighten_legacy_upgrade_acls(
            &launch,
            &pair,
            expected_image,
            expected_tray.as_deref(),
        )?;
        println!(
            "Verified stopped legacy Windows file permissions; existing local consent and paired credential retained."
        );
    }
    let mut prefix = WindowsInstallPrefix::open_existing(&path)?;
    let launch_bytes = prefix.read_launch()?;
    ensure!(
        legacy_launch_digest
            .as_deref()
            .is_none_or(|expected| bytes_digest(&launch_bytes).eq_ignore_ascii_case(expected)),
        "legacy launch changed before the exact upgrade"
    );
    let initial: Launch =
        serde_json::from_slice(&launch_bytes).context("invalid launch configuration")?;
    if initial.version == 3 || initial.os_user_grant.is_some() {
        return upgrade_os_user(
            prefix,
            initial,
            &source,
            &digest,
            from_digest.as_deref(),
            legacy_pair_digest.as_deref(),
        );
    }
    require_restricted_launch(initial.version, initial.os_user_grant.as_ref())?;
    prefix.bind_root(&initial.root)?;
    validate_config(&initial, &prefix)?;
    let _lock = lock_scope(&prefix, &initial, false)?;
    let current = get_config(&prefix)?;
    ensure!(
        current == initial,
        "launch configuration changed before lock"
    );
    // The actual stopped executable is held no-write/no-delete during its
    // checksum verification and until the immediate native identity check.
    let installed = prefix.installed_executable()?;
    // Optional compare-and-swap for a version-aware online wrapper. Under
    // the same live-state lock, refuse a race before touching the journal.
    // During journal recovery the caller observes the actual binary, which
    // may already be the new artifact; existing journal rules still apply.
    ensure!(
        from_digest
            .as_deref()
            .is_none_or(|expected| expected == installed.digest()),
        "installed executable changed since upgrade confirmation"
    );
    let (journal, receipt) = if let Some(receipt) = prefix.journal_record()? {
        let journal = decode_journal(receipt.bytes(), &prefix)?;
        ensure!(
            journal.new_sha256 == digest,
            "interrupted upgrade requires the same verified artifact"
        );
        (journal, receipt)
    } else {
        ensure!(
            installed.digest() == current.sha256,
            "installed executable checksum mismatch"
        );
        if current.sha256 == digest {
            println!("Verified Windows agent already at requested checksum; no changes.");
            return Ok(());
        }
        let journal = UpgradeJournal {
            old: current.clone(),
            new_sha256: digest.clone(),
        };
        let bytes = serde_json::to_vec(&journal)?;
        ensure!(
            bytes.len() <= MAX_CONFIG + 1024,
            "upgrade journal exceeds size bound"
        );
        let mut next = current.clone();
        next.sha256 = digest.clone();
        ensure!(
            serde_json::to_vec_pretty(&next)?.len() <= MAX_CONFIG,
            "launch configuration too large"
        );
        // Flush and exclusively publish the recovery receipt before either
        // replacement, then retain that exact private receipt handle.
        let receipt = prefix.publish_journal(&bytes)?;
        (journal, receipt)
    };
    let mut next = journal.old.clone();
    next.sha256 = digest.clone();
    validate_config(&next, &prefix)?;
    ensure!(
        current == journal.old || current == next,
        "upgrade journal policy does not match stored configuration"
    );
    // The same three ordered recoverable states as the original Linux installer:
    // old config+old binary; old config+new binary; new config+new binary.
    ensure!(
        (current == journal.old && installed.digest() == journal.old.sha256)
            || installed.digest() == next.sha256,
        "unexpected installed checksum during upgrade"
    );
    if installed.digest() != next.sha256 {
        prefix.replace_binary(installed, &source, &digest)?;
    } else {
        drop(installed);
    }
    if current != next {
        let old = prefix.launch_record()?;
        let observed: Launch = serde_json::from_slice(old.bytes())?;
        validate_config(&observed, &prefix)?;
        ensure!(
            observed == current,
            "launch configuration changed during upgrade"
        );
        let bytes = serde_json::to_vec_pretty(&next)?;
        ensure!(bytes.len() <= MAX_CONFIG, "launch configuration too large");
        prefix.replace_launch(old, &bytes)?;
    }
    ensure!(
        get_config(&prefix)? == next,
        "final upgraded configuration mismatch"
    );
    let verified = prefix.installed_executable()?;
    ensure!(
        verified.digest() == next.sha256,
        "final upgraded executable checksum mismatch"
    );
    drop(verified);
    // Dispose only the actual held journal after both replacements verify.
    // NTFS power-loss metadata persistence is not asserted.
    prefix.finish_journal(receipt)?;
    println!(
        "Verified Windows agent upgraded. Local authorization and state retained. No device was started."
    );
    Ok(())
}

/// Owns the actual locked state and verified installed executable for the
/// whole synchronous foreground run/logout. The dispatcher retains this
/// object until the called runtime has fully returned.
pub struct Remote {
    pub args: Vec<String>,
    pub store: Arc<Store>,
    _prefix: WindowsInstallPrefix,
    _image: BoundInstalledExecutable,
}

pub fn remote(args: &[String], logout: bool) -> Result<Remote> {
    require_unprivileged("run installed remote as a dedicated non-admin device user")?;
    let path = match args {
        [] => std::env::current_exe()?
            .parent()
            .context("executable parent")?
            .to_owned(),
        [flag, prefix] if flag == "--prefix" => PathBuf::from(prefix),
        _ => anyhow::bail!("expected only optional --prefix ABS"),
    };
    ensure!(path.is_absolute(), "--prefix must be absolute");
    text_path(&path)?;
    // current_exe above is a candidate prefix only, never the identity proof.
    let mut prefix = WindowsInstallPrefix::open_existing(&path)?;
    let initial: Launch =
        serde_json::from_slice(&prefix.read_launch()?).context("invalid launch configuration")?;
    require_restricted_launch(initial.version, initial.os_user_grant.as_ref())?;
    prefix.bind_root(&initial.root)?;
    validate_config(&initial, &prefix)?;
    let store = if logout {
        prefix.lock_state(false)?
    } else {
        lock_scope(&prefix, &initial, false)?
    };
    prefix.ensure_idle()?;
    ensure!(
        get_config(&prefix)? == initial,
        "launch configuration changed before lock"
    );
    let image = prefix.bind_running_executable(&initial.sha256)?;
    let args = initial.args(prefix.path())?;
    Ok(Remote {
        args,
        store,
        _prefix: prefix,
        _image: image,
    })
}

// Task Scheduler expands percent-enclosed environment variables in action
// fields. Do not print a definition that can reinterpret a verified path.
// Windows path validation already forbids unsuitable local volume types.
fn scheduler_path(path: &Path) -> Result<&str> {
    let text = text_path(path)?;
    ensure!(
        !text.contains('%'),
        "Task Scheduler paths must not contain percent signs"
    );
    Ok(text)
}

fn xml_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn quoted_windows_arg(arg: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for ch in arg.chars() {
        if ch == '\\' {
            slashes += 1;
        } else {
            out.extend(std::iter::repeat_n(
                '\\',
                if ch == '"' { slashes * 2 + 1 } else { slashes },
            ));
            slashes = 0;
            out.push(ch);
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

fn task_definition(prefix: &Path, sid: &str, boot: bool) -> Result<String> {
    let exe = prefix.join(BINARY);
    let command = xml_text(scheduler_path(&exe)?);
    let dir = scheduler_path(prefix)?;
    let mode = if boot {
        "remote --resume-only --prefix"
    } else {
        "remote --prefix"
    };
    let arguments = xml_text(&format!("{mode} {}", quoted_windows_arg(dir)));
    let description = if boot {
        "AI Commander independent device agent (password boot task; resume only)"
    } else {
        "AI Commander independent device agent (interactive user; manual start)"
    };
    let logon = if boot { "Password" } else { "InteractiveToken" };
    let triggers = if boot {
        "  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>\n"
    } else {
        ""
    };
    let working = xml_text(dir);
    let sid = xml_text(sid);
    Ok(format!(
        r#"<?xml version="1.0"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{description}</Description>
    <SecurityDescriptor>D:P(A;;GA;;;SY)(A;;GA;;;{sid})</SecurityDescriptor>
  </RegistrationInfo>
{triggers}  <Principals>
    <Principal id="Owner">
      <UserId>{sid}</UserId>
      <LogonType>{logon}</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>false</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Owner">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
      <WorkingDirectory>{working}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>"#
    ))
}

pub fn service(args: &[String]) -> Result<()> {
    require_unprivileged("print Windows task definition as the dedicated non-admin device user")?;
    let (boot, args) = if args.first().is_some_and(|flag| flag == "--boot") {
        (true, &args[1..])
    } else {
        (false, args)
    };
    let path = match args {
        [] => std::env::current_exe()?
            .parent()
            .context("executable parent")?
            .to_owned(),
        [flag, prefix] if flag == "--prefix" => PathBuf::from(prefix),
        _ => anyhow::bail!("expected only optional --prefix ABS"),
    };
    ensure!(path.is_absolute(), "--prefix must be absolute");
    text_path(&path)?;
    let mut prefix = WindowsInstallPrefix::open_existing(&path)?;
    let initial: Launch =
        serde_json::from_slice(&prefix.read_launch()?).context("invalid launch configuration")?;
    require_restricted_launch(initial.version, initial.os_user_grant.as_ref())?;
    prefix.bind_root(&initial.root)?;
    validate_config(&initial, &prefix)?;
    let _lock = lock_scope(&prefix, &initial, false)?;
    prefix.ensure_idle()?;
    ensure!(
        get_config(&prefix)? == initial,
        "launch configuration changed before lock"
    );
    let _image = prefix.verify_service_executable(&initial.sha256)?;
    if boot {
        let base = validate_relay(&initial.relay, initial.allow_remote_https)?;
        ensure!(
            _lock.load(base.as_str())?.is_some(),
            "boot task requires existing paired device credential"
        );
    }
    let definition = task_definition(prefix.path(), prefix.owner_sid(), boot)?;
    prefix.ensure_idle()?;
    // stdout is XML only; no scheduler contact, file creation or startup.
    println!("{definition}");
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
}
