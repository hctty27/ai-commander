//! Atomic self-update, readiness-checked restart, durable sequence floor,
//! and automatic rollback for installed Linux and Windows Agents.
//!
//! Flow:
//! 1. While holding the runtime lock, `stage_update` verifies current files,
//!    writes private `.bak` backups and `.new` payloads, and publishes
//!    `update-journal.json`.
//! 2. The runtime releases its lock after closing the WebSocket cleanly:
//!    - On Linux, `apply_update_with_probe` runs in-process (safe for systemd
//!      `Restart=no` / `KillMode=control-group`), then `exec_resume` replaces
//!      the process image while preserving the same PID.
//!    - On Windows, `spawn_apply_helper` launches `agent.exe.bak apply-update`
//!      detached and exits; the helper waits for the parent PID to exit, swaps
//!      files, probes readiness, commits or rolls back, and restarts the Agent.
//! 3. If swap or readiness probing fails, all backed-up files are restored and
//!    verified, `update-state.json` is left untouched, and the old version resumes.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub const UPDATE_STATE_FILE: &str = "update-state.json";
pub const UPDATE_JOURNAL_FILE: &str = "update-journal.json";
pub const READY_PROBE_MARKER: &str =
    "Verified native OS-user readiness probe completed and stopped.";
pub const MAX_META_BYTES: u64 = 4096;
pub const MAX_LAUNCH_BYTES: u64 = 64 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(90);

#[cfg(target_os = "linux")]
pub const AGENT_FILE: &str = "agent";
#[cfg(windows)]
pub const AGENT_FILE: &str = "agent.exe";
const LAUNCH_FILE: &str = "launch.json";
const TRAY_FILE: &str = "agent-tray.exe";
const BOOT_HELPER_FILE: &str = "windows-os-user-boot-task.ps1";

fn backup_name(name: &str) -> String {
    format!("{name}.bak")
}

fn staged_name(name: &str) -> String {
    format!("{name}.new")
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateState {
    pub sequence: u64,
    pub version: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateJournal {
    pub old_sha256: String,
    pub old_launch_sha256: String,
    pub new_sha256: String,
    pub new_version: String,
    pub new_sequence: u64,
    pub request_id: String,
    pub parent_pid: u32,
    pub has_tray: bool,
    pub has_boot_helper: bool,
    pub tray_existed: bool,
    pub boot_helper_existed: bool,
    pub old_tray_sha256: Option<String>,
    pub old_boot_helper_sha256: Option<String>,
    pub new_tray_sha256: Option<String>,
    pub new_boot_helper_sha256: Option<String>,
}

pub struct StagedPayload<'a> {
    pub agent: &'a [u8],
    pub tray: Option<&'a [u8]>,
    pub boot_helper: Option<&'a [u8]>,
    pub new_sha256: &'a str,
    pub new_version: &'a str,
    pub new_sequence: u64,
    pub request_id: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyResult {
    Applied { version: String, sequence: u64 },
    RolledBack { reason: String },
}

fn valid_hex_sha(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = open_regular_read(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(target_os = "linux")]
fn open_regular_read(path: &Path) -> Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == unsafe { libc::geteuid() } && meta.nlink() == 1,
        "expected private regular file"
    );
    Ok(file)
}

#[cfg(windows)]
fn open_regular_read(path: &Path) -> Result<File> {
    use std::os::windows::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    ensure!(
        meta.is_file() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
        "expected regular non-reparse file"
    );
    Ok(File::open(path)?)
}

fn read_small_private(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    match open_regular_read(path) {
        Ok(file) => {
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::MetadataExt;
                ensure!(
                    file.metadata()?.mode() & 0o7777 == 0o600,
                    "expected mode 0600 on private metadata"
                );
            }
            let meta = file.metadata()?;
            ensure!(meta.len() <= limit, "private metadata exceeds bound");
            let mut bytes = Vec::new();
            file.take(limit + 1).read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() as u64 <= limit,
                "private metadata exceeds bound"
            );
            Ok(Some(bytes))
        }
        Err(err) => {
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            {
                Ok(None)
            } else {
                Err(err)
            }
        }
    }
}

#[cfg(windows)]
fn write_atomic(prefix: &Path, name: &str, bytes: &[u8], _mode: u32) -> Result<()> {
    crate::agent_state::WindowsInstallPrefix::open_existing(prefix)?
        .publish_update_bytes(name, bytes)
}

#[cfg(target_os = "linux")]
fn write_atomic(prefix: &Path, name: &str, bytes: &[u8], _mode: u32) -> Result<()> {
    let temp = prefix.join(format!(".{name}.tmp-{}", std::process::id()));
    let dest = prefix.join(name);
    let _ = fs::remove_file(&temp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(_mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let write_res = (|| -> Result<()> {
        let mut out = opts.open(&temp)?;
        out.write_all(bytes)?;
        out.sync_all()?;
        drop(out);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp, fs::Permissions::from_mode(_mode))?;
        }
        fs::rename(&temp, &dest)?;
        #[cfg(target_os = "linux")]
        if let Ok(dir) = File::open(prefix) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_res
}

fn copy_atomic(src: &Path, prefix: &Path, dest_name: &str, mode: u32) -> Result<String> {
    let mut file = open_regular_read(src)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let digest = sha256_bytes(&bytes);
    write_atomic(prefix, dest_name, &bytes, mode)?;
    Ok(digest)
}

fn remove_if_exists(path: &Path) {
    let _ = fs::remove_file(path);
}

fn ensure_prefix_dir(prefix: &Path) -> Result<()> {
    ensure!(prefix.is_absolute(), "absolute prefix required");
    let meta = fs::symlink_metadata(prefix).context("cannot inspect installation prefix")?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "installation prefix must be a real directory"
    );
    Ok(())
}

/// Durable sequence floor for anti-rollback protection.
/// Absent state returns `Some(0)`. Invalid, linked, or unreadable state fails closed (`None`).
pub fn read_sequence_floor(prefix: &Path) -> Option<u64> {
    let raw = read_small_private(&prefix.join(UPDATE_STATE_FILE), MAX_META_BYTES).ok()?;
    let Some(bytes) = raw else {
        return Some(0);
    };
    let state: UpdateState = serde_json::from_slice(&bytes).ok()?;
    if ai_commander_protocol::official_update::StableVersion::parse(&state.version).is_err() {
        return None;
    }
    Some(state.sequence)
}

/// Best-effort owner-private diagnostic for an update that failed before
/// the transaction journal was published. Contains no raw error or secret.
pub(crate) fn record_staging_failure(prefix: &Path) -> Result<()> {
    ensure!(!has_pending_update(prefix), "update transaction pending");
    write_atomic(
        prefix,
        "update-result.json",
        b"{\"status\":\"staging_failed\"}\n",
        0o600,
    )
}

/// Returns true if an update transaction journal is currently present in `prefix`.
pub fn has_pending_update(prefix: &Path) -> bool {
    fs::symlink_metadata(prefix.join(UPDATE_JOURNAL_FILE)).is_ok()
}

fn updated_launch_bytes(old_launch_raw: &[u8], new_sha256: &str) -> Result<Vec<u8>> {
    ensure!(valid_hex_sha(new_sha256), "invalid target sha256");
    #[derive(Deserialize)]
    struct LaunchDigest {
        sha256: String,
    }
    // The typed field rejects duplicate top-level sha256 keys. Refuse escaped or
    // ambiguous digest occurrences instead of rewriting any other launch bytes.
    let digest: LaunchDigest =
        serde_json::from_slice(old_launch_raw).context("invalid launch.json sha256")?;
    ensure!(valid_hex_sha(&digest.sha256), "invalid old launch sha256");
    let old = std::str::from_utf8(old_launch_raw)?;
    let needle = format!("\"{}\"", digest.sha256);
    let mut matches = old.match_indices(&needle);
    let (offset, _) = matches.next().context("missing literal launch sha256")?;
    ensure!(matches.next().is_none(), "ambiguous launch sha256");
    let mut out = old_launch_raw.to_vec();
    out[offset + 1..offset + 65].copy_from_slice(new_sha256.as_bytes());
    let mut expected: serde_json::Value = serde_json::from_slice(old_launch_raw)?;
    expected["sha256"] = serde_json::Value::String(new_sha256.to_owned());
    let actual: serde_json::Value = serde_json::from_slice(&out)?;
    ensure!(
        actual == expected,
        "launch modification was not limited to sha256"
    );
    let checked: LaunchDigest = serde_json::from_slice(&out)?;
    ensure!(
        checked.sha256 == new_sha256,
        "updated launch sha256 mismatch"
    );
    ensure!(
        out.len() as u64 <= MAX_LAUNCH_BYTES,
        "updated launch.json exceeds bound"
    );
    Ok(out)
}

/// Stage verified update payloads, back up current binaries/config, and publish
/// `update-journal.json`. Does not touch live binaries until the runtime releases its lock.
pub fn stage_update(prefix: &Path, payload: StagedPayload<'_>) -> Result<UpdateJournal> {
    ensure_prefix_dir(prefix)?;
    ensure!(
        !has_pending_update(prefix),
        "another update transaction is already pending"
    );
    ensure!(valid_hex_sha(payload.new_sha256), "invalid target sha256");
    ai_commander_protocol::official_update::StableVersion::parse(payload.new_version)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        sha256_bytes(payload.agent) == payload.new_sha256,
        "staged agent payload digest mismatch"
    );

    let launch_raw = read_small_private(&prefix.join(LAUNCH_FILE), MAX_LAUNCH_BYTES)?
        .context("missing launch.json")?;
    let launch_value: serde_json::Value = serde_json::from_slice(&launch_raw)?;
    let old_sha = launch_value
        .get("sha256")
        .and_then(|v| v.as_str())
        .filter(|s| valid_hex_sha(s))
        .context("launch.json missing valid sha256")?
        .to_owned();
    let old_launch_sha = sha256_bytes(&launch_raw);
    let installed_sha = sha256_file(&prefix.join(AGENT_FILE))?;
    ensure!(
        installed_sha == old_sha,
        "installed executable does not match launch.json sha256"
    );
    // Validate that launch.json can be updated cleanly before writing anything.
    let _ = updated_launch_bytes(&launch_raw, payload.new_sha256)?;

    // Back up current files.
    let backed_agent = copy_atomic(
        &prefix.join(AGENT_FILE),
        prefix,
        &backup_name(AGENT_FILE),
        0o700,
    )?;
    ensure!(backed_agent == old_sha, "agent backup verification failed");
    let backed_launch = copy_atomic(
        &prefix.join(LAUNCH_FILE),
        prefix,
        &backup_name(LAUNCH_FILE),
        0o600,
    )?;
    ensure!(
        backed_launch == old_launch_sha,
        "launch.json backup verification failed"
    );

    // Stage new agent payload and verify on disk.
    write_atomic(prefix, &staged_name(AGENT_FILE), payload.agent, 0o700)?;
    ensure!(
        sha256_file(&prefix.join(staged_name(AGENT_FILE)))? == payload.new_sha256,
        "staged agent on-disk verification failed"
    );

    let mut has_tray = false;
    let mut tray_existed = false;
    let mut old_tray_sha256 = None;
    let mut new_tray_sha256 = None;
    if let Some(tray_bytes) = payload.tray {
        has_tray = true;
        let tray_path = prefix.join(TRAY_FILE);
        if fs::symlink_metadata(&tray_path).is_ok() {
            tray_existed = true;
            old_tray_sha256 = Some(copy_atomic(
                &tray_path,
                prefix,
                &backup_name(TRAY_FILE),
                0o700,
            )?);
        }
        let digest = sha256_bytes(tray_bytes);
        write_atomic(prefix, &staged_name(TRAY_FILE), tray_bytes, 0o700)?;
        ensure!(
            sha256_file(&prefix.join(staged_name(TRAY_FILE)))? == digest,
            "staged tray verification failed"
        );
        new_tray_sha256 = Some(digest);
    }

    let mut has_boot_helper = false;
    let mut boot_helper_existed = false;
    let mut old_boot_helper_sha256 = None;
    let mut new_boot_helper_sha256 = None;
    if let Some(helper_bytes) = payload.boot_helper {
        has_boot_helper = true;
        let helper_path = prefix.join(BOOT_HELPER_FILE);
        if fs::symlink_metadata(&helper_path).is_ok() {
            boot_helper_existed = true;
            old_boot_helper_sha256 = Some(copy_atomic(
                &helper_path,
                prefix,
                &backup_name(BOOT_HELPER_FILE),
                0o600,
            )?);
        }
        let digest = sha256_bytes(helper_bytes);
        write_atomic(prefix, &staged_name(BOOT_HELPER_FILE), helper_bytes, 0o600)?;
        ensure!(
            sha256_file(&prefix.join(staged_name(BOOT_HELPER_FILE)))? == digest,
            "staged boot helper verification failed"
        );
        new_boot_helper_sha256 = Some(digest);
    }

    let journal = UpdateJournal {
        old_sha256: old_sha,
        old_launch_sha256: old_launch_sha,
        new_sha256: payload.new_sha256.to_owned(),
        new_version: payload.new_version.to_owned(),
        new_sequence: payload.new_sequence,
        request_id: payload.request_id.to_owned(),
        parent_pid: std::process::id(),
        has_tray,
        has_boot_helper,
        tray_existed,
        boot_helper_existed,
        old_tray_sha256,
        old_boot_helper_sha256,
        new_tray_sha256,
        new_boot_helper_sha256,
    };
    let raw = serde_json::to_vec_pretty(&journal)?;
    ensure!(
        raw.len() as u64 <= MAX_META_BYTES,
        "update journal too large"
    );
    write_atomic(prefix, UPDATE_JOURNAL_FILE, &raw, 0o600)?;
    Ok(journal)
}

fn read_journal(prefix: &Path) -> Result<UpdateJournal> {
    let raw = read_small_private(&prefix.join(UPDATE_JOURNAL_FILE), MAX_META_BYTES)?
        .context("missing update-journal.json")?;
    let journal: UpdateJournal =
        serde_json::from_slice(&raw).context("invalid update-journal.json")?;
    ensure!(
        valid_hex_sha(&journal.old_sha256)
            && valid_hex_sha(&journal.old_launch_sha256)
            && valid_hex_sha(&journal.new_sha256),
        "invalid hashes in update journal"
    );
    ai_commander_protocol::official_update::StableVersion::parse(&journal.new_version)
        .map_err(anyhow::Error::msg)?;
    Ok(journal)
}

fn rollback_files(prefix: &Path, journal: &UpdateJournal) -> Result<()> {
    let agent_bak = prefix.join(backup_name(AGENT_FILE));
    ensure!(
        sha256_file(&agent_bak)? == journal.old_sha256,
        "agent backup checksum mismatch during rollback"
    );
    if sha256_file(&prefix.join(AGENT_FILE)).ok().as_deref() != Some(&journal.old_sha256) {
        copy_atomic(&agent_bak, prefix, AGENT_FILE, 0o700)?;
    }
    ensure!(
        sha256_file(&prefix.join(AGENT_FILE))? == journal.old_sha256,
        "restored agent checksum mismatch"
    );

    let launch_bak = prefix.join(backup_name(LAUNCH_FILE));
    ensure!(
        sha256_file(&launch_bak)? == journal.old_launch_sha256,
        "launch.json backup checksum mismatch during rollback"
    );
    if sha256_file(&prefix.join(LAUNCH_FILE)).ok().as_deref() != Some(&journal.old_launch_sha256) {
        copy_atomic(&launch_bak, prefix, LAUNCH_FILE, 0o600)?;
    }
    ensure!(
        sha256_file(&prefix.join(LAUNCH_FILE))? == journal.old_launch_sha256,
        "restored launch.json checksum mismatch"
    );

    if journal.has_tray {
        if journal.tray_existed {
            let tray_bak = prefix.join(backup_name(TRAY_FILE));
            if let Some(expected) = journal.old_tray_sha256.as_deref() {
                ensure!(
                    sha256_file(&tray_bak)? == expected,
                    "tray backup checksum mismatch during rollback"
                );
                if sha256_file(&prefix.join(TRAY_FILE)).ok().as_deref() != Some(expected) {
                    copy_atomic(&tray_bak, prefix, TRAY_FILE, 0o700)?;
                }
                ensure!(
                    sha256_file(&prefix.join(TRAY_FILE))? == expected,
                    "restored tray checksum mismatch"
                );
            } else {
                bail!("missing old tray checksum");
            }
        } else {
            remove_if_exists(&prefix.join(TRAY_FILE));
        }
    }

    if journal.has_boot_helper {
        if journal.boot_helper_existed {
            let helper_bak = prefix.join(backup_name(BOOT_HELPER_FILE));
            if let Some(expected) = journal.old_boot_helper_sha256.as_deref() {
                ensure!(
                    sha256_file(&helper_bak)? == expected,
                    "boot helper backup checksum mismatch during rollback"
                );
                if sha256_file(&prefix.join(BOOT_HELPER_FILE)).ok().as_deref() != Some(expected) {
                    copy_atomic(&helper_bak, prefix, BOOT_HELPER_FILE, 0o600)?;
                }
                ensure!(
                    sha256_file(&prefix.join(BOOT_HELPER_FILE))? == expected,
                    "restored boot helper checksum mismatch"
                );
            } else {
                bail!("missing old boot helper checksum");
            }
        } else {
            remove_if_exists(&prefix.join(BOOT_HELPER_FILE));
        }
    }
    Ok(())
}

fn cleanup_staged_and_journal(prefix: &Path, keep_agent_bak: bool) {
    remove_if_exists(&prefix.join(UPDATE_JOURNAL_FILE));
    remove_if_exists(&prefix.join(staged_name(AGENT_FILE)));
    remove_if_exists(&prefix.join(staged_name(TRAY_FILE)));
    remove_if_exists(&prefix.join(staged_name(BOOT_HELPER_FILE)));
    remove_if_exists(&prefix.join(backup_name(LAUNCH_FILE)));
    remove_if_exists(&prefix.join(backup_name(TRAY_FILE)));
    remove_if_exists(&prefix.join(backup_name(BOOT_HELPER_FILE)));
    if !keep_agent_bak {
        remove_if_exists(&prefix.join(backup_name(AGENT_FILE)));
    }
}

/// Apply the pending update journal atomically, run `probe`, persist the new
/// sequence floor on success, or automatically roll back on any swap/probe failure.
pub fn apply_update_with_probe(
    prefix: &Path,
    probe: impl FnOnce(&Path) -> Result<()>,
) -> Result<ApplyResult> {
    ensure_prefix_dir(prefix)?;
    let journal = read_journal(prefix)?;

    // Verify all backups and staged payloads before touching any live file.
    ensure!(
        sha256_file(&prefix.join(backup_name(AGENT_FILE)))? == journal.old_sha256,
        "agent backup checksum mismatch"
    );
    let old_launch_raw =
        read_small_private(&prefix.join(backup_name(LAUNCH_FILE)), MAX_LAUNCH_BYTES)?
            .context("missing launch.json backup")?;
    ensure!(
        sha256_bytes(&old_launch_raw) == journal.old_launch_sha256,
        "launch.json backup checksum mismatch"
    );
    ensure!(
        sha256_file(&prefix.join(staged_name(AGENT_FILE)))? == journal.new_sha256,
        "staged agent checksum mismatch"
    );
    if journal.has_tray {
        let expected = journal
            .new_tray_sha256
            .as_deref()
            .context("missing staged tray checksum")?;
        ensure!(
            sha256_file(&prefix.join(staged_name(TRAY_FILE)))? == expected,
            "staged tray checksum mismatch"
        );
    }
    if journal.has_boot_helper {
        let expected = journal
            .new_boot_helper_sha256
            .as_deref()
            .context("missing staged boot helper checksum")?;
        ensure!(
            sha256_file(&prefix.join(staged_name(BOOT_HELPER_FILE)))? == expected,
            "staged boot helper checksum mismatch"
        );
    }
    let next_launch = updated_launch_bytes(&old_launch_raw, &journal.new_sha256)?;

    // Swap live files atomically. On any failure, roll back immediately.
    let swap = (|| -> Result<()> {
        copy_atomic(
            &prefix.join(staged_name(AGENT_FILE)),
            prefix,
            AGENT_FILE,
            0o700,
        )?;
        ensure!(
            sha256_file(&prefix.join(AGENT_FILE))? == journal.new_sha256,
            "replaced agent checksum mismatch"
        );
        write_atomic(prefix, LAUNCH_FILE, &next_launch, 0o600)?;
        if journal.has_tray {
            copy_atomic(
                &prefix.join(staged_name(TRAY_FILE)),
                prefix,
                TRAY_FILE,
                0o700,
            )?;
        }
        if journal.has_boot_helper {
            copy_atomic(
                &prefix.join(staged_name(BOOT_HELPER_FILE)),
                prefix,
                BOOT_HELPER_FILE,
                0o600,
            )?;
        }
        Ok(())
    })();

    if let Err(err) = swap {
        rollback_files(prefix, &journal).context("rollback failed after swap error")?;
        cleanup_staged_and_journal(prefix, cfg!(windows));
        return Ok(ApplyResult::RolledBack {
            reason: err.to_string(),
        });
    }

    // Verify the new binary actually starts and reaches readiness.
    if let Err(err) = probe(prefix) {
        rollback_files(prefix, &journal)
            .context("rollback failed after readiness probe failure")?;
        cleanup_staged_and_journal(prefix, cfg!(windows));
        return Ok(ApplyResult::RolledBack {
            reason: err.to_string(),
        });
    }

    // Commit durable sequence floor only after the new binary passes readiness.
    let state = UpdateState {
        sequence: journal.new_sequence,
        version: journal.new_version.clone(),
    };
    let state_bytes = serde_json::to_vec_pretty(&state)?;
    if let Err(err) = write_atomic(prefix, UPDATE_STATE_FILE, &state_bytes, 0o600) {
        rollback_files(prefix, &journal).context("rollback failed after state commit failure")?;
        cleanup_staged_and_journal(prefix, cfg!(windows));
        return Ok(ApplyResult::RolledBack {
            reason: err.to_string(),
        });
    }
    cleanup_staged_and_journal(prefix, cfg!(windows));
    Ok(ApplyResult::Applied {
        version: journal.new_version,
        sequence: journal.new_sequence,
    })
}

/// Run the native readiness probe against the newly installed executable with a hard timeout.
pub fn run_readiness_probe(prefix: &Path) -> Result<()> {
    let mut child = Command::new(prefix.join(AGENT_FILE))
        .args(["remote", "--probe-os-user-ready", "--prefix"])
        .arg(prefix)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("failed to spawn updated agent for readiness probe")?;
    let stdout = child.stdout.take().context("missing probe stdout")?;
    let reader = thread::spawn(move || -> Result<String> {
        let mut out = String::new();
        stdout.take(64 * 1024).read_to_string(&mut out)?;
        Ok(out)
    });

    let deadline = Instant::now() + PROBE_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            bail!("readiness probe timed out");
        }
        thread::sleep(Duration::from_millis(100));
    };

    let output = reader
        .join()
        .map_err(|_| anyhow::anyhow!("probe output reader panicked"))??;
    ensure!(
        status.success(),
        "readiness probe exited with status {status}"
    );
    ensure!(
        output.lines().any(|line| line.trim() == READY_PROBE_MARKER),
        "readiness probe did not report ready marker"
    );
    Ok(())
}

/// Best-effort crash recovery on startup.
/// If a leftover `update-journal.json` is present, roll back to the verified `.bak` files.
/// Otherwise remove any leftover `agent.bak` / `agent.exe.bak` from a prior Windows update.
pub fn recover_incomplete(prefix: &Path) -> Result<bool> {
    if !has_pending_update(prefix) {
        remove_if_exists(&prefix.join(backup_name(AGENT_FILE)));
        return Ok(false);
    }
    let journal = read_journal(prefix)?;
    rollback_files(prefix, &journal)?;
    cleanup_staged_and_journal(prefix, false);
    Ok(true)
}

/// Replace the current Linux process image with the installed Agent binary,
/// preserving PID and systemd cgroup (`Restart=no` / `KillMode=control-group`).
#[cfg(target_os = "linux")]
pub fn exec_resume(prefix: &Path, resume: bool) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let flag = if resume {
        "--resume-os-user"
    } else {
        "--run-os-user"
    };
    let err = Command::new(prefix.join(AGENT_FILE))
        .args(["remote", flag, "--prefix"])
        .arg(prefix)
        .exec();
    Err(anyhow::Error::new(err).context("failed to exec updated agent"))
}

/// An owned tray child exits with these codes after relinquishing its native
/// runtime and file handles. Only its controller can initiate the tray handoff.
#[cfg(windows)]
pub const TRAY_UPDATE_EXIT_CODE: i32 = 73;
#[cfg(windows)]
pub const TRAY_RECOVER_EXIT_CODE: i32 = 74;

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowsRestart {
    Tray,
    Resume,
    Once,
}

#[cfg(windows)]
impl WindowsRestart {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tray => "tray",
            Self::Resume => "resume",
            Self::Once => "once",
        }
    }
    fn parse(value: &str) -> Result<Self> {
        match value {
            "tray" => Ok(Self::Tray),
            "resume" => Ok(Self::Resume),
            "once" => Ok(Self::Once),
            _ => bail!("invalid Windows restart mode"),
        }
    }
}

#[cfg(windows)]
fn process_creation(handle: windows_sys::Win32::Foundation::HANDLE) -> Result<u64> {
    use windows_sys::Win32::{Foundation::FILETIME, System::Threading::GetProcessTimes};
    let mut creation: FILETIME = unsafe { std::mem::zeroed() };
    let mut exit = creation;
    let mut kernel = creation;
    let mut user = creation;
    ensure!(
        unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) } != 0,
        "cannot identify Windows update parent"
    );
    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

/// Start the verified backup executable, detached, before leaving the owned
/// runtime/tray process. The helper cannot change files until this exact
/// process has exited; a timeout never authorizes force termination.
#[cfg(windows)]
pub fn spawn_apply_helper(prefix: &Path, mode: WindowsRestart, recover: bool) -> Result<()> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let journal = read_journal(prefix)?;
    let backup = prefix.join(backup_name(AGENT_FILE));
    ensure!(
        sha256_file(&backup)? == journal.old_sha256,
        "update helper backup checksum mismatch"
    );
    let created = process_creation(unsafe { GetCurrentProcess() })?;
    let mut command = Command::new(backup);
    command
        .args(["apply-update", "--prefix"])
        .arg(prefix)
        .args(["--restart-mode", mode.as_str(), "--wait-pid"])
        .arg(std::process::id().to_string())
        .arg("--wait-created")
        .arg(created.to_string());
    if recover {
        command.arg("--recover");
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0000_0200 | 0x0000_0008)
        .spawn()
        .context("failed to launch detached update helper")?;
    Ok(())
}

#[cfg(windows)]
fn spawn_resume_detached(prefix: &Path, mode: WindowsRestart) -> Result<()> {
    use std::os::windows::process::CommandExt;
    let mut command = if mode == WindowsRestart::Tray {
        let mut command = Command::new(prefix.join(TRAY_FILE));
        command.arg("--prefix");
        command
    } else {
        let mut command = Command::new(prefix.join(AGENT_FILE));
        let flag = if mode == WindowsRestart::Once {
            "--run-os-user"
        } else {
            "--resume-os-user"
        };
        command.args(["remote", flag, "--prefix"]);
        command
    };
    command
        .arg(prefix)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0000_0200 | 0x0000_0008)
        .spawn()
        .context("failed to restart installed Windows controller after update")?;
    Ok(())
}

#[cfg(windows)]
fn wait_for_parent_exit(pid: u32, created: u64) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0},
        System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            WaitForSingleObject,
        },
    };
    ensure!(
        pid != 0 && pid != std::process::id(),
        "invalid update parent PID"
    );
    let handle = unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    if handle.is_null() {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            return Ok(()); // Exact parent has already gone.
        }
        return Err(err).context("cannot wait for Windows update parent");
    }
    let result = (|| -> Result<()> {
        if process_creation(handle)? != created {
            return Ok(()); // PID was reused after the exact parent exited.
        }
        ensure!(
            unsafe { WaitForSingleObject(handle, 30_000) } == WAIT_OBJECT_0,
            "Windows update parent did not exit"
        );
        Ok(())
    })();
    unsafe {
        CloseHandle(handle);
    }
    result
}

/// CLI entrypoint: Linux takes only --prefix; Windows also requires an exact
/// process handoff and a restart mode to preserve controller ownership.
pub fn apply_update_cli(args: &[String]) -> Result<()> {
    #[cfg(target_os = "linux")]
    let [flag, raw_prefix] = args else {
        bail!("expected apply-update --prefix ABS");
    };
    #[cfg(windows)]
    let [
        flag,
        raw_prefix,
        mode_flag,
        raw_mode,
        pid_flag,
        raw_pid,
        created_flag,
        raw_created,
        rest @ ..,
    ] = args
    else {
        bail!("expected explicit Windows update handoff");
    };
    ensure!(flag == "--prefix", "expected apply-update --prefix ABS");
    let prefix = PathBuf::from(raw_prefix);
    ensure_prefix_dir(&prefix)?;

    #[cfg(windows)]
    let mode = {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        ensure!(
            mode_flag == "--restart-mode"
                && pid_flag == "--wait-pid"
                && created_flag == "--wait-created",
            "invalid Windows update handoff"
        );
        ensure!(
            rest.is_empty() || (rest.len() == 1 && rest[0] == "--recover"),
            "invalid Windows update handoff"
        );
        let mode = WindowsRestart::parse(raw_mode)?;
        // Owner-bound prefix and an exclusive transaction lock prevent two
        // helpers from swapping concurrently. Never follow a reparse point.
        let _prefix_guard = crate::agent_state::WindowsInstallPrefix::open_existing(&prefix)?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(prefix.join("update-operation.lock"))?;
        let meta = lock.metadata()?;
        ensure!(
            meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "unsafe Windows update transaction lock"
        );
        wait_for_parent_exit(raw_pid.parse()?, raw_created.parse()?)?;
        let journal = read_journal(&prefix)?;
        ensure!(
            sha256_file(&std::env::current_exe()?)? == journal.old_sha256,
            "running update helper does not match backup checksum"
        );
        if !rest.is_empty() {
            recover_incomplete(&prefix)?;
            drop(lock);
            spawn_resume_detached(&prefix, mode)?;
            return Ok(());
        }
        // Keep the transaction lock through swap, probe and rollback.
        (mode, lock, _prefix_guard)
    };

    let result = apply_update_with_probe(&prefix, run_readiness_probe);
    #[cfg(windows)]
    {
        let status = match &result {
            Ok(ApplyResult::Applied { .. }) => b"{\"status\":\"applied\"}\n".as_slice(),
            Ok(ApplyResult::RolledBack { .. }) => b"{\"status\":\"rolled_back\"}\n".as_slice(),
            Err(_) => b"{\"status\":\"failed\"}\n".as_slice(),
        };
        let _ = write_atomic(&prefix, "update-result.json", status, 0o600);
    }
    let result = result?;
    match &result {
        ApplyResult::Applied { version, sequence } => {
            println!("Updated to {version} (sequence {sequence}) and verified ready.");
        }
        ApplyResult::RolledBack { reason } => {
            eprintln!("Update failed and rolled back to previous version: {reason}");
        }
    }

    #[cfg(target_os = "linux")]
    exec_resume(&prefix, true)?;

    #[cfg(windows)]
    {
        let (restart, lock, _prefix_guard) = mode;
        drop(lock);
        spawn_resume_detached(&prefix, restart)?;
        if matches!(result, ApplyResult::RolledBack { .. }) {
            bail!("update rolled back after readiness failure");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn temp_prefix() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aic-auto-update-{}", Uuid::new_v4()));
        #[cfg(target_os = "linux")]
        fs::create_dir(&dir).unwrap();
        #[cfg(windows)]
        {
            let root = dir.with_extension("working");
            fs::create_dir(&root).unwrap();
            drop(crate::agent_state::WindowsInstallPrefix::create(&dir, &root).unwrap());
            fs::remove_dir(&root).unwrap();
        }
        dir
    }

    fn seed_install(prefix: &Path, old_bin: &[u8]) -> (String, String) {
        let old_sha = sha256_bytes(old_bin);
        write_atomic(prefix, AGENT_FILE, old_bin, 0o700).unwrap();
        let launch = serde_json::to_vec_pretty(&serde_json::json!({
            "version": 3,
            "sha256": old_sha,
            "relay": "https://ai-commander.hcsi.cc/",
            "name": "test-device"
        }))
        .unwrap();
        let old_launch_sha = sha256_bytes(&launch);
        write_atomic(prefix, LAUNCH_FILE, &launch, 0o600).unwrap();
        (old_sha, old_launch_sha)
    }

    #[test]
    fn launch_update_preserves_canonical_bytes_and_refuses_ambiguous_digest() {
        let old = "a".repeat(64);
        let new = "b".repeat(64);
        let launch = format!(
            "{{\n  \"version\": 3,\n  \"name\": \"设备\",\n  \"sha256\": \"{old}\",\n  \"root\": \"C:/work\"\n}}\n"
        );
        let updated = updated_launch_bytes(launch.as_bytes(), &new).unwrap();
        assert_eq!(updated, launch.replace(&old, &new).into_bytes());
        let duplicate = format!("{{\"sha256\":\"{old}\",\"sha256\":\"{new}\"}}");
        assert!(updated_launch_bytes(duplicate.as_bytes(), &new).is_err());
        let ambiguous = format!("{{\"sha256\":\"{old}\",\"name\":\"{old}\"}}");
        assert!(updated_launch_bytes(ambiguous.as_bytes(), &new).is_err());
    }

    #[test]
    fn apply_success_swaps_updates_floor_and_cleans_up() {
        let dir = temp_prefix();
        let (_old_sha, _old_launch_sha) = seed_install(&dir, b"old-binary-v1");
        let new_bin = b"new-binary-v2";
        let new_sha = sha256_bytes(new_bin);

        assert_eq!(read_sequence_floor(&dir), Some(0));
        stage_update(
            &dir,
            StagedPayload {
                agent: new_bin,
                tray: None,
                boot_helper: None,
                new_sha256: &new_sha,
                new_version: "v0.3.1",
                new_sequence: 2,
                request_id: "req-1",
            },
        )
        .unwrap();
        assert!(has_pending_update(&dir));

        let res = apply_update_with_probe(&dir, |p| {
            assert_eq!(sha256_file(&p.join(AGENT_FILE)).unwrap(), new_sha);
            let launch: serde_json::Value =
                serde_json::from_slice(&fs::read(p.join(LAUNCH_FILE)).unwrap()).unwrap();
            assert_eq!(launch["sha256"], new_sha);
            Ok(())
        })
        .unwrap();

        assert_eq!(
            res,
            ApplyResult::Applied {
                version: "v0.3.1".to_owned(),
                sequence: 2
            }
        );
        assert_eq!(fs::read(dir.join(AGENT_FILE)).unwrap(), new_bin);
        assert_eq!(read_sequence_floor(&dir), Some(2));
        assert!(!has_pending_update(&dir));
        assert!(!dir.join(staged_name(AGENT_FILE)).exists());
        assert!(!dir.join(backup_name(LAUNCH_FILE)).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn failed_probe_rolls_back_and_keeps_sequence_floor() {
        let dir = temp_prefix();
        let old_bin = b"old-binary-v1";
        let (old_sha, old_launch_sha) = seed_install(&dir, old_bin);
        let new_bin = b"broken-binary-v2";
        let new_sha = sha256_bytes(new_bin);

        stage_update(
            &dir,
            StagedPayload {
                agent: new_bin,
                tray: None,
                boot_helper: None,
                new_sha256: &new_sha,
                new_version: "v0.3.1",
                new_sequence: 5,
                request_id: "req-2",
            },
        )
        .unwrap();

        let res = apply_update_with_probe(&dir, |_| bail!("simulated crash on startup")).unwrap();
        assert!(matches!(res, ApplyResult::RolledBack { .. }));
        assert_eq!(sha256_file(&dir.join(AGENT_FILE)).unwrap(), old_sha);
        assert_eq!(sha256_file(&dir.join(LAUNCH_FILE)).unwrap(), old_launch_sha);
        assert_eq!(read_sequence_floor(&dir), Some(0));
        assert!(!has_pending_update(&dir));
        assert!(!dir.join(staged_name(AGENT_FILE)).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn recover_incomplete_restores_from_leftover_journal() {
        let dir = temp_prefix();
        let (old_sha, old_launch_sha) = seed_install(&dir, b"old-binary-v1");
        let new_bin = b"partial-binary-v2";
        let new_sha = sha256_bytes(new_bin);

        stage_update(
            &dir,
            StagedPayload {
                agent: new_bin,
                tray: None,
                boot_helper: None,
                new_sha256: &new_sha,
                new_version: "v0.3.1",
                new_sequence: 3,
                request_id: "req-3",
            },
        )
        .unwrap();
        // Simulate crash after overwriting agent and launch.json.
        write_atomic(&dir, AGENT_FILE, new_bin, 0o700).unwrap();
        write_atomic(&dir, LAUNCH_FILE, b"{\"broken\":true}", 0o600).unwrap();

        assert!(recover_incomplete(&dir).unwrap());
        assert_eq!(sha256_file(&dir.join(AGENT_FILE)).unwrap(), old_sha);
        assert_eq!(sha256_file(&dir.join(LAUNCH_FILE)).unwrap(), old_launch_sha);
        assert!(!has_pending_update(&dir));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_update_state_fails_closed() {
        let dir = temp_prefix();
        write_atomic(&dir, UPDATE_STATE_FILE, b"{not json", 0o600).unwrap();
        assert_eq!(read_sequence_floor(&dir), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn optional_tray_and_boot_helper_roll_back_cleanly() {
        let dir = temp_prefix();
        let (old_sha, old_launch_sha) = seed_install(&dir, b"old-agent");
        let old_tray = b"old-tray";
        write_atomic(&dir, TRAY_FILE, old_tray, 0o700).unwrap();
        // Leave boot helper absent initially to verify rollback removes newly added helper.
        let new_agent = b"new-agent";
        let new_sha = sha256_bytes(new_agent);

        stage_update(
            &dir,
            StagedPayload {
                agent: new_agent,
                tray: Some(b"new-tray"),
                boot_helper: Some(b"new-boot-helper"),
                new_sha256: &new_sha,
                new_version: "v0.3.2",
                new_sequence: 4,
                request_id: "req-4",
            },
        )
        .unwrap();

        let res = apply_update_with_probe(&dir, |p| {
            assert_eq!(fs::read(p.join(TRAY_FILE)).unwrap(), b"new-tray");
            assert_eq!(
                fs::read(p.join(BOOT_HELPER_FILE)).unwrap(),
                b"new-boot-helper"
            );
            bail!("tray startup failed")
        })
        .unwrap();

        assert!(matches!(res, ApplyResult::RolledBack { .. }));
        assert_eq!(sha256_file(&dir.join(AGENT_FILE)).unwrap(), old_sha);
        assert_eq!(sha256_file(&dir.join(LAUNCH_FILE)).unwrap(), old_launch_sha);
        assert_eq!(fs::read(dir.join(TRAY_FILE)).unwrap(), old_tray);
        assert!(!dir.join(BOOT_HELPER_FILE).exists());
        assert_eq!(read_sequence_floor(&dir), Some(0));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_readiness_probe_commits_on_marker_and_rolls_back_otherwise() {
        // 1. Passing script prints exact READY_PROBE_MARKER and exits 0.
        let dir = temp_prefix();
        seed_install(&dir, b"#!/bin/sh\nexit 0\n");
        let good = format!("#!/bin/sh\nprintf '%s\\n' '{READY_PROBE_MARKER}'\nexit 0\n");
        let good_sha = sha256_bytes(good.as_bytes());
        stage_update(
            &dir,
            StagedPayload {
                agent: good.as_bytes(),
                tray: None,
                boot_helper: None,
                new_sha256: &good_sha,
                new_version: "v0.3.1",
                new_sequence: 7,
                request_id: "req-good",
            },
        )
        .unwrap();
        assert_eq!(
            apply_update_with_probe(&dir, run_readiness_probe).unwrap(),
            ApplyResult::Applied {
                version: "v0.3.1".to_owned(),
                sequence: 7
            }
        );
        assert_eq!(read_sequence_floor(&dir), Some(7));
        fs::remove_dir_all(&dir).unwrap();

        // 2. Failing script exits non-zero -> automatic rollback.
        let dir = temp_prefix();
        let (old_sha, old_launch_sha) = seed_install(&dir, b"#!/bin/sh\nexit 0\n");
        let bad = b"#!/bin/sh\nexit 1\n";
        let bad_sha = sha256_bytes(bad);
        stage_update(
            &dir,
            StagedPayload {
                agent: bad,
                tray: None,
                boot_helper: None,
                new_sha256: &bad_sha,
                new_version: "v0.3.2",
                new_sequence: 8,
                request_id: "req-bad",
            },
        )
        .unwrap();
        assert!(matches!(
            apply_update_with_probe(&dir, run_readiness_probe).unwrap(),
            ApplyResult::RolledBack { .. }
        ));
        assert_eq!(sha256_file(&dir.join(AGENT_FILE)).unwrap(), old_sha);
        assert_eq!(sha256_file(&dir.join(LAUNCH_FILE)).unwrap(), old_launch_sha);
        assert_eq!(read_sequence_floor(&dir), Some(0));
        fs::remove_dir_all(&dir).unwrap();

        // 3. Silent script exits 0 without ready marker -> automatic rollback.
        let dir = temp_prefix();
        let (old_sha, old_launch_sha) = seed_install(&dir, b"#!/bin/sh\nexit 0\n");
        let silent = b"#!/bin/sh\nprintf 'not ready\\n'\nexit 0\n";
        let silent_sha = sha256_bytes(silent);
        stage_update(
            &dir,
            StagedPayload {
                agent: silent,
                tray: None,
                boot_helper: None,
                new_sha256: &silent_sha,
                new_version: "v0.3.3",
                new_sequence: 9,
                request_id: "req-silent",
            },
        )
        .unwrap();
        assert!(matches!(
            apply_update_with_probe(&dir, run_readiness_probe).unwrap(),
            ApplyResult::RolledBack { .. }
        ));
        assert_eq!(sha256_file(&dir.join(AGENT_FILE)).unwrap(), old_sha);
        assert_eq!(sha256_file(&dir.join(LAUNCH_FILE)).unwrap(), old_launch_sha);
        assert_eq!(read_sequence_floor(&dir), Some(0));
        fs::remove_dir_all(&dir).unwrap();
    }
}
