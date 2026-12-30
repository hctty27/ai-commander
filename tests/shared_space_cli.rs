//! Disposable installed executable and real PTY; no actual Cloud or pairing.
#![cfg(all(target_os = "linux", feature = "device-runtime"))]
use ai_commander_protocol::{
    runtime_family::FamilyStamp,
    shared_space::SharedSpaceConsentRequest,
    wire::{AccessGrant, AccessMode},
};
use anyhow::{Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[test]
fn installed_share_command_requires_tty_and_records_exact_decision() -> Result<()> {
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    let prefix = home.join(format!(".aic-share-cli-fixture-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&prefix)?;
    let result = (|| -> Result<()> {
        let executable = prefix.join("agent");
        fs::copy(env!("CARGO_BIN_EXE_agent"), &executable)?;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))?;
        let request = SharedSpaceConsentRequest {
            request_id: Uuid::new_v4(),
            owner_account_id: Uuid::new_v4(),
            space_id: Uuid::new_v4(),
            space_name: "Disposable CLI fixture".to_owned(),
            share_epoch: Uuid::new_v4(),
            stamp: FamilyStamp {
                device_id: Uuid::new_v4(),
                access_grant: AccessGrant::new(
                    AccessMode::FullCurrentAccountV1,
                    Uuid::new_v4(),
                    1,
                    "a".repeat(64),
                )
                .unwrap(),
                session_generation: Uuid::new_v4(),
            },
        };
        let prompt = serde_json::json!({
            "version": 1,
            "ticket": Uuid::new_v4(),
            "expires": SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 120,
            "request": request,
        });
        let mut pending = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(prefix.join("shared-space-pending.json"))?;
        pending.write_all(&serde_json::to_vec(&prompt)?)?;
        pending.sync_all()?;
        let denied = Command::new(&executable).arg("share").output()?;
        assert!(!denied.status.success());
        let decision = prefix.join("shared-space-decision.json");
        assert!(!decision.exists());

        let mut master = -1;
        let mut slave = -1;
        ensure!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            } == 0,
            "synthetic PTY unavailable"
        );
        let mut master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        ensure!(
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
            "could not isolate PTY master"
        );
        ensure!(
            unsafe { libc::fcntl(slave.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
            "could not isolate PTY slave"
        );
        let mut child = Command::new(&executable)
            .arg("share")
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave))
            .stderr(Stdio::null())
            .spawn()?;
        master.write_all(b"yes\n")?;
        let started = std::time::Instant::now();
        let accepted = loop {
            if let Some(status) = child.try_wait()? {
                break status.success();
            }
            if started.elapsed() > std::time::Duration::from_secs(10) {
                // Only the PID spawned by this synthetic fixture.
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert!(
            accepted,
            "actual installed share terminal entry point failed"
        );
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(decision)?)?;
        assert_eq!(saved["version"], 1);
        assert_eq!(saved["approved"], true);
        assert_eq!(saved["prompt"], prompt);
        Ok(())
    })();
    let _ = fs::remove_dir_all(prefix);
    result
}

#[test]
fn installed_share_revoke_survives_restart_without_cloud() -> Result<()> {
    use ai_commander::{agent_state::OsUserPairRecord, shared_space_local::NativeShareState};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    let prefix = home.join(format!(".aic-share-revoke-fixture-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&prefix)?;
    let result = (|| -> Result<()> {
        let executable = prefix.join("agent");
        fs::copy(env!("CARGO_BIN_EXE_agent"), &executable)?;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))?;
        let pair_json = serde_json::json!({
            "version":1,
            "local_receipt":{"access_mode":"os-user","consent_version":1,
                "consent_subject":"uid:1000","cwd":"/tmp","relay_origin":"https://example.invalid"},
            "device_id":Uuid::new_v4(),
            "device_token":URL_SAFE_NO_PAD.encode([7;32]),
            "access_grant":{"mode":"full_current_account_v1","grant_id":Uuid::new_v4(),
                "epoch":1,"client_id_digest":"a".repeat(64)}
        });
        let pair: OsUserPairRecord = serde_json::from_value(pair_json.clone())?;
        let write_private = |name: &str, bytes: &[u8]| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(prefix.join(name))?;
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        };
        write_private("os-user-pair.json", &serde_json::to_vec(&pair_json)?)?;
        let request = SharedSpaceConsentRequest {
            request_id: Uuid::new_v4(),
            owner_account_id: Uuid::new_v4(),
            space_id: Uuid::new_v4(),
            space_name: "Disposable local revoke".to_owned(),
            share_epoch: Uuid::new_v4(),
            stamp: FamilyStamp {
                device_id: pair.device_id(),
                access_grant: pair.access_grant().clone(),
                session_generation: Uuid::new_v4(),
            },
        };
        let mut state = NativeShareState::default();
        state.start(request.stamp.clone())?;
        state.approve_locally(&pair, &request, |receipts| {
            write_private(
                "shared-space-receipts.json",
                &serde_json::to_vec(&serde_json::json!({
                    "version":1,"receipts":receipts
                }))?,
            )
        })?;
        let original = fs::read(prefix.join("shared-space-receipts.json"))?;
        let withdrawal = prefix.join("shared-space-withdrawals.json");
        let denied = Command::new(&executable)
            .args(["share", "revoke"])
            .output()?;
        assert!(!denied.status.success());
        assert!(!withdrawal.exists());

        let mut master = -1;
        let mut slave = -1;
        ensure!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            } == 0,
            "synthetic revoke PTY unavailable"
        );
        let mut master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        ensure!(
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
            "could not isolate PTY master"
        );
        ensure!(
            unsafe { libc::fcntl(slave.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
            "could not isolate PTY slave"
        );
        let mut child = Command::new(&executable)
            .args(["share", "revoke"])
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave))
            .stderr(Stdio::null())
            .spawn()?;
        master.write_all(b"1\nyes\n")?;
        let started = std::time::Instant::now();
        let accepted = loop {
            if let Some(status) = child.try_wait()? {
                break status.success();
            }
            if started.elapsed() > std::time::Duration::from_secs(10) {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert!(
            accepted,
            "actual installed revoke terminal entry point failed"
        );
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(&withdrawal)?)?;
        let prior: serde_json::Value = serde_json::from_slice(&original)?;
        assert_eq!(saved["version"], 1);
        assert_eq!(saved["withdrawals"][0]["pending"], true);
        assert_eq!(saved["withdrawals"][0]["receipt"], prior["receipts"][0]);
        assert_eq!(
            fs::read(prefix.join("shared-space-receipts.json"))?,
            original
        );
        Ok(())
    })();
    let _ = fs::remove_dir_all(prefix);
    result
}
