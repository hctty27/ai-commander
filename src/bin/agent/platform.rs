//! Foreground device process identity and local stop events.
//! Linux retains its dedicated non-root user check and SIGTERM/SIGINT
//! behavior; Windows checks the effective process token and native console
//! Ctrl+C / Ctrl+Break events. No impersonation, elevation or service install.
use anyhow::{Result, ensure};

#[cfg(unix)]
pub(super) fn require_unprivileged(message: &str) -> Result<()> {
    ensure!(unsafe { libc::geteuid() } != 0, "{message}");
    Ok(())
}

#[cfg(unix)]
pub(super) struct LocalStop {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
}
#[cfg(unix)]
impl LocalStop {
    pub(super) fn new() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            term: signal(SignalKind::terminate())?,
            int: signal(SignalKind::interrupt())?,
        })
    }
    pub(super) async fn wait(&mut self) {
        tokio::select! {_=self.term.recv()=>{},_=self.int.recv()=>{}}
    }
}

#[cfg(windows)]
mod windows_token {
    use anyhow::{Context, Result, ensure};
    use std::{
        mem::size_of,
        os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Foundation::HANDLE,
        Security::{
            CheckTokenMembership, CreateWellKnownSid, DuplicateToken, EqualSid, GetSidSubAuthority,
            GetSidSubAuthorityCount, GetTokenInformation, IsValidSid, PSID, SecurityImpersonation,
            TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL,
            TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenIntegrityLevel, TokenUser,
            WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLocalServiceSid,
            WinLocalSystemSid, WinNetworkServiceSid,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    fn api(ok: i32, label: &str) -> Result<()> {
        if ok == 0 {
            Err(std::io::Error::last_os_error()).context(label.to_owned())
        } else {
            Ok(())
        }
    }
    fn own(h: HANDLE) -> Result<OwnedHandle> {
        ensure!(!h.is_null(), "missing process token handle");
        Ok(unsafe { OwnedHandle::from_raw_handle(h) })
    }
    pub(super) fn current_token() -> Result<OwnedHandle> {
        let mut h = null_mut();
        api(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut h) },
            "open current device process token",
        )?;
        own(h)
    }
    fn token_info(
        token: &OwnedHandle,
        class: TOKEN_INFORMATION_CLASS,
        min: usize,
    ) -> Result<Vec<usize>> {
        let mut n = 0u32;
        unsafe {
            GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &mut n);
        }
        ensure!(
            (n as usize) >= min && n <= 65536,
            "invalid process token information size"
        );
        let mut storage = vec![0usize; (n as usize).div_ceil(size_of::<usize>())];
        api(
            unsafe {
                GetTokenInformation(
                    token.as_raw_handle(),
                    class,
                    storage.as_mut_ptr().cast(),
                    n,
                    &mut n,
                )
            },
            "read current device process token information",
        )?;
        ensure!(
            (n as usize) >= min && (n as usize) <= storage.len() * size_of::<usize>(),
            "invalid returned process token information size"
        );
        Ok(storage)
    }
    fn known(kind: WELL_KNOWN_SID_TYPE) -> Result<Vec<usize>> {
        let mut storage = vec![0usize; 16];
        let mut n = (storage.len() * size_of::<usize>()) as u32;
        api(
            unsafe { CreateWellKnownSid(kind, null_mut(), storage.as_mut_ptr().cast(), &mut n) },
            "resolve built-in Windows principal",
        )?;
        Ok(storage)
    }
    fn valid_sid(sid: PSID) -> Result<()> {
        ensure!(
            !sid.is_null() && unsafe { IsValidSid(sid) } != 0,
            "invalid Windows token SID"
        );
        Ok(())
    }
    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Facts {
        pub(super) elevated: bool,
        pub(super) active_admin: bool,
        pub(super) builtin_service: bool,
        pub(super) integrity_rid: u32,
    }
    impl Facts {
        pub(super) fn unprivileged(&self) -> bool {
            // MEDIUM+ is 0x2100 and HIGH is 0x3000. Permit only below HIGH
            // integrity, a non-elevated token, and no enabled admin group
            // or built-in service identity. A filtered admin account's
            // deny-only SID is not an active administrator (like Unix sudo
            // availability without effective root); no elevation is invoked.
            !self.elevated
                && !self.active_admin
                && !self.builtin_service
                && self.integrity_rid < 0x3000
        }
    }
    pub(super) fn inspect(token: &OwnedHandle) -> Result<Facts> {
        let elevation = token_info(token, TokenElevation, size_of::<TOKEN_ELEVATION>())?;
        let elevated =
            unsafe { (*elevation.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated } != 0;

        let user = token_info(token, TokenUser, size_of::<TOKEN_USER>())?;
        let user_sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        valid_sid(user_sid)?;
        let mut builtin_service = false;
        for kind in [WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid] {
            let mut sid = known(kind)?;
            if unsafe { EqualSid(user_sid, sid.as_mut_ptr().cast()) } != 0 {
                builtin_service = true;
            }
        }
        let label = token_info(
            token,
            TokenIntegrityLevel,
            size_of::<TOKEN_MANDATORY_LABEL>(),
        )?;
        let sid = unsafe { (*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid };
        valid_sid(sid)?;
        let count = unsafe { GetSidSubAuthorityCount(sid) };
        ensure!(
            !count.is_null() && unsafe { *count } > 0,
            "invalid Windows integrity SID"
        );
        let last = unsafe { GetSidSubAuthority(sid, u32::from(*count) - 1) };
        ensure!(!last.is_null(), "invalid Windows integrity level");
        let integrity_rid = unsafe { *last };

        // CheckTokenMembership needs an impersonation-form token. Duplicate
        // solely for the effective group query, never impersonate or switch
        // identity. No other process token is opened.
        let mut duplicate = null_mut();
        api(
            unsafe { DuplicateToken(token.as_raw_handle(), SecurityImpersonation, &mut duplicate) },
            "duplicate current token for enabled-group query",
        )?;
        let duplicate = own(duplicate)?;
        let mut administrators = known(WinBuiltinAdministratorsSid)?;
        let mut member = 0;
        api(
            unsafe {
                CheckTokenMembership(
                    duplicate.as_raw_handle(),
                    administrators.as_mut_ptr().cast(),
                    &mut member,
                )
            },
            "query enabled administrators membership",
        )?;
        Ok(Facts {
            elevated,
            active_admin: member != 0,
            builtin_service,
            integrity_rid,
        })
    }

    #[cfg(test)]
    pub(super) fn linked_token(token: &OwnedHandle) -> Result<Option<OwnedHandle>> {
        use windows_sys::Win32::Security::{
            TOKEN_ELEVATION_TYPE, TOKEN_LINKED_TOKEN, TokenElevationType, TokenElevationTypeFull,
            TokenLinkedToken,
        };
        let e = token_info(token, TokenElevationType, size_of::<TOKEN_ELEVATION_TYPE>())?;
        let ty = unsafe { *e.as_ptr().cast::<TOKEN_ELEVATION_TYPE>() };
        if ty != TokenElevationTypeFull {
            return Ok(None);
        }
        // Read-only query of the current token's linked identity, never use
        // it to run anything. Some runner tokens do not have a linked token.
        let l = token_info(token, TokenLinkedToken, size_of::<TOKEN_LINKED_TOKEN>())?;
        let h = unsafe { (*l.as_ptr().cast::<TOKEN_LINKED_TOKEN>()).LinkedToken };
        Ok(Some(own(h)?))
    }
}

#[cfg(windows)]
pub(super) fn require_unprivileged(message: &str) -> Result<()> {
    let token = windows_token::current_token()?;
    let facts = windows_token::inspect(&token)?;
    ensure!(
        facts.unprivileged(),
        "{message}; Windows requires a non-elevated standard token without an enabled administrators group, high integrity or built-in service identity"
    );
    Ok(())
}

#[cfg(windows)]
pub(super) enum LocalStop {
    Console {
        int: tokio::signal::windows::CtrlC,
        brk: tokio::signal::windows::CtrlBreak,
    },
    StdinPipe(tokio::sync::oneshot::Receiver<()>),
}
#[cfg(windows)]
impl LocalStop {
    pub(super) fn new() -> Result<Self> {
        use tokio::signal::windows::{ctrl_break, ctrl_c};
        Ok(Self::Console {
            int: ctrl_c()?,
            brk: ctrl_break()?,
        })
    }

    // Opt-in only, after installed receipt/token/operation-lock validation.
    // The launching GUI owns the inherited stdin writer; no listener, named
    // endpoint or elevation is created here. A console/null/file is invalid.
    pub(super) fn stdin_pipe() -> Result<Self> {
        use std::{io::Read, os::windows::io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
        let stdin = std::io::stdin();
        ensure!(
            unsafe { GetFileType(stdin.as_raw_handle()) } == FILE_TYPE_PIPE,
            "--stop-on-stdin requires an inherited stdin pipe"
        );
        let (send, recv) = tokio::sync::oneshot::channel();
        // Do not use spawn_blocking: the runtime must not wait for a still-open
        // GUI pipe when a relay revocation or shutdown stops the process.
        std::thread::Builder::new()
            .name("aic-local-stop".into())
            .spawn(move || {
                let mut command = [0u8; 5];
                // STOP followed by LF is the single command. EOF, malformed
                // input, or I/O error fail closed by requesting the same stop.
                // No stdin bytes are logged, interpreted as shell, or relayed.
                let _ = stdin.lock().read_exact(&mut command);
                let _ = send.send(());
            })?;
        Ok(Self::StdinPipe(recv))
    }

    pub(super) async fn wait(&mut self) {
        // Console close/logoff/shutdown can be OS-forced and is not claimed as
        // a graceful guarantee. Pipe mode needs no attached console.
        match self {
            Self::Console { int, brk } => {
                tokio::select! {_=int.recv()=>{},_=brk.recv()=>{}}
            }
            Self::StdinPipe(stop) => {
                let _ = stop.await;
            }
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::{
        os::windows::process::CommandExt,
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    #[test]
    fn current_windows_token_policy_is_native() {
        let token = windows_token::current_token().unwrap();
        let facts = windows_token::inspect(&token).unwrap();
        let actual = require_unprivileged("native fixture non-root").is_ok();
        assert_eq!(actual, facts.unprivileged());
        // No account name, SID or user credential is exposed in test logs.
        println!("PASS native process token: {facts:?}; foreground allowed={actual}");
        if let Ok(Some(linked)) = windows_token::linked_token(&token) {
            match windows_token::inspect(&linked) {
                Ok(facts) => {
                    assert!(!facts.elevated);
                    assert!(!facts.active_admin);
                    assert!(!facts.builtin_service);
                    assert!(facts.integrity_rid < 0x3000);
                    assert!(facts.unprivileged());
                    println!(
                        "PASS actual linked filtered token accepted by policy without impersonation"
                    );
                }
                Err(e) => println!(
                    "INFO linked token could not be inspected without extra permissions: {e}"
                ),
            }
        } else {
            println!("INFO no inspectable linked filtered token; only current token observed");
        }
    }

    #[test]
    fn elevated_admin_service_and_high_integrity_denied() {
        let normal = || windows_token::Facts {
            elevated: false,
            active_admin: false,
            builtin_service: false,
            integrity_rid: 0x2000,
        };
        assert!(normal().unprivileged());
        let mut token = normal();
        token.elevated = true;
        assert!(!token.unprivileged());
        let mut token = normal();
        token.active_admin = true;
        assert!(!token.unprivileged());
        let mut token = normal();
        token.builtin_service = true;
        assert!(!token.unprivileged());
        let mut token = normal();
        token.integrity_rid = 0x3000;
        assert!(!token.unprivileged());
    }

    // Test-only Win32 console operations. These fixtures run in their own
    // newly-created console, verify they are the sole attached process, then
    // send a genuine console event only to that console. Never broadcast
    // into the CI runner or user desktop or accept a caller-supplied PID.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleProcessList(ids: *mut u32, count: u32) -> u32;
        fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }
    async fn receive_event(event: u32) {
        let mut ids = [0u32; 8];
        let n = unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) };
        assert_eq!(n, 1, "not isolated: no control event sent");
        assert_eq!(
            ids[0],
            std::process::id(),
            "not own console: no control event sent"
        );
        // The parent can have inherited an ignore-Ctrl+C flag; clear it
        // solely within this isolated fixture before registering handlers.
        assert_ne!(unsafe { SetConsoleCtrlHandler(None, 0) }, 0);
        let mut signal = LocalStop::new().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), signal.wait())
                .await
                .is_err()
        );
        // Cancellation of a previous select/timeout must not consume the
        // next genuine OS signal; this matches the agent's select loops.
        assert_ne!(unsafe { GenerateConsoleCtrlEvent(event, 0) }, 0);
        tokio::time::timeout(Duration::from_secs(3), signal.wait())
            .await
            .unwrap();
        println!("PASS genuine console event {event} received after canceled wait");
    }
    #[tokio::test]
    #[ignore]
    async fn fixture_ctrl_c() {
        receive_event(0).await;
    }
    #[tokio::test]
    #[ignore]
    async fn fixture_ctrl_break() {
        receive_event(1).await;
    }

    #[test]
    fn real_console_ctrl_c_and_break() {
        const CREATE_NEW_CONSOLE: u32 = 0x10;
        for (role, event) in [("fixture_ctrl_c", 0), ("fixture_ctrl_break", 1)] {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    &format!("agent_platform::tests::{role}"),
                    "--nocapture",
                ])
                .creation_flags(CREATE_NEW_CONSOLE)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(8);
            loop {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("isolated console fixture did not finish");
                }
                thread::sleep(Duration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "isolated native console event failed: {stdout} {stderr}"
            );
            assert!(
                stdout.contains(&format!(
                    "PASS genuine console event {event} received after canceled wait"
                )),
                "{stdout}"
            );
            println!("PASS actual isolated Windows console event {event} observed");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    #[test]
    fn unix_effective_uid_policy_unchanged() {
        assert_eq!(
            require_unprivileged("non-root").is_ok(),
            unsafe { libc::geteuid() } != 0
        );
    }
    async fn receive_signal(sig: i32) {
        let mut signal = LocalStop::new().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), signal.wait())
                .await
                .is_err()
        );
        // Send only to this isolated fixture process.
        assert_eq!(unsafe { libc::raise(sig) }, 0);
        tokio::time::timeout(Duration::from_secs(3), signal.wait())
            .await
            .unwrap();
        println!("PASS actual Unix signal {sig} received");
    }
    #[tokio::test]
    #[ignore]
    async fn fixture_sigterm() {
        receive_signal(libc::SIGTERM).await;
    }
    #[tokio::test]
    #[ignore]
    async fn fixture_sigint() {
        receive_signal(libc::SIGINT).await;
    }
    #[test]
    fn real_unix_term_and_interrupt() {
        for (role, num) in [
            ("fixture_sigterm", libc::SIGTERM),
            ("fixture_sigint", libc::SIGINT),
        ] {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    &format!("agent_platform::tests::{role}"),
                    "--nocapture",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(8);
            loop {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("isolated Unix signal fixture did not finish");
                }
                thread::sleep(Duration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .contains(&format!("PASS actual Unix signal {num} received"))
            );
            println!("PASS original Unix signal {num} observed");
        }
    }
}
