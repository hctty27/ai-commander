#![cfg_attr(windows, windows_subsystem = "windows")]
// Visible same-account notification-area controller. The actual remote
// runtime remains agent.exe and keeps all native admission/receipt guards.
#[cfg(not(windows))]
fn main() {
    eprintln!("AI Commander tray is Windows-only.");
}

#[cfg(windows)]
#[path = "agent/platform.rs"]
mod agent_platform;

#[cfg(windows)]
mod gui {
    use crate::agent_platform::require_unprivileged;
    use ai_commander::{
        agent_state::{OsUserPairRecord, WindowsInstallPrefix, current_os_user_subject},
        local_policy::os_user::{LegacyScope, OsUserReceiptV3},
    };
    use anyhow::{Context, Result, ensure};
    use serde::Deserialize;
    use sha2::{Digest, Sha256};
    use std::{
        cell::RefCell,
        io::{Read, Write},
        os::windows::process::CommandExt,
        path::{Path, PathBuf},
        process::{Child, ChildStdin, Command, Stdio},
        ptr::{null, null_mut},
        rc::Rc,
        sync::{
            Arc,
            atomic::{AtomicU8, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, LRESULT, POINT,
            WPARAM,
        },
        System::{LibraryLoader::GetModuleHandleW, Threading::CreateMutexW},
        UI::{
            Shell::{
                NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
                Shell_NotifyIconW,
            },
            WindowsAndMessaging::{
                AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
                DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, GetSystemMetrics,
                IMAGE_ICON, KillTimer, LR_SHARED, LoadIconW, LoadImageW, MB_ICONERROR,
                MB_ICONINFORMATION, MB_OK, MF_STRING, MSG, MessageBoxW, PostMessageW,
                PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SM_CXSMICON, SM_CYSMICON,
                SetForegroundWindow, SetTimer, TPM_RETURNCMD, TrackPopupMenu, TranslateMessage,
                WM_APP, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_ENDSESSION, WM_LBUTTONDBLCLK, WM_NULL,
                WM_QUERYENDSESSION, WM_RBUTTONUP, WM_TIMER, WNDCLASSW,
            },
        },
    };

    const ICON: u32 = 1;
    const APP_ICON_RESOURCE: usize = 101;
    const CALLBACK: u32 = WM_APP + 1;
    const STATUS: usize = 1;
    const EXIT: usize = 2;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CONNECTING: u8 = 0;
    const READY: u8 = 1;
    const RECONNECTING: u8 = 2;
    const STOPPING: u8 = 3;
    const STOPPED: u8 = 4;
    const FAILED: u8 = 5;
    const READY_LINE: &[u8] = b"Verified native OS-user runtime ready (foreground session).";
    // Safe phase identifiers only, never private paths, receipt contents or raw errors.
    static FAILURE_STAGE: AtomicU8 = AtomicU8::new(10);
    fn phase(value: u8) {
        FAILURE_STAGE.store(value, Ordering::Release);
        eprintln!("AIC_TRAY_STAGE={value}");
    }
    fn record_status(prefix: &WindowsInstallPrefix, stage: u8, state: u8) {
        if prefix.write_tray_status(stage, state).is_err() {
            eprintln!("AIC_TRAY_STATUS_WRITE_REFUSED");
        }
    }
    fn phase_at(prefix: &WindowsInstallPrefix, value: u8) {
        phase(value);
        record_status(prefix, value, CONNECTING);
    }
    fn stage_label(value: u8) -> &'static str {
        match value {
            10 => "local arguments and effective token",
            11 => "installed prefix and tray location",
            12 => "private launch consent and pairing",
            13 => "exact native image and stopped operation lock",
            14 => "same-account notification instance",
            15 => "Windows GUI window registration",
            16 => "notification area registration",
            17 => "visible status timer",
            18 => "verified native child launch",
            _ => "visible controller message loop",
        }
    }

    #[derive(Deserialize)]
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
        #[serde(default)]
        review_commands: Vec<String>,
        #[serde(default)]
        additional_roots: Vec<serde_json::Value>,
        os_user_grant: OsUserReceiptV3,
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }
    fn display_error(text: &str) {
        let message = wide(text);
        let caption = wide("AI Commander");
        unsafe {
            MessageBoxW(
                null_mut(),
                message.as_ptr(),
                caption.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
    }

    struct Instance(HANDLE);
    impl Drop for Instance {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    fn one_instance(prefix: &WindowsInstallPrefix) -> Result<Instance> {
        let identity = format!("{}|{}", prefix.owner_sid(), prefix.path().display());
        let digest = format!("{:x}", Sha256::digest(identity.as_bytes()));
        let name = wide(&format!("Local\\AI-Commander-Tray-{}", &digest[..24]));
        let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        ensure!(
            !handle.is_null(),
            "Could not reserve the same-account tray instance."
        );
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let instance = Instance(handle);
        ensure!(
            !existed,
            "AI Commander tray is already running for this installation."
        );
        Ok(instance)
    }

    fn verify_prefix(input: &Path) -> Result<(WindowsInstallPrefix, Launch, Instance)> {
        require_unprivileged("AI Commander tray must use the current ordinary Windows token")?;
        ensure!(
            input.is_absolute(),
            "Expected an absolute installed prefix."
        );
        phase(11);
        let mut prefix = WindowsInstallPrefix::open_existing(input)?;
        let current = std::env::current_exe()?.canonicalize()?;
        ensure!(
            current == prefix.path().join("agent-tray.exe").canonicalize()?,
            "Run the exact installed AI Commander tray."
        );
        // Reserve the visible controller before any status update; duplicate
        // tray attempts cannot overwrite the active controller's report.
        phase(14);
        let instance = one_instance(&prefix)?;
        let result = (|| -> Result<Launch> {
            phase_at(&prefix, 12);
            let record = prefix.launch_record()?;
            let launch: Launch = serde_json::from_slice(record.bytes())?;
            ensure!(
                launch.sha256.len() == 64 && launch.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
                "Invalid image digest."
            );
            ensure!(
                !launch.name.is_empty() && !launch.name.chars().any(char::is_control),
                "Invalid device name."
            );
            let origin = reqwest::Url::parse(&launch.relay)?
                .origin()
                .ascii_serialization();
            // Native agent will independently validate the exact relay policy. No
            // network or user-supplied browser action happens in this preflight.
            let _same_explicit_https_consent = launch.allow_remote_https;
            launch.os_user_grant.validate_launch(
                launch.version,
                &current_os_user_subject()?,
                &launch.root,
                &origin,
                LegacyScope {
                    allow_write: launch.allow_write,
                    commands: launch.commands.len(),
                    review_commands: launch.review_commands.len(),
                    additional_roots: launch.additional_roots.len(),
                },
            )?;
            prefix.bind_dormant_anchor(&launch.root, &origin, &launch.os_user_grant)?;
            let pair = prefix.dormant_pair_record()?;
            let parsed: OsUserPairRecord = serde_json::from_slice(pair.bytes())?;
            parsed.validate_local_binding(&launch.os_user_grant)?;
            prefix.recheck_dormant_pair(&pair)?;
            phase_at(&prefix, 13);
            let claimed = prefix.verify_service_executable(&launch.sha256)?;
            // Refuse an already active native operation before spawning a child.
            // The child independently obtains the same lock; the brief transfer
            // must never be treated as authority to bypass it.
            let operation = prefix.lock_dormant_pair(true, &record)?;
            drop(operation);
            drop(claimed);
            Ok(launch)
        })();
        match result {
            Ok(launch) => Ok((prefix, launch, instance)),
            Err(error) => {
                record_status(&prefix, FAILURE_STAGE.load(Ordering::Acquire), FAILED);
                Err(error)
            }
        }
    }

    fn update_from_line(line: &[u8], status: &AtomicU8) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if status.load(Ordering::Acquire) >= STOPPING {
            return;
        }
        if line == READY_LINE {
            status.store(READY, Ordering::Release);
        } else if line.starts_with(b"Native runtime reconnecting after ")
            && line.ends_with(b"s (no job resubmission).")
        {
            status.store(RECONNECTING, Ordering::Release);
        } else if line == b"local runtime stop"
            || line == b"runtime authorization revoked"
            || line == b"runtime stopped by owner"
        {
            status.store(STOPPING, Ordering::Release);
        }
    }
    fn drain<R: Read + Send + 'static>(mut reader: R, status: Option<Arc<AtomicU8>>) {
        thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            let mut line = Vec::with_capacity(256);
            let mut oversized = false;
            loop {
                let n = match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if let Some(status) = &status {
                    for &b in &chunk[..n] {
                        if b == b'\n' {
                            if !oversized {
                                update_from_line(&line, status);
                            }
                            line.clear();
                            oversized = false;
                        } else if !oversized && line.len() < 1024 {
                            line.push(b);
                        } else {
                            oversized = true;
                            line.clear();
                        }
                    }
                }
            }
            // Never retain arbitrary output or private receipts in the tray.
        });
    }

    struct Controller {
        prefix: Rc<WindowsInstallPrefix>,
        child: Option<Child>,
        stop: Option<ChildStdin>,
        status: Arc<AtomicU8>,
        shown: u8,
        exiting: bool,
        taskbar_created: u32,
    }
    impl Controller {
        fn launch(
            prefix: &Rc<WindowsInstallPrefix>,
            launch: &Launch,
            taskbar_created: u32,
        ) -> Result<Self> {
            phase_at(prefix, 18);
            let launch_guard = prefix.launch_record()?;
            let verified: Launch = serde_json::from_slice(launch_guard.bytes())?;
            ensure!(
                verified.sha256 == launch.sha256 && verified.os_user_grant == launch.os_user_grant,
                "Local authorization changed before launch."
            );
            let pair = prefix.dormant_pair_record()?;
            let parsed: OsUserPairRecord = serde_json::from_slice(pair.bytes())?;
            parsed.validate_local_binding(&verified.os_user_grant)?;
            prefix.recheck_dormant_pair(&pair)?;
            // Hold the exact image against replacement through CreateProcess.
            let held = prefix.verify_service_executable(&launch.sha256)?;
            let operation = prefix.lock_dormant_pair(true, &launch_guard)?;
            drop(operation);
            let mut child = Command::new(prefix.path().join("agent.exe"))
                .args(["remote", "--resume-os-user", "--prefix"])
                .arg(prefix.path())
                .arg("--stop-on-stdin")
                .current_dir(prefix.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .context("Could not start the exact installed native agent.")?;
            drop(held);
            let status = Arc::new(AtomicU8::new(CONNECTING));
            let stop = child.stdin.take();
            if let Some(stdout) = child.stdout.take() {
                drain(stdout, Some(status.clone()));
            }
            if let Some(stderr) = child.stderr.take() {
                drain(stderr, None);
            }
            // std supplies all three pipes requested above. If stdin is
            // unexpectedly missing, the child has no writer and will see EOF.
            ensure!(stop.is_some(), "Native owned-stop pipe unavailable.");
            Ok(Self {
                prefix: Rc::clone(prefix),
                child: Some(child),
                stop,
                status,
                shown: CONNECTING,
                exiting: false,
                taskbar_created,
            })
        }
        fn request_exit(&mut self) {
            self.exiting = true;
            if self.child.is_some() {
                self.status.store(STOPPING, Ordering::Release);
                record_status(&self.prefix, 19, STOPPING);
                if let Some(mut stop) = self.stop.take() {
                    let _ = stop.write_all(b"STOP\n");
                    // EOF also requests local graceful stop if write fails.
                    drop(stop);
                }
            }
        }
        fn tick(&mut self) {
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(code)) => {
                        self.status.store(
                            if code.success() { STOPPED } else { FAILED },
                            Ordering::Release,
                        );
                        self.child = None;
                        self.stop = None;
                    }
                    Ok(None) => {}
                    Err(_) => {
                        // Keep the visible controller and pipe; never kill a
                        // child merely because status could not be queried.
                        self.status.store(FAILED, Ordering::Release);
                    }
                }
            }
        }
    }

    thread_local! {
        static CONTROLLER: RefCell<Option<Controller>> = const { RefCell::new(None) };
    }
    fn status_label(status: u8) -> &'static str {
        match status {
            CONNECTING => "Connecting",
            READY => "Native session ready",
            RECONNECTING => "Reconnecting",
            STOPPING => "Stopping safely",
            STOPPED => "Stopped",
            _ => "Startup or runtime failed",
        }
    }
    fn tip(status: u8) -> String {
        format!("AI Commander - {}", status_label(status))
    }
    fn notify(hwnd: HWND, action: u32, status: u8) -> bool {
        let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = hwnd;
        data.uID = ICON;
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = CALLBACK;
        // Native shared icon handle from this exact executable's resource,
        // not the generic Windows application icon. The shell scales the
        // chosen multi-resolution icon to the notification area's metrics.
        let instance = unsafe { GetModuleHandleW(null()) };
        if instance.is_null() {
            return false;
        }
        data.hIcon = unsafe {
            LoadImageW(
                instance,
                APP_ICON_RESOURCE as *const u16,
                IMAGE_ICON,
                GetSystemMetrics(SM_CXSMICON),
                GetSystemMetrics(SM_CYSMICON),
                LR_SHARED,
            )
        };
        if data.hIcon.is_null() {
            return false;
        }
        for (slot, c) in data.szTip.iter_mut().zip(tip(status).encode_utf16()) {
            *slot = c;
        }
        unsafe { Shell_NotifyIconW(action, &mut data) != 0 }
    }
    fn show_status(hwnd: HWND) {
        let status = CONTROLLER.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|c| c.status.load(Ordering::Acquire))
        });
        let message = wide(&format!(
            "{}.\nThis is your visible same-account AI Commander controller.\nConfirm device connectivity in the authenticated dashboard. Exit stops its owned native agent.",
            status_label(status.unwrap_or(FAILED))
        ));
        let title = wide("AI Commander status");
        unsafe {
            MessageBoxW(
                hwnd,
                message.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONINFORMATION,
            );
        }
    }
    fn begin_exit(hwnd: HWND) {
        let finished = CONTROLLER.with(|slot| {
            let mut slot = slot.borrow_mut();
            if let Some(c) = slot.as_mut() {
                c.request_exit();
                c.child.is_none()
            } else {
                true
            }
        });
        if finished {
            unsafe {
                DestroyWindow(hwnd);
            }
        } else {
            // Tray remains visible while native cleanup proceeds.
            let _ = notify(hwnd, NIM_MODIFY, STOPPING);
        }
    }
    fn menu(hwnd: HWND) {
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                show_status(hwnd);
                return;
            }
            let status = wide("Status");
            let exit = wide("Exit AI Commander");
            AppendMenuW(menu, MF_STRING, STATUS, status.as_ptr());
            AppendMenuW(menu, MF_STRING, EXIT, exit.as_ptr());
            let mut point: POINT = std::mem::zeroed();
            GetCursorPos(&mut point);
            SetForegroundWindow(hwnd);
            let choice = TrackPopupMenu(menu, TPM_RETURNCMD, point.x, point.y, 0, hwnd, null());
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);
            match choice as usize {
                STATUS => show_status(hwnd),
                EXIT => begin_exit(hwnd),
                _ => {}
            }
        }
    }
    unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        // Shell broadcasts this when the notification area is recreated.
        let recreated = CONTROLLER.with(|slot| {
            slot.borrow()
                .as_ref()
                .is_some_and(|c| msg == c.taskbar_created)
        });
        if recreated {
            let status = CONTROLLER.with(|slot| {
                slot.borrow()
                    .as_ref()
                    .unwrap()
                    .status
                    .load(Ordering::Acquire)
            });
            if !notify(hwnd, NIM_ADD, status) {
                begin_exit(hwnd);
                display_error(
                    "The notification area is unavailable. AI Commander is stopping safely.",
                );
            }
            return 0;
        }
        match msg {
            CALLBACK => {
                match lp as u32 {
                    WM_RBUTTONUP => menu(hwnd),
                    WM_LBUTTONDBLCLK => show_status(hwnd),
                    _ => {}
                }
                0
            }
            WM_COMMAND => {
                match wp & 0xffff {
                    STATUS => show_status(hwnd),
                    EXIT => begin_exit(hwnd),
                    _ => {}
                }
                0
            }
            WM_TIMER => {
                let (changed, destroy, status) = CONTROLLER.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    let Some(c) = slot.as_mut() else {
                        return (false, false, FAILED);
                    };
                    c.tick();
                    let status = c.status.load(Ordering::Acquire);
                    let changed = c.shown != status;
                    c.shown = status;
                    if changed {
                        record_status(&c.prefix, 19, status);
                    }
                    (changed, c.exiting && c.child.is_none(), status)
                });
                if changed && !notify(hwnd, NIM_MODIFY, status) {
                    begin_exit(hwnd);
                    display_error(
                        "The visible notification icon was lost. AI Commander is stopping safely.",
                    );
                } else if destroy {
                    unsafe {
                        DestroyWindow(hwnd);
                    }
                }
                0
            }
            WM_CLOSE => {
                begin_exit(hwnd);
                0
            }
            WM_QUERYENDSESSION => {
                begin_exit(hwnd);
                1
            }
            WM_ENDSESSION => {
                if wp != 0 {
                    begin_exit(hwnd);
                }
                0
            }
            WM_DESTROY => {
                CONTROLLER.with(|slot| {
                    if let Some(c) = slot.borrow_mut().as_mut() {
                        c.request_exit();
                    }
                });
                let _ = notify(hwnd, NIM_DELETE, STOPPED);
                unsafe {
                    KillTimer(hwnd, 1);
                    PostQuitMessage(0);
                }
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
        }
    }

    pub fn run() -> Result<()> {
        phase(10);
        let mut args = std::env::args_os().skip(1);
        ensure!(
            args.next().as_deref() == Some(std::ffi::OsStr::new("--prefix")),
            "Expected --prefix ABS."
        );
        let input = PathBuf::from(args.next().context("Missing installed prefix.")?);
        ensure!(args.next().is_none(), "Unexpected tray argument.");
        let (prefix, launch, _instance) = verify_prefix(&input)?;
        let prefix = Rc::new(prefix);

        phase_at(&prefix, 15);
        let class = wide("AICommanderVisibleTrayWindow");
        let title = wide("AI Commander tray");
        let instance = unsafe { GetModuleHandleW(null()) };
        if instance.is_null() {
            record_status(&prefix, 15, FAILED);
            anyhow::bail!("Could not initialize Windows GUI.");
        }
        let mut wc: WNDCLASSW = unsafe { std::mem::zeroed() };
        wc.hInstance = instance;
        wc.hIcon = unsafe { LoadIconW(instance, APP_ICON_RESOURCE as *const u16) };
        if wc.hIcon.is_null() {
            record_status(&prefix, 15, FAILED);
            anyhow::bail!("Could not load the AI Commander application icon.");
        }
        wc.lpfnWndProc = Some(window_proc);
        wc.lpszClassName = class.as_ptr();
        if unsafe { RegisterClassW(&wc) } == 0 {
            record_status(&prefix, 15, FAILED);
            anyhow::bail!("Could not register the visible tray window.");
        }
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                instance,
                null(),
            )
        };
        if hwnd.is_null() {
            record_status(&prefix, 15, FAILED);
            anyhow::bail!("Could not create the tray window.");
        }
        phase_at(&prefix, 16);
        let taskbar_created = unsafe { RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) };
        // Explorer may still be starting at sign-in. Never spawn an agent
        // without a visible notification icon. Wait only a bounded 30s.
        let mut visible = false;
        let shell_deadline = Instant::now() + Duration::from_secs(30);
        if taskbar_created != 0 {
            loop {
                if notify(hwnd, NIM_ADD, CONNECTING) {
                    visible = true;
                    break;
                }
                let now = Instant::now();
                if now >= shell_deadline {
                    break;
                }
                thread::sleep(
                    Duration::from_secs(1).min(shell_deadline.saturating_duration_since(now)),
                );
            }
        }
        if !visible {
            record_status(&prefix, 16, FAILED);
            unsafe {
                DestroyWindow(hwnd);
            }
            anyhow::bail!("Notification area unavailable; the native agent was not started.");
        }
        phase_at(&prefix, 17);
        if unsafe { SetTimer(hwnd, 1, 250, None) } == 0 {
            record_status(&prefix, 17, FAILED);
            unsafe {
                DestroyWindow(hwnd);
            }
            anyhow::bail!("Status controller could not start; no native agent was started.");
        }
        let controller = match Controller::launch(&prefix, &launch, taskbar_created) {
            Ok(c) => c,
            Err(err) => {
                record_status(&prefix, 18, FAILED);
                unsafe {
                    DestroyWindow(hwnd);
                }
                return Err(err);
            }
        };
        CONTROLLER.with(|slot| *slot.borrow_mut() = Some(controller));
        phase_at(&prefix, 19);
        let mut msg: MSG = unsafe { std::mem::zeroed() };
        loop {
            let n = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
            if n <= 0 {
                if n < 0 {
                    CONTROLLER.with(|slot| {
                        if let Some(c) = slot.borrow_mut().as_mut() {
                            c.request_exit();
                        }
                    });
                }
                break;
            }
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        Ok(())
    }
    pub fn report_failure() -> i32 {
        // Safe phase identifier only. Never disclose paths or credentials.
        let stage = FAILURE_STAGE.load(Ordering::Acquire);
        eprintln!("AIC_TRAY_FAILURE_STAGE={stage}");
        display_error(&format!(
            "AI Commander tray could not start: {} (stage {}). Existing pairing is unchanged. Check the normal installer or dashboard.",
            stage_label(stage),
            stage
        ));
        i32::from(stage)
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn native_status_markers_are_exact() {
            let s = AtomicU8::new(CONNECTING);
            update_from_line(b"untrusted unrelated ready", &s);
            assert_eq!(s.load(Ordering::Acquire), CONNECTING);
            update_from_line(READY_LINE, &s);
            assert_eq!(s.load(Ordering::Acquire), READY);
            update_from_line(
                b"Native runtime reconnecting after 2s (no job resubmission).",
                &s,
            );
            assert_eq!(s.load(Ordering::Acquire), RECONNECTING);
            update_from_line(READY_LINE, &s);
            assert_eq!(s.load(Ordering::Acquire), READY);
            s.store(STOPPING, Ordering::Release);
            update_from_line(READY_LINE, &s);
            assert_eq!(s.load(Ordering::Acquire), STOPPING);
        }
    }
}
#[cfg(windows)]
fn main() {
    if gui::run().is_err() {
        std::process::exit(gui::report_failure());
    }
}
