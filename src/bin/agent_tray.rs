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
        cell::{Cell, RefCell},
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
            RECT, WPARAM,
        },
        Graphics::Gdi::{
            BI_RGB, BITMAPINFO, COLOR_WINDOW, COLOR_WINDOWTEXT, CreateCompatibleDC,
            CreateDIBSection, CreateFontW, CreateSolidBrush, DEFAULT_GUI_FONT, DIB_RGB_COLORS,
            DeleteDC, DeleteObject, FillRect, GetMonitorInfoW, GetStockObject, GetSysColor,
            GetSysColorBrush, HBITMAP, HBRUSH, HFONT, MONITOR_DEFAULTTONEAREST, MONITORINFO,
            MonitorFromPoint, SelectObject, SetBkColor, SetTextColor,
        },
        System::{
            LibraryLoader::{GetModuleHandleW, GetProcAddress},
            Threading::CreateMutexW,
        },
        UI::{
            Shell::{
                NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
                Shell_NotifyIconW,
            },
            WindowsAndMessaging::{
                AdjustWindowRectEx, AppendMenuW, BS_DEFPUSHBUTTON, CreatePopupMenu,
                CreateWindowExW, DI_NORMAL, DefWindowProcW, DestroyMenu, DestroyWindow,
                DispatchMessageW, DrawIconEx, GetClientRect, GetCursorPos, GetMenuItemCount,
                GetMenuState, GetMenuStringW, GetMessageW, GetSystemMetrics, IDC_ARROW, IDCANCEL,
                IDOK, IMAGE_ICON, IsDialogMessageW, IsWindow, KillTimer, LR_SHARED, LoadCursorW,
                LoadIconW, LoadImageW, MB_ICONERROR, MB_OK, MENUITEMINFOW, MF_BYPOSITION,
                MF_SEPARATOR, MF_STRING, MIIM_BITMAP, MSG, MessageBoxW, PostMessageW,
                PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SM_CXSMICON, SM_CYSMICON,
                SW_RESTORE, SW_SHOWNORMAL, SendMessageW, SetForegroundWindow, SetMenuItemInfoW,
                SetTimer, SetWindowTextW, ShowWindow, TPM_RETURNCMD, TrackPopupMenu,
                TranslateMessage, WM_APP, WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC, WM_DESTROY,
                WM_ENDSESSION, WM_ERASEBKGND, WM_LBUTTONDBLCLK, WM_NCDESTROY, WM_NULL,
                WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SETFONT, WM_TIMER, WNDCLASSW, WS_CAPTION,
                WS_CHILD, WS_EX_CONTROLPARENT, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
            },
        },
    };

    const ICON: u32 = 1;
    const APP_ICON_RESOURCE: usize = 101;
    const STATIC_ICON_STYLE: u32 = 0x0000_0003; // SS_ICON (Win32 static control)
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
        let label = if chinese() {
            panel_text(status, true).0
        } else {
            status_label(status)
        };
        format!("AI Commander - {label}")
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
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SetFocus(hwnd: HWND) -> HWND;
        fn SystemParametersInfoW(
            action: u32,
            param: u32,
            data: *mut std::ffi::c_void,
            flags: u32,
        ) -> i32;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegGetValueW(
            key: *mut std::ffi::c_void,
            subkey: *const u16,
            value: *const u16,
            flags: u32,
            kind: *mut u32,
            data: *mut std::ffi::c_void,
            size: *mut u32,
        ) -> i32;
    }
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: HWND,
            attribute: u32,
            value: *const std::ffi::c_void,
            size: u32,
        ) -> i32;
    }
    fn owner_dpi(hwnd: HWND) -> u32 {
        // Win10 1607+ has GetDpiForWindow; older Windows can use the
        // normal DPI virtualization fallback without a loader dependency.
        unsafe {
            let module = GetModuleHandleW(wide("user32.dll").as_ptr());
            if module.is_null() {
                return 96;
            }
            if let Some(proc) = GetProcAddress(module, b"GetDpiForWindow\0".as_ptr()) {
                let get: unsafe extern "system" fn(HWND) -> u32 = std::mem::transmute(proc);
                return get(hwnd).clamp(96, 480);
            }
            96
        }
    }
    fn dark_apps() -> bool {
        #[repr(C)]
        struct Contrast {
            size: u32,
            flags: u32,
            scheme: *mut u16,
        }
        let mut contrast = Contrast {
            size: std::mem::size_of::<Contrast>() as u32,
            flags: 0,
            scheme: null_mut(),
        };
        let mut light = 1u32;
        let mut size = 4u32;
        unsafe {
            if SystemParametersInfoW(
                0x0042,
                contrast.size,
                (&mut contrast as *mut Contrast).cast(),
                0,
            ) == 0
                || contrast.flags & 1 != 0
            {
                return false;
            }
            RegGetValueW(
                0x80000001u32 as i32 as isize as *mut _,
                wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize").as_ptr(),
                wide("AppsUseLightTheme").as_ptr(),
                0x10,
                null_mut(),
                (&mut light as *mut u32).cast(),
                &mut size,
            ) == 0
                && size == 4
                && light == 0
        }
    }
    fn chinese() -> bool {
        (unsafe { GetUserDefaultUILanguage() } & 0x03ff) == 0x0004
    }
    fn choose(zh: bool, en: &'static str, cn: &'static str) -> &'static str {
        if zh { cn } else { en }
    }
    fn panel_text(status: u8, zh: bool) -> (&'static str, &'static str) {
        match status {
            CONNECTING => (
                choose(zh, "Connecting", "正在连接"),
                choose(
                    zh,
                    "Establishing the authenticated native session.",
                    "正在建立经过身份验证的本机连接。",
                ),
            ),
            READY => (
                choose(zh, "Connected", "已连接"),
                choose(
                    zh,
                    "The native session is ready. Confirm online status in your dashboard.",
                    "本机连接已就绪，可在管理页面确认在线状态。",
                ),
            ),
            RECONNECTING => (
                choose(zh, "Reconnecting", "正在重连"),
                choose(
                    zh,
                    "The native agent is retrying a temporary connection failure.",
                    "客户端正在重试临时连接故障。",
                ),
            ),
            STOPPING => (
                choose(zh, "Stopping safely", "正在安全停止"),
                choose(
                    zh,
                    "The native agent is completing its owned cleanup.",
                    "客户端正在完成本机资源清理。",
                ),
            ),
            STOPPED => (
                choose(zh, "Stopped", "已停止"),
                choose(
                    zh,
                    "The native session has ended. Exit and reopen AI Commander to connect again.",
                    "本机连接已结束。退出并重新打开 AI Commander 可再次连接。",
                ),
            ),
            _ => (
                choose(zh, "Connection or startup failed", "连接或启动失败"),
                choose(
                    zh,
                    "Check the authenticated dashboard or run the normal installer. Pairing is retained.",
                    "请检查管理页面或运行正常安装程序。已有配对保留。",
                ),
            ),
        }
    }
    fn version_text(zh: bool) -> String {
        let version = option_env!("AIC_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
        format!("{} {}", choose(zh, "Version", "版本"), version)
    }
    struct StatusPanel {
        hwnd: HWND,
        state: HWND,
        detail: HWND,
        close: HWND,
        heading_font: HFONT,
        body_font: HFONT,
        zh: bool,
        dark_brush: HBRUSH,
    }
    impl Drop for StatusPanel {
        fn drop(&mut self) {
            // Only delete the two fonts created for this panel.
            unsafe {
                if !self.heading_font.is_null() {
                    DeleteObject(self.heading_font as _);
                }
                if !self.body_font.is_null() {
                    DeleteObject(self.body_font as _);
                }
                if !self.dark_brush.is_null() {
                    DeleteObject(self.dark_brush as _);
                }
            }
        }
    }
    thread_local! {
        static PANEL: RefCell<Option<StatusPanel>> = const { RefCell::new(None) };
    }
    fn panel_hwnd() -> Option<HWND> {
        PANEL.with(|slot| slot.borrow().as_ref().map(|p| p.hwnd))
    }
    fn close_panel() {
        if let Some(hwnd) = panel_hwnd() {
            unsafe {
                DestroyWindow(hwnd);
            }
        }
    }
    fn update_panel(status: u8) {
        let handles = PANEL.with(|slot| slot.borrow().as_ref().map(|p| (p.state, p.detail, p.zh)));
        if let Some((state, detail, zh)) = handles {
            let (label, description) = panel_text(status, zh);
            unsafe {
                SetWindowTextW(state, wide(label).as_ptr());
                SetWindowTextW(detail, wide(description).as_ptr());
            }
        }
    }
    unsafe extern "system" fn panel_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        match msg {
            WM_COMMAND if (wp & 0xffff) == IDOK as usize || (wp & 0xffff) == IDCANCEL as usize => {
                unsafe {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_CLOSE => {
                unsafe {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_CTLCOLORSTATIC => unsafe {
                let dc = wp as _;
                let dark = PANEL
                    .with(|slot| slot.borrow().as_ref().map(|p| p.dark_brush))
                    .unwrap_or(null_mut());
                if !dark.is_null() {
                    SetTextColor(dc, 0x00ebebeb);
                    SetBkColor(dc, 0x00202020);
                    dark as LRESULT
                } else {
                    SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
                    SetBkColor(dc, GetSysColor(COLOR_WINDOW));
                    GetSysColorBrush(COLOR_WINDOW) as LRESULT
                }
            },
            WM_ERASEBKGND => unsafe {
                let dark = PANEL
                    .with(|slot| slot.borrow().as_ref().map(|p| p.dark_brush))
                    .unwrap_or(null_mut());
                if !dark.is_null() {
                    let mut bounds: RECT = std::mem::zeroed();
                    if GetClientRect(hwnd, &mut bounds) != 0 {
                        FillRect(wp as _, &bounds, dark);
                        return 1;
                    }
                }
                DefWindowProcW(hwnd, msg, wp, lp)
            },
            WM_NCDESTROY => {
                PANEL.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    if slot.as_ref().is_some_and(|p| p.hwnd == hwnd) {
                        *slot = None;
                    }
                });
                unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
        }
    }
    fn scale(value: i32, dpi: u32) -> i32 {
        ((i64::from(value) * i64::from(dpi.clamp(96, 480))) / 96) as i32
    }
    fn panel_font(dpi: u32, points: i32, weight: i32) -> HFONT {
        unsafe {
            CreateFontW(
                -scale(points, dpi),
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                1,
                0,
                0,
                0,
                0,
                wide("Segoe UI").as_ptr(),
            )
        }
    }
    fn child_control(
        hwnd: HWND,
        class: &str,
        text: &str,
        style: u32,
        id: usize,
        rect: (i32, i32, i32, i32),
        dpi: u32,
        font: HFONT,
    ) -> Result<HWND> {
        let (x, y, w, h) = rect;
        let child = unsafe {
            CreateWindowExW(
                0,
                wide(class).as_ptr(),
                wide(text).as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                scale(x, dpi),
                scale(y, dpi),
                scale(w, dpi),
                scale(h, dpi),
                hwnd,
                id as _,
                GetModuleHandleW(null()),
                null(),
            )
        };
        ensure!(!child.is_null(), "Could not create status panel control.");
        let selected = if font.is_null() {
            unsafe { GetStockObject(DEFAULT_GUI_FONT) as HFONT }
        } else {
            font
        };
        if !selected.is_null() {
            unsafe {
                SendMessageW(child, WM_SETFONT, selected as WPARAM, 1);
            }
        }
        Ok(child)
    }
    fn create_panel(owner: HWND, status: u8, zh: bool) -> Result<HWND> {
        #[cfg(test)] eprintln!("PANEL_PROBE begin");
        let instance = unsafe { GetModuleHandleW(null()) };
        ensure!(!instance.is_null(), "Could not initialize status panel.");
        let class = wide("AICommanderStatusPanelV1");
        let mut wc: WNDCLASSW = unsafe { std::mem::zeroed() };
        wc.hInstance = instance;
        wc.hIcon = unsafe { LoadIconW(instance, APP_ICON_RESOURCE as *const u16) };
        wc.hCursor = unsafe { LoadCursorW(null_mut(), IDC_ARROW) };
        wc.hbrBackground = unsafe { GetSysColorBrush(COLOR_WINDOW) };
        wc.lpfnWndProc = Some(panel_proc);
        wc.lpszClassName = class.as_ptr();
        // Registration remains valid when the panel is dismissed/reopened.
        let registered = unsafe { RegisterClassW(&wc) };
        #[cfg(test)] eprintln!("PANEL_PROBE class registered");
        ensure!(
            registered != 0 || unsafe { GetLastError() } == 1410,
            "Could not register status panel."
        );
        #[cfg(test)] eprintln!("PANEL_PROBE dpi before");
        let dpi = owner_dpi(owner);
        #[cfg(test)] eprintln!("PANEL_PROBE dpi after {dpi}");
        let style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
        let mut bounds = RECT {
            left: 0,
            top: 0,
            right: scale(460, dpi),
            bottom: scale(278, dpi),
        };
        unsafe {
            AdjustWindowRectEx(&mut bounds, style, 0, WS_EX_CONTROLPARENT);
        }
        let mut pointer: POINT = unsafe { std::mem::zeroed() };
        let mut monitor: MONITORINFO = unsafe { std::mem::zeroed() };
        monitor.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        let mut x = 24;
        let mut y = 24;
        unsafe {
            GetCursorPos(&mut pointer);
            let display = MonitorFromPoint(pointer, MONITOR_DEFAULTTONEAREST);
            if !display.is_null() && GetMonitorInfoW(display, &mut monitor) != 0 {
                let r = monitor.rcWork;
                x = r.left + ((r.right - r.left - (bounds.right - bounds.left)) / 2).max(0);
                y = r.top + ((r.bottom - r.top - (bounds.bottom - bounds.top)) / 2).max(0);
            }
        }
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_CONTROLPARENT,
                class.as_ptr(),
                wide(choose(zh, "AI Commander - Status", "AI Commander - 状态")).as_ptr(),
                style,
                x,
                y,
                bounds.right - bounds.left,
                bounds.bottom - bounds.top,
                owner,
                null_mut(),
                instance,
                null(),
            )
        };
        ensure!(!hwnd.is_null(), "Could not create status panel.");
        #[cfg(test)] eprintln!("PANEL_PROBE hwnd created");
        let mut panel = StatusPanel {
            hwnd,
            state: null_mut(),
            detail: null_mut(),
            close: null_mut(),
            heading_font: panel_font(dpi, 23, 600),
            body_font: panel_font(dpi, 16, 400),
            zh,
            dark_brush: if dark_apps() {
                unsafe { CreateSolidBrush(0x00202020) }
            } else {
                null_mut()
            },
        };
        #[cfg(test)] eprintln!("PANEL_PROBE fonts and theme created");
        let result = (|| -> Result<()> {
            let icon = child_control(
                hwnd,
                "STATIC",
                "",
                STATIC_ICON_STYLE,
                100,
                (24, 20, 40, 40),
                dpi,
                null_mut(),
            )?;
            unsafe {
                SendMessageW(icon, 0x0170, wc.hIcon as WPARAM, 0);
            } // STM_SETICON
            child_control(
                hwnd,
                "STATIC",
                "AI Commander",
                0,
                101,
                (78, 18, 350, 32),
                dpi,
                panel.heading_font,
            )?;
            child_control(
                hwnd,
                "STATIC",
                &version_text(zh),
                0,
                102,
                (78, 53, 350, 24),
                dpi,
                panel.body_font,
            )?;
            let (label, description) = panel_text(status, zh);
            panel.state = child_control(
                hwnd,
                "STATIC",
                label,
                0,
                103,
                (24, 94, 412, 34),
                dpi,
                panel.heading_font,
            )?;
            panel.detail = child_control(
                hwnd,
                "STATIC",
                description,
                0,
                104,
                (24, 137, 412, 62),
                dpi,
                panel.body_font,
            )?;
            child_control(
                hwnd,
                "STATIC",
                choose(
                    zh,
                    "Close this panel to keep AI Commander running.",
                    "关闭此窗口不会退出 AI Commander。",
                ),
                0,
                105,
                (24, 204, 412, 28),
                dpi,
                panel.body_font,
            )?;
            panel.close = child_control(
                hwnd,
                "BUTTON",
                choose(zh, "Close", "关闭"),
                BS_DEFPUSHBUTTON as u32 | WS_TABSTOP,
                IDOK as usize,
                (335, 236, 101, 30),
                dpi,
                panel.body_font,
            )?;
            Ok(())
        })();
        #[cfg(test)] eprintln!("PANEL_PROBE children done");
        if let Err(error) = result {
            unsafe {
                DestroyWindow(hwnd);
            }
            return Err(error);
        }
        if !panel.dark_brush.is_null() {
            // Unsupported attributes on older Win10 simply keep the native
            // titlebar. No undocumented menu/theme hooks are required.
            let dark = 1i32;
            unsafe {
                let ptr = (&dark as *const i32).cast();
                DwmSetWindowAttribute(hwnd, 20, ptr, 4);
            }
        }
        PANEL.with(|slot| *slot.borrow_mut() = Some(panel));
        #[cfg(test)] eprintln!("PANEL_PROBE published");
        Ok(hwnd)
    }
    fn show_panel(owner: HWND, status: u8) -> Result<HWND> {
        let existing = panel_hwnd().filter(|h| unsafe { IsWindow(*h) != 0 });
        let hwnd = if let Some(hwnd) = existing {
            hwnd
        } else {
            create_panel(owner, status, chinese())?
        };
        update_panel(status);
        let close = PANEL.with(|slot| slot.borrow().as_ref().map(|p| p.close));
        unsafe {
            ShowWindow(
                hwnd,
                if existing.is_some() {
                    SW_RESTORE
                } else {
                    SW_SHOWNORMAL
                },
            );
            SetForegroundWindow(hwnd);
            if let Some(close) = close {
                SetFocus(close);
            }
        }
        Ok(hwnd)
    }
    fn show_status(hwnd: HWND) {
        let status = CONTROLLER.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|c| c.status.load(Ordering::Acquire))
        });
        // A panel creation failure must not interrupt the owned native agent,
        // and must not create a stack of modal fallback dialogs.
        if show_panel(hwnd, status.unwrap_or(FAILED)).is_err() {
            eprintln!("AIC_TRAY_PANEL_CREATION_REFUSED");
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
    thread_local! {
        static MENU_OPEN: Cell<bool> = const { Cell::new(false) };
    }
    fn menu_bitmap() -> HBITMAP {
        unsafe {
            let instance = GetModuleHandleW(null());
            let cx = GetSystemMetrics(SM_CXSMICON);
            let cy = GetSystemMetrics(SM_CYSMICON);
            if cx <= 0 || cy <= 0 || cx > 128 || cy > 128 {
                return null_mut();
            }
            let icon = LoadImageW(
                instance,
                APP_ICON_RESOURCE as *const u16,
                IMAGE_ICON,
                cx,
                cy,
                LR_SHARED,
            );
            if icon.is_null() {
                return null_mut();
            }
            let dc = CreateCompatibleDC(null_mut());
            if dc.is_null() {
                return null_mut();
            }
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize = std::mem::size_of_val(&info.bmiHeader) as u32;
            info.bmiHeader.biWidth = cx;
            info.bmiHeader.biHeight = -cy;
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            let mut bits = null_mut();
            let bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            if bitmap.is_null() || bits.is_null() {
                if !bitmap.is_null() {
                    DeleteObject(bitmap as _);
                }
                DeleteDC(dc);
                return null_mut();
            }
            std::ptr::write_bytes(bits as *mut u8, 0, (cx * cy * 4) as usize);
            let before = SelectObject(dc, bitmap as _);
            if before.is_null() || before as isize == -1 {
                DeleteObject(bitmap as _);
                DeleteDC(dc);
                return null_mut();
            }
            let drawn = DrawIconEx(dc, 0, 0, icon as _, cx, cy, 0, null_mut(), DI_NORMAL);
            SelectObject(dc, before);
            DeleteDC(dc);
            if drawn == 0 {
                DeleteObject(bitmap as _);
                return null_mut();
            }
            bitmap
        }
    }
    fn create_tray_menu(
        zh: bool,
    ) -> Result<(windows_sys::Win32::UI::WindowsAndMessaging::HMENU, HBITMAP)> {
        unsafe {
            let menu = CreatePopupMenu();
            ensure!(!menu.is_null(), "Could not create tray menu.");
            let status = wide(choose(zh, "Status", "查看状态"));
            let exit = wide(choose(zh, "Exit AI Commander", "退出 AI Commander"));
            if AppendMenuW(menu, MF_STRING, STATUS, status.as_ptr()) == 0
                || AppendMenuW(menu, MF_SEPARATOR, 0, null()) == 0
                || AppendMenuW(menu, MF_STRING, EXIT, exit.as_ptr()) == 0
            {
                DestroyMenu(menu);
                anyhow::bail!("Could not create tray menu actions.");
            }
            let mut bitmap = menu_bitmap();
            if !bitmap.is_null() {
                let mut item: MENUITEMINFOW = std::mem::zeroed();
                item.cbSize = std::mem::size_of::<MENUITEMINFOW>() as u32;
                item.fMask = MIIM_BITMAP;
                item.hbmpItem = bitmap;
                if SetMenuItemInfoW(menu, STATUS as u32, 0, &item) == 0 {
                    DeleteObject(bitmap as _);
                    bitmap = null_mut();
                }
            }
            Ok((menu, bitmap))
        }
    }
    fn menu(hwnd: HWND) {
        if MENU_OPEN.with(|open| open.replace(true)) {
            return;
        }
        let result = create_tray_menu(chinese());
        match result {
            Ok((menu, bitmap)) => unsafe {
                let mut point: POINT = std::mem::zeroed();
                GetCursorPos(&mut point);
                SetForegroundWindow(hwnd);
                let choice = TrackPopupMenu(menu, TPM_RETURNCMD, point.x, point.y, 0, hwnd, null());
                PostMessageW(hwnd, WM_NULL, 0, 0);
                DestroyMenu(menu);
                if !bitmap.is_null() {
                    DeleteObject(bitmap as _);
                }
                MENU_OPEN.with(|open| open.set(false));
                match choice as usize {
                    STATUS => show_status(hwnd),
                    EXIT => begin_exit(hwnd),
                    _ => {}
                }
            },
            Err(_) => {
                MENU_OPEN.with(|open| open.set(false));
                show_status(hwnd);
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
                if changed {
                    update_panel(status);
                }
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
                close_panel();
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
                if !panel_hwnd().is_some_and(|panel| IsDialogMessageW(panel, &msg) != 0) {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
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
        #[repr(C)]
        struct ProcessMemoryCountersEx {
            cb: u32,
            faults: u32,
            peak_working_set: usize,
            working_set: usize,
            peak_paged_pool: usize,
            paged_pool: usize,
            peak_nonpaged_pool: usize,
            nonpaged_pool: usize,
            pagefile: usize,
            peak_pagefile: usize,
            private_usage: usize,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn K32GetProcessMemoryInfo(
                process: HANDLE,
                counters: *mut ProcessMemoryCountersEx,
                size: u32,
            ) -> i32;
        }
        #[link(name = "user32")]
        unsafe extern "system" {
            fn GetGuiResources(process: HANDLE, flag: u32) -> u32;
        }
        fn resources() -> (u32, u32, usize, usize) {
            unsafe {
                let process = windows_sys::Win32::System::Threading::GetCurrentProcess();
                let mut c: ProcessMemoryCountersEx = std::mem::zeroed();
                c.cb = std::mem::size_of::<ProcessMemoryCountersEx>() as u32;
                let size = c.cb;
                assert_ne!(K32GetProcessMemoryInfo(process, &mut c, size), 0);
                (
                    GetGuiResources(process, 0),
                    GetGuiResources(process, 1),
                    c.working_set,
                    c.private_usage,
                )
            }
        }
        #[test]
        fn localized_panel_labels_are_distinct_and_safe() {
            for zh in [false, true] {
                let labels: Vec<_> = (CONNECTING..=FAILED)
                    .map(|state| panel_text(state, zh).0)
                    .collect();
                assert_eq!(
                    labels
                        .iter()
                        .collect::<std::collections::HashSet<_>>()
                        .len(),
                    6
                );
                assert!(panel_text(READY, zh).1.contains(if zh {
                    "管理页面"
                } else {
                    "dashboard"
                }));
                assert!(!version_text(zh).is_empty());
            }
            assert_eq!(scale(24, 96), 24);
            assert_eq!(scale(24, 144), 36);
        }
        #[test]
        fn actual_single_modeless_status_panel_and_native_menu() {
            use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextW;
            fn window_text(hwnd: HWND) -> String {
                let mut text = [0u16; 512];
                let len = unsafe { GetWindowTextW(hwnd, text.as_mut_ptr(), text.len() as i32) };
                String::from_utf16_lossy(&text[..len.max(0) as usize])
            }
            unsafe extern "system" fn owner_proc(
                hwnd: HWND,
                msg: u32,
                wp: WPARAM,
                lp: LPARAM,
            ) -> LRESULT {
                unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
            }
            unsafe {
                let owner_class = wide("AICommanderStatusPanelTestOwner");
                let instance = GetModuleHandleW(null());
                let mut wc: WNDCLASSW = std::mem::zeroed();
                wc.hInstance = instance;
                wc.lpfnWndProc = Some(owner_proc);
                wc.lpszClassName = owner_class.as_ptr();
                assert_ne!(RegisterClassW(&wc), 0);
                let owner = CreateWindowExW(
                    0,
                    owner_class.as_ptr(),
                    wide("Test owner").as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    null_mut(),
                    null_mut(),
                    instance,
                    null(),
                );
                assert!(!owner.is_null());
                eprintln!("PANEL_PROBE owner created");
                for zh in [false, true] {
                    eprintln!("PANEL_PROBE initial locale {zh}");
                    let first = create_panel(owner, CONNECTING, zh).unwrap();
                    eprintln!("PANEL_PROBE initial returned");
                    assert!(!first.is_null());
                    assert_eq!(IsWindow(first), 1);
                    for state in [READY, RECONNECTING, STOPPING, STOPPED, FAILED, READY] {
                        for _ in 0..4 {
                            assert_eq!(show_panel(owner, state).unwrap(), first);
                            assert_eq!(panel_hwnd(), Some(first));
                        }
                        let (label, detail) = panel_text(state, zh);
                        let actual = PANEL.with(|slot| {
                            let slot = slot.borrow();
                            let panel = slot.as_ref().unwrap();
                            (
                                window_text(panel.state),
                                window_text(panel.detail),
                                window_text(panel.close),
                            )
                        });
                        assert_eq!(actual.0, label);
                        assert_eq!(actual.1, detail);
                        assert_eq!(actual.2, choose(zh, "Close", "关闭"));
                    }
                    eprintln!("PANEL_PROBE state cycles done");
                    SendMessageW(first, WM_CLOSE, 0, 0);
                    assert_eq!(IsWindow(first), 0);
                    assert!(panel_hwnd().is_none());
                    assert_eq!(IsWindow(owner), 1);
                    let reopened = create_panel(owner, READY, zh).unwrap();
                    assert_eq!(IsWindow(reopened), 1);
                    SendMessageW(reopened, WM_COMMAND, IDCANCEL as WPARAM, 0);
                    assert_eq!(IsWindow(reopened), 0);
                    assert!(panel_hwnd().is_none());
                    assert_eq!(IsWindow(owner), 1);
                    eprintln!("PANEL_PROBE close/reopen done");
                    let (menu, bitmap) = create_tray_menu(zh).unwrap();
                    assert_eq!(GetMenuItemCount(menu), 3);
                    for (position, expected) in [
                        (0, choose(zh, "Status", "查看状态")),
                        (2, choose(zh, "Exit AI Commander", "退出 AI Commander")),
                    ] {
                        let mut label = [0u16; 128];
                        let len = GetMenuStringW(
                            menu,
                            position,
                            label.as_mut_ptr(),
                            label.len() as i32,
                            MF_BYPOSITION,
                        );
                        assert_eq!(
                            String::from_utf16_lossy(&label[..len.max(0) as usize]),
                            expected
                        );
                    }
                    assert_ne!(GetMenuState(menu, 1, MF_BYPOSITION) & MF_SEPARATOR, 0);
                    DestroyMenu(menu);
                    if !bitmap.is_null() {
                        DeleteObject(bitmap as _);
                    }
                }
                eprintln!("PANEL_PROBE resource measurement before");
                let idle = resources();
                assert!(idle.1 > 0, "actual Win32 owner USER resource expected");
                let open = create_panel(owner, READY, false).unwrap();
                ShowWindow(open, SW_SHOWNORMAL);
                let visible = resources();
                close_panel();
                for i in 0..32 {
                    let opened = create_panel(owner, READY, i % 2 == 0).unwrap();
                    ShowWindow(opened, SW_SHOWNORMAL);
                    assert_eq!(show_panel(owner, RECONNECTING).unwrap(), opened);
                    close_panel();
                    let (menu, bitmap) = create_tray_menu(i % 2 == 0).unwrap();
                    DestroyMenu(menu);
                    if !bitmap.is_null() {
                        DeleteObject(bitmap as _);
                    }
                }
                let closed = resources();
                println!(
                    "actual native UI resources GDI/USER/working/private bytes: idle={idle:?}, panel={visible:?}, after32={closed:?}"
                );
                assert_eq!(
                    (closed.0, closed.1),
                    (idle.0, idle.1),
                    "GDI/USER resources must return to warmed idle count"
                );
                assert!(panel_hwnd().is_none());
                DestroyWindow(owner);
            }
        }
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
