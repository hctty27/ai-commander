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
#[path = "agent_tray/update.rs"]
mod agent_tray_update;

#[cfg(windows)]
mod gui {
    use crate::{
        agent_platform::require_unprivileged,
        agent_tray_update::{PanelUpdate, View as UpdateView},
    };
    use ai_commander::{
        agent_state::{
            MappedArtifact, OsUserPairRecord, WindowsInstallPrefix, current_os_user_subject,
        },
        local_policy::os_user::{LegacyScope, OsUserReceiptV3},
        shared_space_local::LocalShareReceipt,
        shared_space_prompt::{self, LocalPrompt},
    };
    use anyhow::{Context, Result, ensure};
    use serde::Deserialize;
    use sha2::{Digest, Sha256};
    use std::{
        cell::{Cell, RefCell},
        fs::File,
        io::{Read, Write},
        os::windows::process::CommandExt,
        path::{Path, PathBuf},
        process::{Child, ChildStdin, Command, Stdio},
        ptr::{null, null_mut},
        rc::Rc,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicU8, Ordering},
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
            Threading::{CreateEventW, CreateMutexW, OpenEventW, SetEvent, WaitForSingleObject},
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
                GetMenuItemInfoW, GetMenuState, GetMenuStringW, GetMessageW, GetSystemMetrics,
                IDC_ARROW, IDCANCEL, IDOK, IMAGE_ICON, InsertMenuW, IsDialogMessageW, IsWindow,
                KillTimer, LR_SHARED, LoadCursorW, LoadIconW, LoadImageW, MB_ICONERROR, MB_OK,
                MENUITEMINFOW, MF_BYPOSITION, MF_POPUP, MF_SEPARATOR, MF_STRING, MIIM_BITMAP, MSG,
                MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
                SM_CXSMICON, SM_CYSMICON, SW_RESTORE, SW_SHOWNORMAL, SendMessageW,
                SetForegroundWindow, SetMenuItemInfoW, SetTimer, SetWindowTextW, ShowWindow,
                TPM_RETURNCMD, TrackPopupMenu, TranslateMessage, WM_APP, WM_CLOSE, WM_COMMAND,
                WM_CTLCOLORSTATIC, WM_DESTROY, WM_ENDSESSION, WM_ERASEBKGND, WM_LBUTTONDBLCLK,
                WM_NCDESTROY, WM_NULL, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SETFONT, WM_TIMER,
                WNDCLASSW, WS_CAPTION, WS_CHILD, WS_EX_CONTROLPARENT, WS_POPUP, WS_SYSMENU,
                WS_TABSTOP, WS_VISIBLE,
            },
        },
    };

    const ICON: u32 = 1;
    const APP_ICON_RESOURCE: usize = 101;
    const STATIC_ICON_STYLE: u32 = 0x0000_0003; // SS_ICON (Win32 static control)
    const CALLBACK: u32 = WM_APP + 1;
    const STATUS: usize = 1;
    const EXIT: usize = 2;
    const UNPAIR: usize = 3;
    const REPAIR: usize = 4;
    const CHECK_PAIR: usize = 5;
    const CHECK_UPDATE: usize = 6;
    const FORCE_EXIT: usize = 7;
    const SHARE_DEVICE: usize = 8;
    const SHARE_REVOKE_BASE: usize = 1000;
    const PAIR_ACTION: usize = 106;
    const SHARE_DECLINE: usize = 107;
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

    #[derive(Clone, Deserialize)]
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

    // Same-account installation-specific notification, never a message to an
    // arbitrary HWND or process. The object owner is checked even on duplicate.
    struct Instance {
        mutex: HANDLE,
        show: HANDLE,
        stop: HANDLE,
    }
    impl Drop for Instance {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.stop);
                CloseHandle(self.show);
                CloseHandle(self.mutex);
            }
        }
    }
    enum InstanceState {
        Primary(Instance),
        Duplicate,
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text: *const u16,
            revision: u32,
            descriptor: *mut *mut core::ffi::c_void,
            size: *mut u32,
        ) -> i32;
        fn GetSecurityInfo(
            object: HANDLE,
            kind: u32,
            security_info: u32,
            owner: *mut *mut core::ffi::c_void,
            group: *mut *mut core::ffi::c_void,
            dacl: *mut *mut core::ffi::c_void,
            sacl: *mut *mut core::ffi::c_void,
            descriptor: *mut *mut core::ffi::c_void,
        ) -> u32;
        fn ConvertSidToStringSidW(sid: *mut core::ffi::c_void, text: *mut *mut u16) -> i32;
        fn GetSecurityDescriptorControl(
            descriptor: *mut core::ffi::c_void,
            control: *mut u16,
            revision: *mut u32,
        ) -> i32;
        fn GetAclInformation(
            acl: *mut core::ffi::c_void,
            information: *mut core::ffi::c_void,
            length: u32,
            class: i32,
        ) -> i32;
        fn GetAce(acl: *mut core::ffi::c_void, index: u32, ace: *mut *mut core::ffi::c_void)
        -> i32;
        fn IsValidSid(sid: *mut core::ffi::c_void) -> i32;
        fn GetLengthSid(sid: *mut core::ffi::c_void) -> u32;
        fn EqualSid(left: *mut core::ffi::c_void, right: *mut core::ffi::c_void) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(memory: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    struct LocalMemory(*mut core::ffi::c_void);
    impl Drop for LocalMemory {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }
    struct NamedHandle(HANDLE);
    impl Drop for NamedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }
    fn named_owner(handle: HANDLE, sid: &str) -> bool {
        let mut owner = null_mut();
        let mut descriptor = LocalMemory(null_mut());
        // SE_KERNEL_OBJECT (6), OWNER_SECURITY_INFORMATION (1).
        let result = unsafe {
            GetSecurityInfo(
                handle,
                6,
                1,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor.0,
            )
        };
        if result != 0 || owner.is_null() {
            return false;
        }
        sid_matches(owner, sid)
    }
    fn sid_matches(owner: *mut core::ffi::c_void, sid: &str) -> bool {
        let mut text = null_mut();
        if unsafe { ConvertSidToStringSidW(owner, &mut text) } == 0 || text.is_null() {
            return false;
        }
        let allocation = LocalMemory(text.cast());
        let expected = wide(sid);
        // Compare through the first NUL only; do not read beyond the
        // Windows-allocated SID string when its length differs.
        let mut matches = true;
        for (index, value) in expected.iter().enumerate() {
            let actual = unsafe { *text.add(index) };
            if actual != *value {
                matches = false;
                break;
            }
            if actual == 0 {
                break;
            }
        }
        drop(allocation);
        matches
    }
    // The stop request is a held same-account kernel object, never a
    // recyclable HWND/message or process termination. The DACL must be
    // protected and have exactly one noninherited ordinary-owner allow ACE.
    // Do not treat an arbitrary named event merely owned by the caller as
    // an authorized stop channel.
    fn exact_stop_acl(handle: HANDLE, sid: &str) -> bool {
        let mut owner = null_mut();
        let mut dacl = null_mut();
        let mut descriptor = LocalMemory(null_mut());
        let result = unsafe {
            GetSecurityInfo(
                handle,
                6, // SE_KERNEL_OBJECT
                5, // OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor.0,
            )
        };
        if result != 0
            || owner.is_null()
            || dacl.is_null()
            || descriptor.0.is_null()
            || !sid_matches(owner, sid)
        {
            return false;
        }
        let mut control = 0u16;
        let mut revision = 0u32;
        let mut info = [0u32; 3]; // ACL_SIZE_INFORMATION
        let mut ace = null_mut();
        unsafe {
            if GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) == 0
                || control & 0x1004 != 0x1004 // SE_DACL_PROTECTED | SE_DACL_PRESENT
                || GetAclInformation(dacl, info.as_mut_ptr().cast(), 12, 2) == 0
                || info[0] != 1
                || GetAce(dacl, 0, &mut ace) == 0
                || ace.is_null()
            {
                return false;
            }
            let p = ace.cast::<u8>();
            // ACCESS_ALLOWED_ACE: header (type, flags, size), mask, SID.
            let size = u16::from_le_bytes([*p.add(2), *p.add(3)]) as u32;
            if *p != 0 || *p.add(1) != 0 || size < 16 {
                return false;
            }
            let mask = std::ptr::read_unaligned(p.add(4).cast::<u32>());
            // Generic all can be mapped by the kernel to EVENT_ALL_ACCESS.
            if !matches!(mask, 0x1000_0000 | 0x001f_0003) {
                return false;
            }
            let member = p.add(8).cast();
            IsValidSid(member) != 0
                && GetLengthSid(member) == size - 8
                && EqualSid(owner, member) != 0
        }
    }

    fn stop_event_name(identity: &str) -> Vec<u16> {
        let digest = format!("{:x}", Sha256::digest(identity.as_bytes()));
        wide(&format!(
            "Local\\AI-Commander-Tray-{}-GracefulStop",
            &digest[..24]
        ))
    }

    fn request_named_stop(sid: &str, identity: &str) -> Result<()> {
        let name = stop_event_name(identity);
        // READ_CONTROL | EVENT_MODIFY_STATE. No DELETE, WRITE_DAC or
        // termination rights, no creation of an absent endpoint.
        let event = NamedHandle(unsafe { OpenEventW(0x0002_0002, 0, name.as_ptr()) });
        ensure!(
            !event.0.is_null() && exact_stop_acl(event.0, sid),
            "Exact owner-bound graceful stop endpoint unavailable."
        );
        ensure!(
            unsafe { SetEvent(event.0) } != 0,
            "Could not submit graceful stop request."
        );
        Ok(())
    }

    fn take_stop_request(instance: &Instance) -> bool {
        unsafe { WaitForSingleObject(instance.stop, 0) == 0 }
    }

    fn reserve_instance(sid: &str, identity: &str) -> Result<InstanceState> {
        let digest = format!("{:x}", Sha256::digest(identity.as_bytes()));
        let name = wide(&format!("Local\\AI-Commander-Tray-{}", &digest[..24]));
        let event_name = wide(&format!(
            "Local\\AI-Commander-Tray-{}-ShowStatus",
            &digest[..24]
        ));
        let sddl = wide(&format!("O:{sid}D:P(A;;GA;;;{sid})"));
        let mut descriptor = LocalMemory(null_mut());
        ensure!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut descriptor.0,
                    null_mut(),
                )
            } != 0,
            "Could not allocate same-account tray synchronization."
        );
        let sa = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let mut mutex = NamedHandle(unsafe { CreateMutexW(&sa, 0, name.as_ptr()) });
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        ensure!(
            !mutex.0.is_null() && named_owner(mutex.0, sid),
            "Could not verify same-account tray instance."
        );
        if existed {
            // READ_CONTROL | EVENT_MODIFY_STATE. Missing or inaccessible event
            // means the valid first instance may still be initializing; exit
            // harmlessly without starting a worker or posting an HWND message.
            let show = NamedHandle(unsafe { OpenEventW(0x0002_0002, 0, event_name.as_ptr()) });
            if !show.0.is_null() && named_owner(show.0, sid) {
                unsafe { SetEvent(show.0) };
            }
            return Ok(InstanceState::Duplicate);
        }
        let mut show = NamedHandle(unsafe { CreateEventW(&sa, 0, 0, event_name.as_ptr()) });
        let event_existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        ensure!(
            !show.0.is_null() && !event_existed && named_owner(show.0, sid),
            "Could not reserve the visible tray notification."
        );
        let stop_name = stop_event_name(identity);
        // Auto-reset: a request while the user is in an explicit pairing
        // transaction is consumed/refused, not applied later unexpectedly.
        let mut stop = NamedHandle(unsafe { CreateEventW(&sa, 0, 0, stop_name.as_ptr()) });
        let stop_existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        ensure!(
            !stop.0.is_null() && !stop_existed && exact_stop_acl(stop.0, sid),
            "Could not reserve the exact owner-bound graceful stop endpoint."
        );
        let result = Instance {
            mutex: mutex.0,
            show: show.0,
            stop: stop.0,
        };
        mutex.0 = null_mut();
        show.0 = null_mut();
        stop.0 = null_mut();
        Ok(InstanceState::Primary(result))
    }
    fn one_instance(prefix: &WindowsInstallPrefix) -> Result<InstanceState> {
        let identity = format!("{}|{}", prefix.owner_sid(), prefix.path().display());
        reserve_instance(prefix.owner_sid(), &identity)
    }

    fn request_stop_cli() -> Result<()> {
        require_unprivileged("Graceful tray stop requires the current ordinary Windows token")?;
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        ensure!(
            args.len() == 5
                && args[0] == "--request-stop"
                && args[1] == "--prefix"
                && args[3] == "--sha256",
            "Expected --request-stop --prefix ABS --sha256 HEX."
        );
        let input = PathBuf::from(&args[2]);
        ensure!(
            input.is_absolute(),
            "Expected an absolute installed prefix."
        );
        let expected = args[4].to_str().context("Invalid exact tray SHA-256.")?;
        ensure!(
            expected.len() == 64
                && expected
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "Invalid exact tray SHA-256."
        );
        let prefix = WindowsInstallPrefix::open_existing(&input)?;
        let current = std::env::current_exe()?.canonicalize()?;
        let leaf = prefix.path().join("agent-tray.exe");
        use std::os::windows::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(&leaf)?;
        ensure!(
            metadata.is_file()
                && metadata.file_attributes() & 0x400 == 0
                && current == leaf.canonicalize()?,
            "Run the exact installed AI Commander tray."
        );
        let mapped = MappedArtifact::open()?;
        ensure!(
            mapped.digest()? == expected,
            "Exact tray image checksum mismatch."
        );
        let identity = format!("{}|{}", prefix.owner_sid(), prefix.path().display());
        request_named_stop(prefix.owner_sid(), &identity)
    }

    pub fn request_mode() -> Option<i32> {
        if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new("--request-stop")) {
            return None;
        }
        // A request submitted is NOT proof the runtime is stopped. The
        // owning caller must wait for the exact tray and native lock.
        Some(if request_stop_cli().is_ok() { 0 } else { 125 })
    }

    fn verify_prefix(
        input: &Path,
    ) -> Result<Option<(WindowsInstallPrefix, Launch, Instance, bool)>> {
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
        let InstanceState::Primary(instance) = one_instance(&prefix)? else {
            return Ok(None);
        };
        let result = (|| -> Result<(Launch, bool)> {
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
            let paired = if prefix.ensure_fresh_dormant_pair().is_ok() {
                false
            } else {
                let pair = prefix.dormant_pair_record()?;
                let parsed: OsUserPairRecord = serde_json::from_slice(pair.bytes())?;
                parsed.validate_local_binding(&launch.os_user_grant)?;
                prefix.recheck_dormant_pair(&pair)?;
                true
            };
            phase_at(&prefix, 13);
            let claimed = prefix.verify_service_executable(&launch.sha256)?;
            // Refuse an already active native operation before spawning a child.
            // The child independently obtains the same lock; the brief transfer
            // must never be treated as authority to bypass it.
            let operation = prefix.lock_dormant_pair(paired, &record)?;
            drop(operation);
            drop(claimed);
            Ok((launch, paired))
        })();
        match result {
            Ok((launch, paired)) => Ok(Some((prefix, launch, instance, paired))),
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
                if status.is_some() || cfg!(test) {
                    for &b in &chunk[..n] {
                        if b == b'\n' {
                            if !oversized {
                                if let Some(status) = &status {
                                    update_from_line(&line, status);
                                }
                                #[cfg(test)]
                                {
                                    // Fixture-only, fixed diagnostic codes;
                                    // never copy arbitrary child output or credentials.
                                    let filtered = [
                                        "private tray pipe process binding unavailable",
                                        "native controller parent identity unavailable",
                                        "control endpoint was not connected by the launching controller",
                                        "cannot isolate private tray control handle",
                                        "cannot isolate inherited tray control handle",
                                        "private tray control endpoint is not a pipe",
                                        "private tray control endpoint does not support bounded nonblocking I/O",
                                        "local runtime stop",
                                    ];
                                    for (i, diagnostic) in filtered.iter().enumerate() {
                                        if line
                                            .windows(diagnostic.len())
                                            .any(|x| x == diagnostic.as_bytes())
                                        {
                                            eprintln!("AIC_TRAY_FIXTURE_CHILD_DIAGNOSTIC={i}");
                                        }
                                    }
                                }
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

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum PairState {
        Unknown,
        Paired,
        Revoked,
        Unpaired,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum PairAction {
        Status,
        Logout,
        Repair,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum PairMarker {
        Status(PairState),
        Logout,
        Repaired,
    }
    #[derive(Default)]
    struct PairOutput {
        marker: Option<PairMarker>,
        code: Option<String>,
        bad: bool,
        done: bool,
    }
    impl PairOutput {
        fn line(&mut self, line: &[u8]) {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let marker = match line {
                b"Verified OS-user pairing status: paired." => Some(PairMarker::Status(PairState::Paired)),
                b"Verified OS-user pairing status: revoked." => Some(PairMarker::Status(PairState::Revoked)),
                b"Verified OS-user pairing status: unpaired." => Some(PairMarker::Status(PairState::Unpaired)),
                b"Verified OS-user device revocation and local unpair. Existing local consent retained." => Some(PairMarker::Logout),
                b"Verified OS-user pairing repaired. Existing local consent retained; native runtime remains stopped." => Some(PairMarker::Repaired),
                _ => None,
            };
            if let Some(marker) = marker {
                if self.marker.replace(marker).is_some() {
                    self.bad = true;
                }
            }
            if let Some(code) = line.strip_prefix(b"Pairing code: ") {
                if code.len() == 12
                    && code
                        .iter()
                        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(b))
                    && self.code.is_none()
                {
                    self.code = String::from_utf8(code.to_vec()).ok();
                } else {
                    self.bad = true;
                }
            }
        }
        fn verified(&self, action: PairAction, success: bool) -> Option<PairState> {
            if self.bad || !self.done || !success {
                return None;
            }
            match (action, self.marker) {
                (PairAction::Status, Some(PairMarker::Status(s))) if self.code.is_none() => Some(s),
                (
                    PairAction::Logout,
                    Some(PairMarker::Logout | PairMarker::Status(PairState::Unpaired)),
                ) if self.code.is_none() => Some(PairState::Unpaired),
                (PairAction::Repair, Some(PairMarker::Repaired)) if self.code.is_some() => {
                    Some(PairState::Paired)
                }
                _ => None,
            }
        }
    }
    fn pair_stdout<R: Read + Send + 'static>(mut reader: R) -> Arc<Mutex<PairOutput>> {
        let output = Arc::new(Mutex::new(PairOutput::default()));
        let shared = output.clone();
        thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            let mut line = Vec::with_capacity(160);
            let mut oversized = false;
            let mut failed = false;
            loop {
                let n = match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                };
                for &b in &chunk[..n] {
                    if b == b'\n' {
                        if !oversized {
                            if let Ok(mut output) = shared.lock() {
                                output.line(&line);
                            }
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
            if let Ok(mut output) = shared.lock() {
                // Only fully terminated exact native markers are authoritative.
                output.bad |= failed || !line.is_empty() || oversized;
                output.done = true;
            }
        });
        output
    }
    struct PairControl {
        action: PairAction,
        child: Child,
        stop: Option<ChildStdin>,
        output: Arc<Mutex<PairOutput>>,
        exit: Option<bool>,
        cancelling: bool,
    }
    impl PairControl {
        fn cancel(&mut self) {
            if self.action == PairAction::Repair && !self.cancelling {
                self.cancelling = true;
                if let Some(mut stop) = self.stop.take() {
                    let _ = stop.write_all(b"STOP\n");
                    drop(stop);
                }
            }
        }
        fn tick(&mut self) -> Option<Option<PairState>> {
            if self.exit.is_none() {
                match self.child.try_wait() {
                    Ok(Some(status)) => self.exit = Some(status.success()),
                    Ok(None) => return None,
                    // No forced cleanup on an unknown child state.
                    Err(_) => return None,
                }
            }
            let status = self.exit?;
            let output = self.output.lock().ok()?;
            if !output.done {
                return None;
            }
            Some(output.verified(self.action, status))
        }
    }
    #[derive(Clone, Debug, Eq, PartialEq)]
    enum PairView {
        Idle(PairState),
        Confirm(PairAction),
        Waiting(PairAction),
        Code(String),
        ShareConfirm(String),
        ShareNotice(bool),
        ShareRevokeConfirm(String),
        ShareRevokeNotice(bool),
        Cancelling,
    }
    use ai_commander::tray_idle_control::{self, Outcome as IdleOutcome, Request as IdleRequest};
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum IdleNotice {
        Pending,
        Busy,
        Unconfirmed,
    }
    struct RuntimeControl {
        writer: File,
        closing: Arc<AtomicBool>,
        reply: Arc<Mutex<Option<(IdleRequest, IdleOutcome)>>>,
        sequence: u64,
        pending: Option<IdleRequest>,
    }
    impl RuntimeControl {
        fn new(writer: File) -> Result<Self> {
            let mut reader = tray_idle_control::clone_endpoint(&writer)?;
            let closing = Arc::new(AtomicBool::new(false));
            let reply = Arc::new(Mutex::new(None));
            let close = closing.clone();
            let result = reply.clone();
            thread::Builder::new()
                .name("aic-tray-control-replies".into())
                .spawn(move || {
                    while let Ok(Some(frame)) =
                        tray_idle_control::read_frame(&mut reader, || close.load(Ordering::Acquire))
                    {
                        if let Some(reply) = tray_idle_control::read_reply(&frame) {
                            *result.lock().unwrap() = Some(reply);
                        }
                    }
                })?;
            Ok(Self {
                writer,
                closing,
                reply,
                sequence: 0,
                pending: None,
            })
        }
        fn request(&mut self) -> Result<()> {
            ensure!(self.pending.is_none(), "Idle stop already pending");
            self.sequence = self
                .sequence
                .checked_add(1)
                .context("Idle request sequence exhausted")?;
            let request = IdleRequest::new(self.sequence).context("Invalid idle request")?;
            let bytes = request.bytes();
            ensure!(
                self.writer.write(&bytes)? == bytes.len(),
                "Idle stop request not delivered"
            );
            self.pending = Some(request);
            Ok(())
        }
        fn poll(&mut self) -> Option<IdleOutcome> {
            let pending = self.pending?;
            if let Some((request, outcome)) = self.reply.lock().unwrap().take() {
                if request == pending {
                    self.pending = None;
                    return Some(outcome);
                }
            }
            if pending.expired_after(750) {
                self.pending = None;
                return Some(IdleOutcome::Expired);
            }
            None
        }
        fn force(mut self) {
            let _ = self.writer.write(&IdleRequest::force_bytes());
            // Closing *both* owned endpoints is the authenticated orphan
            // path, even if a force frame was not completely delivered.
            self.closing.store(true, Ordering::Release);
        }
    }
    impl Drop for RuntimeControl {
        fn drop(&mut self) {
            self.closing.store(true, Ordering::Release);
        }
    }
    struct Controller {
        prefix: Rc<WindowsInstallPrefix>,
        launch: Launch,
        instance: Instance,
        child: Option<Child>,
        stop: Option<RuntimeControl>,
        idle_notice: Option<IdleNotice>,
        status: Arc<AtomicU8>,
        shown: u8,
        exiting: bool,
        taskbar_created: u32,
        pair: PairState,
        confirm: Option<PairAction>,
        pending: Option<PairAction>,
        control: Option<PairControl>,
        shown_pair: PairView,
        share_prompt: Option<LocalPrompt>,
        share_notice: Option<bool>,
        share_revoke: Option<LocalShareReceipt>,
        share_revoke_notice: Option<bool>,
        refresh_after_stop: bool,
        update_handoff: Option<bool>,
    }
    impl Controller {
        fn launch(
            prefix: &Rc<WindowsInstallPrefix>,
            launch: Launch,
            instance: Instance,
            paired: bool,
            taskbar_created: u32,
        ) -> Result<Self> {
            let mut result = Self {
                prefix: Rc::clone(prefix),
                launch,
                instance,
                child: None,
                stop: None,
                idle_notice: None,
                status: Arc::new(AtomicU8::new(STOPPED)),
                shown: CONNECTING,
                exiting: false,
                taskbar_created,
                pair: PairState::Unknown,
                confirm: None,
                pending: None,
                control: None,
                shown_pair: PairView::Idle(PairState::Unknown),
                share_prompt: None,
                share_notice: None,
                share_revoke: None,
                share_revoke_notice: None,
                refresh_after_stop: false,
                update_handoff: None,
            };
            if paired {
                result.start_runtime()?;
            } else {
                result.start_control(PairAction::Status)?;
            }
            Ok(result)
        }
        fn start_runtime(&mut self) -> Result<()> {
            ensure!(
                self.child.is_none() && self.control.is_none(),
                "Native operation still active."
            );
            let prefix = &self.prefix;
            let launch = &self.launch;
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
            let held = prefix.verify_service_executable(&launch.sha256)?;
            let operation = prefix.lock_dormant_pair(true, &launch_guard)?;
            drop(operation);
            let (pipe, child_pipe) = tray_idle_control::connected_pair(prefix.owner_sid())?;
            let mut child = Command::new(prefix.path().join("agent.exe"))
                .args(["remote", "--resume-os-user", "--prefix"])
                .arg(prefix.path())
                .arg("--idle-control-pipe")
                .current_dir(prefix.path())
                .stdin(child_pipe)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .context("Could not start the exact installed native agent.")?;
            drop(held);
            let status = Arc::new(AtomicU8::new(CONNECTING));
            let stop = RuntimeControl::new(pipe)?;
            if let Some(stdout) = child.stdout.take() {
                drain(stdout, Some(status.clone()));
            }
            if let Some(stderr) = child.stderr.take() {
                drain(stderr, None);
            }
            self.child = Some(child);
            self.stop = Some(stop);
            self.idle_notice = None;
            self.status = status;
            Ok(())
        }
        fn start_control(&mut self, action: PairAction) -> Result<()> {
            ensure!(
                self.control.is_none() && (action == PairAction::Status || self.child.is_none()),
                "A native operation is already active."
            );
            let prefix = &self.prefix;
            let launch_guard = prefix.launch_record()?;
            let verified: Launch = serde_json::from_slice(launch_guard.bytes())?;
            ensure!(
                verified.sha256 == self.launch.sha256
                    && verified.os_user_grant == self.launch.os_user_grant,
                "Local authorization changed before pairing operation."
            );
            // Native helper independently validates current token, launch,
            // pairing, exact relay origin and its own operation lock.
            let held = prefix.verify_service_executable(&self.launch.sha256)?;
            let flag = match action {
                PairAction::Status => "--status-os-user-pair",
                PairAction::Logout => "--logout-os-user",
                PairAction::Repair => "--repair-os-user-pair",
            };
            let mut command = Command::new(prefix.path().join("agent.exe"));
            command
                .args(["remote", flag, "--prefix"])
                .arg(prefix.path());
            if action == PairAction::Repair {
                command.arg("--stop-on-stdin").stdin(Stdio::piped());
            } else {
                command.stdin(Stdio::null());
            }
            let mut child = command
                .current_dir(prefix.path())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .context("Could not start the exact installed pairing helper.")?;
            drop(held);
            let stop = child.stdin.take();
            let output = pair_stdout(child.stdout.take().context("Pairing output unavailable.")?);
            if let Some(stderr) = child.stderr.take() {
                drain(stderr, None);
            }
            self.control = Some(PairControl {
                action,
                child,
                stop,
                output,
                exit: None,
                cancelling: false,
            });
            Ok(())
        }
        fn stop_runtime(&mut self) {
            if self.child.is_some() {
                self.status.store(STOPPING, Ordering::Release);
                record_status(&self.prefix, 19, STOPPING);
                if let Some(stop) = self.stop.take() {
                    stop.force();
                }
            }
        }
        fn request_idle_exit(&mut self) {
            if self.exiting {
                return;
            }
            if self.confirm.is_some()
                || self.pending.is_some()
                || self.control.is_some()
                || self.update_handoff.is_some()
            {
                self.idle_notice = Some(IdleNotice::Busy);
                return;
            }
            if self.child.is_none() {
                self.request_exit();
                return;
            }
            if let Some(stop) = self.stop.as_mut() {
                if stop.pending.is_some() {
                    return;
                }
                self.idle_notice = Some(if stop.request().is_ok() {
                    IdleNotice::Pending
                } else {
                    IdleNotice::Unconfirmed
                });
            } else {
                self.idle_notice = Some(IdleNotice::Unconfirmed);
            }
        }
        fn request_exit(&mut self) {
            self.exiting = true;
            self.idle_notice = None;
            self.confirm = None;
            self.pending = None;
            self.stop_runtime();
            if let Some(control) = self.control.as_mut() {
                control.cancel();
            }
        }
        fn idle(&self) -> bool {
            self.child.is_none() && self.control.is_none()
        }
        fn can_pair_action(&self, action: PairAction) -> bool {
            !self.exiting
                && self.idle_notice != Some(IdleNotice::Pending)
                && self.confirm.is_none()
                && self.share_prompt.is_none()
                && self.share_revoke.is_none()
                && self.pending.is_none()
                && self.control.is_none()
                && match action {
                    PairAction::Status => true,
                    PairAction::Logout => self.pair == PairState::Paired,
                    PairAction::Repair => {
                        matches!(self.pair, PairState::Revoked | PairState::Unpaired)
                    }
                }
        }
        fn can_share(&self) -> bool {
            self.pair == PairState::Paired
                && self.status.load(Ordering::Acquire) == READY
                && self.can_pair_action(PairAction::Status)
                && self.share_prompt.is_none()
                && self.share_revoke.is_none()
        }
        fn pending_share(&self) -> Option<LocalPrompt> {
            if !self.can_share() {
                return None;
            }
            let prompt = shared_space_prompt::tray_pending(&self.prefix).ok()??;
            let held = self.prefix.dormant_pair_record().ok()?;
            let pair: OsUserPairRecord = serde_json::from_slice(held.bytes()).ok()?;
            pair.validate_local_binding(&self.launch.os_user_grant)
                .ok()?;
            self.prefix.recheck_dormant_pair(&held).ok()?;
            let stamp = &prompt.request().stamp;
            if stamp.device_id != pair.device_id() || &stamp.access_grant != pair.access_grant() {
                return None;
            }
            Some(prompt)
        }
        fn local_pair_for_shares(&self) -> Option<OsUserPairRecord> {
            let held = self.prefix.dormant_pair_record().ok()?;
            let pair: OsUserPairRecord = serde_json::from_slice(held.bytes()).ok()?;
            pair.validate_local_binding(&self.launch.os_user_grant)
                .ok()?;
            self.prefix.recheck_dormant_pair(&held).ok()?;
            Some(pair)
        }

        fn withdrawable_shares(&self) -> Vec<LocalShareReceipt> {
            if self.pair != PairState::Paired || !self.can_pair_action(PairAction::Status) {
                return Vec::new();
            }
            self.local_pair_for_shares()
                .and_then(|pair| shared_space_prompt::tray_withdrawable(&self.prefix, &pair).ok())
                .unwrap_or_default()
        }

        fn decide_share_revoke(&mut self) {
            let Some(receipt) = self.share_revoke.take() else {
                return;
            };
            self.share_revoke_notice = Some(
                self.withdrawable_shares().iter().any(|r| r == &receipt)
                    && self.local_pair_for_shares().is_some_and(|pair| {
                        shared_space_prompt::tray_withdraw(&self.prefix, &pair, &receipt).is_ok()
                    }),
            );
        }

        fn ask_pair_action(&mut self, action: PairAction) {
            if self.can_pair_action(action) {
                self.share_notice = None;
                self.share_revoke_notice = None;
                if action == PairAction::Status {
                    if self.start_control(action).is_err() {
                        self.pair = PairState::Unknown;
                    }
                } else {
                    self.confirm = Some(action);
                }
            }
        }
        fn decide_share(&mut self, approved: bool) {
            let Some(prompt) = self.share_prompt.take() else {
                return;
            };
            self.share_notice = Some(
                self.pending_share().as_ref() == Some(&prompt)
                    && shared_space_prompt::tray_decide(&self.prefix, &prompt, approved).is_ok(),
            );
        }
        fn accept_or_cancel_pair(&mut self) {
            if self.share_revoke.is_some() {
                self.decide_share_revoke();
                return;
            }
            if self.share_prompt.is_some() {
                self.decide_share(true);
                return;
            }
            if let Some(action) = self.confirm.take() {
                if self.can_pair_action(action) {
                    self.pending = Some(action);
                    self.stop_runtime();
                }
            } else if self.pending == Some(PairAction::Repair) {
                self.pending = None;
            } else if let Some(control) = self.control.as_mut() {
                control.cancel();
            }
        }
        fn dismiss_pair_panel(&mut self) {
            self.share_prompt = None;
            self.share_notice = None;
            self.share_revoke = None;
            self.share_revoke_notice = None;
            self.confirm = None;
            if self.pending == Some(PairAction::Repair) {
                self.pending = None;
            }
            if let Some(control) = self.control.as_mut() {
                control.cancel();
            }
        }
        fn view(&self) -> PairView {
            if let Some(receipt) = &self.share_revoke {
                return PairView::ShareRevokeConfirm(format!(
                    "{}\nSpace: {}\nOwner: {}",
                    shared_space_prompt::display_space_label(receipt.space_name()),
                    receipt.consent().space_id,
                    receipt.consent().owner_account_id
                ));
            }
            if let Some(recorded) = self.share_revoke_notice {
                return PairView::ShareRevokeNotice(recorded);
            }
            if let Some(prompt) = &self.share_prompt {
                let r = prompt.request();
                return PairView::ShareConfirm(format!(
                    "{}\nSpace: {}\nOwner: {}\nMode: {}",
                    prompt.space_label(),
                    r.space_id,
                    r.owner_account_id,
                    r.stamp.access_grant.mode().as_str()
                ));
            }
            if let Some(recorded) = self.share_notice {
                return PairView::ShareNotice(recorded);
            }
            if let Some(action) = self.confirm {
                return PairView::Confirm(action);
            }
            if let Some(action) = self.pending {
                return PairView::Waiting(action);
            }
            if let Some(control) = &self.control {
                if control.cancelling {
                    return PairView::Cancelling;
                }
                if control.action == PairAction::Repair {
                    if let Ok(output) = control.output.lock() {
                        if !output.bad {
                            if let Some(code) = &output.code {
                                return PairView::Code(code.clone());
                            }
                        }
                    }
                }
                return PairView::Waiting(control.action);
            }
            PairView::Idle(self.pair)
        }
        fn tick(&mut self) {
            if !self.exiting {
                if let Some(outcome) = self.stop.as_mut().and_then(RuntimeControl::poll) {
                    self.idle_notice = match outcome {
                        IdleOutcome::Accepted => {
                            // Native runtime already committed to a clean
                            // stop; send no force and preserve exact child.
                            self.exiting = true;
                            self.status.store(STOPPING, Ordering::Release);
                            None
                        }
                        IdleOutcome::Busy => Some(IdleNotice::Busy),
                        IdleOutcome::Expired => Some(IdleNotice::Unconfirmed),
                    };
                }
            }
            if !self.exiting && take_stop_request(&self.instance) {
                // Do not interrupt an in-flight explicit pairing mutation
                // or confirmation. The installer waits and falls back to
                // visible manual Exit on refusal/timeout; no delayed request.
                if self.confirm.is_none()
                    && self.pending.is_none()
                    && self
                        .control
                        .as_ref()
                        .is_none_or(|c| c.action == PairAction::Status)
                {
                    self.request_exit();
                }
            }
            if self.status.load(Ordering::Acquire) == READY
                && self.shown != READY
                && self.pair == PairState::Unknown
                && self.pending.is_none()
                && self.control.is_none()
            {
                self.pair = PairState::Paired;
            }
            let mut runtime_ended = false;
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(code)) => {
                        // The child may exit just before the dedicated reader
                        // observes its buffered Accepted reply. Preserve the
                        // exact child/control identity until the bounded
                        // pending reply is consumed or its deadline passes.
                        if !self.exiting
                            && self.stop.as_ref().is_some_and(|ctl| ctl.pending.is_some())
                        {
                            return;
                        }
                        self.status.store(
                            if code.success() { STOPPED } else { FAILED },
                            Ordering::Release,
                        );
                        self.child = None;
                        self.stop = None;
                        self.idle_notice = None;
                        runtime_ended = true;
                        use ai_commander::auto_update::{
                            self, TRAY_RECOVER_EXIT_CODE, TRAY_UPDATE_EXIT_CODE,
                        };
                        if !self.exiting
                            && matches!(
                                code.code(),
                                Some(TRAY_UPDATE_EXIT_CODE | TRAY_RECOVER_EXIT_CODE)
                            )
                            && auto_update::has_pending_update(self.prefix.path())
                        {
                            self.update_handoff = Some(code.code() == Some(TRAY_RECOVER_EXIT_CODE));
                            self.confirm = None;
                            self.pending = None;
                            self.refresh_after_stop = false;
                            if let Some(control) = self.control.as_mut() {
                                control.cancel();
                            }
                            self.status.store(STOPPING, Ordering::Release);
                        } else {
                            self.refresh_after_stop = self.pending.is_none();
                        }
                    }
                    Ok(None) => {}
                    Err(_) => self.status.store(FAILED, Ordering::Release),
                }
            }
            let finished = self.control.as_mut().and_then(PairControl::tick);
            if let Some(verified) = finished {
                let control = self.control.take().unwrap();
                let action = control.action;
                if let Some(pair) = verified {
                    self.pair = pair;
                    if action == PairAction::Repair && !self.exiting && !control.cancelling {
                        if self.start_runtime().is_err() {
                            self.status.store(FAILED, Ordering::Release);
                        }
                    } else if self.child.is_none() && action != PairAction::Status {
                        self.status.store(STOPPED, Ordering::Release);
                    }
                } else {
                    self.pair = PairState::Unknown;
                    if !self.exiting && action != PairAction::Status {
                        let _ = self.start_control(PairAction::Status);
                    }
                }
            }
            if self.exiting {
                return;
            }
            if let Some(recover) = self.update_handoff {
                if self.idle() {
                    self.update_handoff = None;
                    match ai_commander::auto_update::spawn_apply_helper(
                        self.prefix.path(),
                        ai_commander::auto_update::WindowsRestart::Tray,
                        recover,
                    ) {
                        Ok(()) => self.request_exit(),
                        Err(_) => self.status.store(FAILED, Ordering::Release),
                    }
                }
                return;
            }
            if self.child.is_none() && self.control.is_none() {
                if let Some(action) = self.pending.take() {
                    self.refresh_after_stop = false;
                    if self.start_control(action).is_err() {
                        self.pair = PairState::Unknown;
                    }
                } else if self.refresh_after_stop || runtime_ended {
                    self.refresh_after_stop = false;
                    // A stopped runtime or generic 403 never proves revocation.
                    self.pair = PairState::Unknown;
                    let _ = self.start_control(PairAction::Status);
                }
            }
        }
    }

    thread_local! {
        static CONTROLLER: RefCell<Option<Controller>> = const { RefCell::new(None) };
        static UPDATE: RefCell<PanelUpdate> = RefCell::new(PanelUpdate::default());
        static PREFERRED_ZH: Cell<Option<bool>> = const { Cell::new(None) };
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
    fn high_contrast() -> bool {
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
        unsafe {
            SystemParametersInfoW(
                0x0042,
                contrast.size,
                (&mut contrast as *mut Contrast).cast(),
                0,
            ) == 0
                || contrast.flags & 1 != 0
        }
    }
    fn button_style(custom: bool, default: bool) -> u32 {
        if custom {
            0x000b
        } else if default {
            BS_DEFPUSHBUTTON as u32
        } else {
            0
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
        PREFERRED_ZH
            .with(|locale| locale.get())
            .unwrap_or_else(|| (unsafe { GetUserDefaultUILanguage() } & 0x03ff) == 0x0004)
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
        action: HWND,
        decline: HWND,
        help: HWND,
        heading_font: HFONT,
        body_font: HFONT,
        zh: bool,
        dark_brush: HBRUSH,
        hover: HWND,
        custom_buttons: bool,
        share_layout: bool,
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
            let notice = CONTROLLER.with(|slot| {
                slot.try_borrow()
                    .ok()
                    .and_then(|c| c.as_ref().and_then(|c| c.idle_notice))
            });
            let description = match notice {
                Some(IdleNotice::Pending) => choose(
                    zh,
                    "Checking whether work is active. No force stop requested.",
                    "正在检查是否有任务；不会强制退出。",
                ),
                Some(IdleNotice::Busy) => choose(
                    zh,
                    "Work is active. Retry Exit when idle, or explicitly choose Force exit.",
                    "仍有任务运行。空闲时重试退出，或明确选择强制退出。",
                ),
                Some(IdleNotice::Unconfirmed) => choose(
                    zh,
                    "Exit not confirmed. Retry manually when idle; no delayed stop is scheduled.",
                    "未确认退出。空闲时手动重试，不会延迟自动退出。",
                ),
                None => description,
            };
            unsafe {
                SetWindowTextW(state, wide(label).as_ptr());
                SetWindowTextW(detail, wide(description).as_ptr());
            }
        }
    }
    #[repr(C)]
    struct ButtonDraw {
        control_type: u32,
        control_id: u32,
        item_id: u32,
        action: u32,
        state: u32,
        hwnd: HWND,
        dc: windows_sys::Win32::Graphics::Gdi::HDC,
        bounds: RECT,
        data: usize,
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn DrawTextW(
            dc: windows_sys::Win32::Graphics::Gdi::HDC,
            text: *const u16,
            len: i32,
            rect: *mut RECT,
            flags: u32,
        ) -> i32;
        fn GetFocus() -> HWND;
        fn WindowFromPoint(point: POINT) -> HWND;
        fn InvalidateRect(hwnd: HWND, rect: *const RECT, erase: i32) -> i32;
        fn GetWindowTextW(hwnd: HWND, text: *mut u16, capacity: i32) -> i32;
    }
    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn RoundRect(
            dc: windows_sys::Win32::Graphics::Gdi::HDC,
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
            width: i32,
            height: i32,
        ) -> i32;
        fn SetBkMode(dc: windows_sys::Win32::Graphics::Gdi::HDC, mode: i32) -> i32;
    }
    // A focus cue changes the fill, never introduces a black/dotted frame.
    // Respect the native hidden-focus state and preserve high-contrast fallback.
    fn button_fill_color(state: u32, hover: bool) -> u32 {
        if state & 0x0001 != 0 {
            0x00f093a3 // ODS_SELECTED
        } else if state & 0x0010 != 0 && state & 0x0200 == 0 {
            0x00ed88a0 // ODS_FOCUS, without ODS_NOFOCUSRECT
        } else if hover {
            0x00ffbfca
        } else {
            0x00ffaab6
        }
    }
    fn paint_button_surface(
        dc: windows_sys::Win32::Graphics::Gdi::HDC,
        bounds: &RECT,
        background: HBRUSH,
        color: u32,
    ) -> bool {
        unsafe {
            FillRect(dc, bounds, background);
            let brush = CreateSolidBrush(color);
            if brush.is_null() {
                return false;
            }
            let old_brush = SelectObject(dc, brush as _);
            let old_pen = SelectObject(dc, GetStockObject(8)); // NULL_PEN in every state
            let corner = (bounds.bottom - bounds.top).max(2) / 2;
            let painted = RoundRect(
                dc,
                bounds.left,
                bounds.top,
                bounds.right,
                bounds.bottom,
                corner,
                corner,
            );
            SelectObject(dc, old_pen);
            SelectObject(dc, old_brush);
            DeleteObject(brush as _);
            painted != 0
        }
    }
    fn draw_button(raw: LPARAM) -> bool {
        if raw == 0 {
            return false;
        }
        let draw = unsafe { &*(raw as *const ButtonDraw) };
        // ODT_BUTTON, exact owned button handles and custom mode.
        if draw.control_type != 4 {
            return false;
        }
        let panel = PANEL.with(|slot| {
            slot.borrow().as_ref().and_then(|p| {
                (p.custom_buttons
                    && (draw.hwnd == p.close || draw.hwnd == p.action || draw.hwnd == p.decline))
                    .then_some((p.hover == draw.hwnd, p.dark_brush, p.body_font))
            })
        });
        let Some((hover, dark, font)) = panel else {
            return false;
        };
        unsafe {
            let background = if dark.is_null() {
                GetSysColorBrush(COLOR_WINDOW)
            } else {
                dark
            };
            if !paint_button_surface(
                draw.dc,
                &draw.bounds,
                background,
                button_fill_color(draw.state, hover),
            ) {
                return false;
            }
            let mut text = [0u16; 128];
            let n = GetWindowTextW(draw.hwnd, text.as_mut_ptr(), text.len() as i32);
            let saved_font = if font.is_null() {
                null_mut()
            } else {
                SelectObject(draw.dc, font as _)
            };
            let old_color = SetTextColor(draw.dc, 0x004a1920);
            let old_mode = SetBkMode(draw.dc, 1); // TRANSPARENT
            let mut bounds = RECT {
                left: draw.bounds.left,
                top: draw.bounds.top,
                right: draw.bounds.right,
                bottom: draw.bounds.bottom,
            };
            // DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX
            DrawTextW(draw.dc, text.as_ptr(), n.max(0), &mut bounds, 0x0825);
            SetBkMode(draw.dc, old_mode);
            SetTextColor(draw.dc, old_color);
            if !saved_font.is_null() {
                SelectObject(draw.dc, saved_font);
            }
        }
        true
    }
    fn update_button_hover() {
        let mut pointer: POINT = unsafe { std::mem::zeroed() };
        let at = if unsafe { GetCursorPos(&mut pointer) } != 0 {
            unsafe { WindowFromPoint(pointer) }
        } else {
            null_mut()
        };
        let redraw = PANEL.with(|slot| {
            let mut slot = slot.borrow_mut();
            let Some(p) = slot.as_mut() else { return None };
            if !p.custom_buttons {
                return None;
            }
            let next = if at == p.close || at == p.action || at == p.decline {
                at
            } else {
                null_mut()
            };
            let prior = p.hover;
            p.hover = next;
            (prior != next).then_some((prior, next))
        });
        if let Some((prior, next)) = redraw {
            for hwnd in [prior, next] {
                if !hwnd.is_null() {
                    unsafe { InvalidateRect(hwnd, null(), 0) };
                }
            }
        }
    }
    fn panel_keyboard(msg: &MSG) -> bool {
        if msg.message != 0x0100 {
            return false;
        } // WM_KEYDOWN
        let handles = PANEL.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|p| (p.hwnd, p.close, p.action, p.decline))
        });
        let Some((panel, close, action, decline)) = handles else {
            return false;
        };
        let focus = unsafe { GetFocus() };
        if msg.wParam == 0x0d
            && !focus.is_null()
            && (focus == close || focus == action || focus == decline)
        {
            unsafe {
                SendMessageW(focus, 0x00f5, 0, 0);
            } // BM_CLICK
            return true;
        }
        if msg.wParam == 0x1b
            && (focus == panel || focus == close || focus == action || focus == decline)
        {
            unsafe {
                SendMessageW(panel, WM_COMMAND, IDCANCEL as WPARAM, 0);
            }
            return true;
        }
        false
    }
    fn update_pair_panel(view: &PairView) {
        let handles = PANEL.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|p| (p.state, p.detail, p.help, p.action, p.decline, p.zh))
        });
        let Some((state, detail, help, action, decline, zh)) = handles else {
            return;
        };
        let (label, description, button): (&str, &str, &str) = match view {
            PairView::Idle(PairState::Paired) => {
                unsafe {
                    ShowWindow(action, 0);
                    SetWindowTextW(
                        help,
                        wide(choose(
                            zh,
                            "Close this panel to keep AI Commander running.",
                            "关闭此窗口不会退出 AI Commander。",
                        ))
                        .as_ptr(),
                    );
                }
                return;
            }
            PairView::Idle(PairState::Unknown) => (
                choose(zh, "Pairing status unverified", "配对状态未验证"),
                choose(
                    zh,
                    "Check pairing status from the tray menu. Offline does not mean revoked.",
                    "请从托盘菜单检查配对状态。离线不代表已撤销。",
                ),
                "",
            ),
            PairView::Idle(PairState::Revoked) => (
                choose(zh, "Pairing revoked", "配对已撤销"),
                choose(
                    zh,
                    "The relay confirmed revocation. Select Re-pair from the tray menu.",
                    "服务端已确认撤销。请在托盘菜单选择重新配对。",
                ),
                "",
            ),
            PairView::Idle(PairState::Unpaired) => (
                choose(zh, "Not paired", "未配对"),
                choose(
                    zh,
                    "Local consent remains. Select Re-pair from the tray menu.",
                    "本机授权设置仍保留。请在托盘菜单选择重新配对。",
                ),
                "",
            ),
            PairView::Confirm(PairAction::Logout) => (
                choose(zh, "Unpair this device?", "解除当前设备配对？"),
                choose(
                    zh,
                    "The native session will stop and the relay credential will be revoked. Local consent and startup settings remain.",
                    "将停止当前连接并撤销服务端凭据。本机授权设置及自启设置保留。",
                ),
                choose(zh, "Unpair", "解除配对"),
            ),
            PairView::Confirm(PairAction::Repair) => (
                choose(zh, "Re-pair this device?", "重新配对当前设备？"),
                choose(
                    zh,
                    "Approve a new code in your dashboard. Its owner can share this device with members using this Windows account's file and command permissions, without another local prompt.",
                    "在管理页面批准新配对码。设备所有者可将此设备共享给成员，无需再次本机确认；成员使用当前 Windows 账户的文件和命令权限。",
                ),
                choose(zh, "Re-pair", "重新配对"),
            ),
            PairView::Waiting(PairAction::Status) | PairView::Confirm(PairAction::Status) => (
                choose(zh, "Checking pairing", "正在检查配对"),
                choose(
                    zh,
                    "Waiting for the exact native pairing status.",
                    "正在等待本机客户端确认配对状态。",
                ),
                "",
            ),
            PairView::Waiting(PairAction::Logout) => (
                choose(zh, "Unpairing safely", "正在解除配对"),
                choose(
                    zh,
                    "Waiting for owned session cleanup and authenticated revocation.",
                    "正在等待本机连接清理与服务端确认撤销。",
                ),
                "",
            ),
            PairView::Waiting(PairAction::Repair) => (
                choose(zh, "Preparing pairing", "正在准备配对"),
                choose(
                    zh,
                    "Waiting for the native helper to issue a pairing code.",
                    "正在等待本机客户端生成配对码。",
                ),
                choose(zh, "Cancel pairing", "取消配对"),
            ),
            PairView::Code(code) => (
                code.as_str(),
                choose(
                    zh,
                    "Open your AI Commander dashboard and enter this pairing code. This window updates after approval.",
                    "打开 AI Commander 管理页面并输入此配对码。批准后本窗口会更新。",
                ),
                choose(zh, "Cancel pairing", "取消配对"),
            ),
            PairView::ShareNotice(true) => (
                choose(zh, "Local decision recorded", "本机选择已记录"),
                choose(
                    zh,
                    "Waiting for the running Agent to verify your decision.",
                    "等待运行中的 Agent 验证本机选择。",
                ),
                "",
            ),
            PairView::ShareNotice(false) => (
                choose(zh, "Sharing request unavailable", "共享申请已失效"),
                choose(
                    zh,
                    "No approval recorded. Review a current request from the tray again.",
                    "未记录授权。请从托盘重新查看当前申请。",
                ),
                "",
            ),
            PairView::ShareRevokeConfirm(identities) => (
                choose(zh, "Revoke device sharing?", "撤销设备共享？"),
                identities.as_str(),
                choose(zh, "Revoke sharing", "撤销共享"),
            ),
            PairView::ShareRevokeNotice(true) => (
                choose(zh, "Local withdrawal recorded", "本机撤销已记录"),
                choose(
                    zh,
                    "Cloud synchronization may be pending.",
                    "云端同步可能尚未完成。",
                ),
                "",
            ),
            PairView::ShareRevokeNotice(false) => (
                choose(zh, "Sharing receipt unavailable", "共享授权已变化"),
                choose(zh, "No withdrawal recorded.", "未记录撤销。"),
                "",
            ),
            PairView::ShareConfirm(identities) => (
                choose(zh, "Allow device sharing?", "允许共享设备？"),
                identities.as_str(),
                choose(zh, "Allow sharing", "允许共享"),
            ),
            PairView::Cancelling => (
                choose(zh, "Cancelling safely", "正在取消配对"),
                choose(
                    zh,
                    "Waiting for the native helper to stop. No forced termination.",
                    "正在等待本机客户端安全退出，不会强制结束进程。",
                ),
                "",
            ),
        };
        unsafe {
            SetWindowTextW(state, wide(label).as_ptr());
            SetWindowTextW(detail, wide(description).as_ptr());
            SetWindowTextW(
                help,
                wide(choose(
                    zh,
                    if matches!(view, PairView::ShareConfirm(_)) {
                        "Members can use your OS account: commands and files."
                    } else if matches!(view, PairView::ShareRevokeConfirm(_)) {
                        "Only the selected space loses access; other shares remain."
                    } else {
                        "Pairing changes require your local confirmation."
                    },
                    if matches!(view, PairView::ShareConfirm(_)) {
                        "空间成员可使用当前系统账户的命令和文件权限。"
                    } else if matches!(view, PairView::ShareRevokeConfirm(_)) {
                        "仅撤销所选空间的访问，不影响其他共享。"
                    } else {
                        "修改配对需要你在本机明确确认。"
                    },
                ))
                .as_ptr(),
            );
            SetWindowTextW(action, wide(button).as_ptr());
            ShowWindow(action, if button.is_empty() { 0 } else { SW_SHOWNORMAL });
            if !decline.is_null() {
                ShowWindow(
                    decline,
                    if matches!(view, PairView::ShareConfirm(_)) {
                        SW_SHOWNORMAL
                    } else {
                        0
                    },
                );
            }
        }
    }
    fn update_visible() -> bool {
        UPDATE.with(|slot| slot.borrow().visible)
    }
    fn render_update_view(view: &UpdateView) {
        let handles = PANEL.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|p| (p.state, p.detail, p.help, p.action, p.zh))
        });
        let Some((state, detail, help, action, zh)) = handles else {
            return;
        };
        let label: &str;
        let description: String;
        let mut button = "";
        match view {
            UpdateView::Idle => return,
            UpdateView::Unavailable => {
                label = choose(zh, "Update unavailable", "无法检查更新");
                description = choose(
                    zh,
                    "This build or relay has no trusted official release channel.",
                    "当前客户端或连接不是已确认的官方发行渠道。",
                )
                .into();
            }
            UpdateView::Checking(current) => {
                label = choose(zh, "Checking for updates…", "正在检查更新…");
                description = if zh {
                    format!("当前版本：{current}\n正在查询已正式发布的版本。")
                } else {
                    format!("Current: {current}\nChecking the published stable release.")
                };
            }
            UpdateView::Latest(current) => {
                label = choose(zh, "You’re up to date", "已是最新版本");
                description = if zh {
                    format!("当前版本：{current}\n最新版本：{current}")
                } else {
                    format!("Current: {current}\nLatest: {current}")
                };
            }
            UpdateView::Available { current, release } => {
                label = choose(zh, "New version available", "发现新版本");
                description = if zh {
                    format!("当前版本：{current}\n最新版本：{}", release.version)
                } else {
                    format!("Current: {current}\nLatest: {}", release.version)
                };
                button = choose(zh, "Update now", "立即更新");
            }
            UpdateView::Older { current, latest } => {
                label = choose(zh, "No newer release", "暂无更新");
                description = if zh {
                    format!("当前版本：{current}\n发布版本：{latest}（不会降级）")
                } else {
                    format!("Current: {current}\nPublished: {latest} (no downgrade)")
                };
            }
            UpdateView::Failed(current) => {
                label = choose(zh, "Could not check update", "更新检查失败");
                description = if zh {
                    format!("当前版本：{current}\n无法验证发行信息，请稍后重试。")
                } else {
                    format!("Current: {current}\nRelease could not be verified. Try again later.")
                };
            }
            UpdateView::Installer(current) => {
                label = choose(zh, "Installer opened", "已打开更新程序");
                description = if zh {
                    format!("当前版本：{current}\n请在可见的安装窗口确认升级，取消不会退出托盘。")
                } else {
                    format!(
                        "Current: {current}\nConfirm the upgrade in the visible installer. Cancel keeps the tray running."
                    )
                };
            }
            UpdateView::InstallerClosed(current) => {
                label = choose(zh, "Installer closed", "更新程序已关闭");
                description = if zh {
                    format!("当前版本：{current}\n可重新检查更新。")
                } else {
                    format!("Current: {current}\nYou can check for updates again.")
                };
            }
        }
        unsafe {
            SetWindowTextW(state, wide(label).as_ptr());
            SetWindowTextW(detail, wide(&description).as_ptr());
            SetWindowTextW(
                help,
                wide(choose(
                    zh,
                    "Updates require local confirmation; pairing is retained.",
                    "升级需要本机确认，原配对将保留。",
                ))
                .as_ptr(),
            );
            SetWindowTextW(action, wide(button).as_ptr());
            ShowWindow(action, if button.is_empty() { 0 } else { SW_SHOWNORMAL });
        }
    }
    fn refresh_update_view() {
        UPDATE.with(|slot| {
            let state = slot.borrow();
            if state.visible {
                render_update_view(&state.view);
            }
        });
    }
    fn pair_panel_dismiss() {
        if update_visible() {
            UPDATE.with(|slot| slot.borrow_mut().visible = false);
            return;
        }
        CONTROLLER.with(|slot| {
            if let Some(controller) = slot.borrow_mut().as_mut() {
                controller.dismiss_pair_panel();
            }
        });
    }
    fn pair_panel_action() {
        if update_visible() {
            let allowed = CONTROLLER.with(|slot| {
                slot.borrow()
                    .as_ref()
                    .is_some_and(|c| c.can_pair_action(PairAction::Status))
            });
            if allowed {
                UPDATE.with(|slot| {
                    slot.borrow_mut()
                        .activate(if chinese() { "zh" } else { "en" })
                });
            }
            refresh_update_view();
            return;
        }
        let sharing = CONTROLLER.with(|slot| {
            if let Some(controller) = slot.borrow_mut().as_mut() {
                let sharing =
                    controller.share_prompt.is_some() || controller.share_revoke.is_some();
                controller.accept_or_cancel_pair();
                sharing
            } else {
                false
            }
        });
        if sharing {
            let view = CONTROLLER.with(|slot| slot.borrow().as_ref().map(Controller::view));
            if let Some(view) = view {
                update_pair_panel(&view);
            }
        }
    }
    unsafe extern "system" fn panel_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        match msg {
            WM_COMMAND if (wp & 0xffff) == SHARE_DECLINE => {
                let view = CONTROLLER.with(|slot| {
                    let mut c = slot.borrow_mut();
                    let c = c.as_mut()?;
                    c.decide_share(false);
                    Some(c.view())
                });
                if let Some(view) = view {
                    update_pair_panel(&view);
                }
                0
            }
            WM_COMMAND if (wp & 0xffff) == PAIR_ACTION => {
                pair_panel_action();
                0
            }
            WM_COMMAND if (wp & 0xffff) == IDOK as usize || (wp & 0xffff) == IDCANCEL as usize => {
                pair_panel_dismiss();
                unsafe {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_CLOSE => {
                pair_panel_dismiss();
                unsafe {
                    DestroyWindow(hwnd);
                }
                0
            }
            0x002b if draw_button(lp) => 1, // WM_DRAWITEM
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
        ensure!(
            registered != 0 || unsafe { GetLastError() } == 1410,
            "Could not register status panel."
        );
        let dpi = owner_dpi(owner);
        let share_layout = CONTROLLER.with(|slot| {
            slot.borrow().as_ref().is_some_and(|c| {
                c.share_prompt.is_some()
                    || c.share_notice.is_some()
                    || c.share_revoke.is_some()
                    || c.share_revoke_notice.is_some()
            })
        });
        let style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
        let mut bounds = RECT {
            left: 0,
            top: 0,
            right: scale(460, dpi),
            bottom: scale(if share_layout { 426 } else { 278 }, dpi),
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
        let mut panel = StatusPanel {
            hwnd,
            state: null_mut(),
            detail: null_mut(),
            close: null_mut(),
            action: null_mut(),
            decline: null_mut(),
            help: null_mut(),
            heading_font: panel_font(dpi, 23, 600),
            body_font: panel_font(dpi, 16, 400),
            zh,
            hover: null_mut(),
            custom_buttons: !high_contrast(),
            share_layout,
            dark_brush: if dark_apps() {
                unsafe { CreateSolidBrush(0x00202020) }
            } else {
                null_mut()
            },
        };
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
                (24, 137, 412, if share_layout { 200 } else { 62 }),
                dpi,
                panel.body_font,
            )?;
            panel.help = child_control(
                hwnd,
                "STATIC",
                choose(
                    zh,
                    "Close this panel to keep AI Commander running.",
                    "关闭此窗口不会退出 AI Commander。",
                ),
                0,
                105,
                (
                    24,
                    if share_layout { 342 } else { 204 },
                    412,
                    if share_layout { 36 } else { 28 },
                ),
                dpi,
                panel.body_font,
            )?;
            panel.action = child_control(
                hwnd,
                "BUTTON",
                "",
                button_style(panel.custom_buttons, false) | WS_TABSTOP,
                PAIR_ACTION,
                (150, if share_layout { 384 } else { 236 }, 173, 30),
                dpi,
                panel.body_font,
            )?;
            unsafe {
                ShowWindow(panel.action, 0);
            }
            if share_layout {
                panel.decline = child_control(
                    hwnd,
                    "BUTTON",
                    choose(zh, "Decline", "拒绝"),
                    button_style(panel.custom_buttons, false) | WS_TABSTOP,
                    SHARE_DECLINE,
                    (24, 384, 114, 30),
                    dpi,
                    panel.body_font,
                )?;
            }
            panel.close = child_control(
                hwnd,
                "BUTTON",
                choose(zh, "Close", "关闭"),
                button_style(panel.custom_buttons, true) | WS_TABSTOP,
                IDOK as usize,
                (335, if share_layout { 384 } else { 236 }, 101, 30),
                dpi,
                panel.body_font,
            )?;
            Ok(())
        })();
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
        Ok(hwnd)
    }
    fn show_panel(owner: HWND, status: u8) -> Result<HWND> {
        let share_layout = CONTROLLER.with(|slot| {
            slot.borrow()
                .as_ref()
                .is_some_and(|c| c.share_prompt.is_some() || c.share_revoke.is_some())
        });
        let different = PANEL.with(|slot| {
            slot.borrow()
                .as_ref()
                .is_some_and(|p| p.share_layout != share_layout)
        });
        if different {
            close_panel();
        }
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
    fn show_update(hwnd: HWND) {
        let current = CONTROLLER.with(|slot| {
            slot.borrow()
                .as_ref()
                .filter(|c| c.can_pair_action(PairAction::Status))
                .map(|c| {
                    (
                        c.launch.os_user_grant.relay_origin().to_owned(),
                        c.launch.allow_remote_https,
                        c.status.load(Ordering::Acquire),
                    )
                })
        });
        let Some((relay, consent, status)) = current else {
            show_status(hwnd);
            return;
        };
        UPDATE.with(|slot| slot.borrow_mut().begin(&relay, consent));
        if show_panel(hwnd, status).is_ok() {
            refresh_update_view();
        } else {
            UPDATE.with(|slot| slot.borrow_mut().visible = false);
        }
    }
    fn show_status(hwnd: HWND) {
        UPDATE.with(|slot| slot.borrow_mut().visible = false);
        let status = CONTROLLER.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|c| c.status.load(Ordering::Acquire))
        });
        // A panel creation failure must not interrupt the owned native agent,
        // and must not create a stack of modal fallback dialogs.
        if show_panel(hwnd, status.unwrap_or(FAILED)).is_err() {
            eprintln!("AIC_TRAY_PANEL_CREATION_REFUSED");
        } else {
            let view = CONTROLLER.with(|slot| slot.borrow().as_ref().map(Controller::view));
            update_panel(status.unwrap_or(FAILED));
            if let Some(view) = view {
                update_pair_panel(&view);
            }
        }
    }
    fn ask_pair(hwnd: HWND, action: PairAction) {
        if UPDATE.with(|slot| slot.borrow().installer_open()) {
            show_update(hwnd);
            return;
        }
        CONTROLLER.with(|slot| {
            if let Some(c) = slot.borrow_mut().as_mut() {
                c.ask_pair_action(action);
            }
        });
        show_status(hwnd);
    }
    fn begin_idle_exit(hwnd: HWND) {
        let finished = CONTROLLER.with(|slot| {
            let mut slot = slot.borrow_mut();
            if let Some(c) = slot.as_mut() {
                c.request_idle_exit();
                c.exiting && c.idle()
            } else {
                true
            }
        });
        if finished {
            unsafe {
                DestroyWindow(hwnd);
            }
        } else {
            show_status(hwnd);
        }
    }
    fn begin_exit(hwnd: HWND) {
        let finished = CONTROLLER.with(|slot| {
            let mut slot = slot.borrow_mut();
            if let Some(c) = slot.as_mut() {
                c.request_exit();
                c.idle()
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
        pair: PairState,
        busy: bool,
    ) -> Result<(windows_sys::Win32::UI::WindowsAndMessaging::HMENU, HBITMAP)> {
        unsafe {
            let menu = CreatePopupMenu();
            ensure!(!menu.is_null(), "Could not create tray menu.");
            let status = wide(choose(zh, "Status", "查看状态"));
            let exit = wide(choose(zh, "Exit", "退出"));
            let force_exit = wide(choose(
                zh,
                "Force exit (interrupt tasks)",
                "强制退出（中断任务）",
            ));
            // Preserve the original native icon column and padding. Shorter
            // labels reduce the width naturally without changing left spacing.
            let update = wide(choose(zh, "Check for updates", "检查更新"));
            let (pair_id, label) = match pair {
                PairState::Paired => (UNPAIR, choose(zh, "Unpair device", "解除配对")),
                PairState::Revoked | PairState::Unpaired => {
                    (REPAIR, choose(zh, "Re-pair device", "重新配对"))
                }
                PairState::Unknown => (
                    CHECK_PAIR,
                    choose(zh, "Check pairing status", "检查配对状态"),
                ),
            };
            let pair_label = wide(label);
            let disabled = if busy { 0x0001 } else { 0 }; // MF_GRAYED
            if AppendMenuW(menu, MF_STRING, STATUS, status.as_ptr()) == 0
                || AppendMenuW(menu, MF_STRING | disabled, pair_id, pair_label.as_ptr()) == 0
                || AppendMenuW(menu, MF_STRING | disabled, CHECK_UPDATE, update.as_ptr()) == 0
                || AppendMenuW(menu, MF_SEPARATOR, 0, null()) == 0
                || AppendMenuW(menu, MF_STRING, EXIT, exit.as_ptr()) == 0
                || AppendMenuW(menu, MF_STRING, FORCE_EXIT, force_exit.as_ptr()) == 0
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
        let (pair, busy) = CONTROLLER.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|c| (c.pair, !c.can_pair_action(PairAction::Status)))
                .unwrap_or((PairState::Unknown, true))
        });
        let share =
            CONTROLLER.with(|slot| slot.borrow().as_ref().and_then(Controller::pending_share));
        let revocable = CONTROLLER.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(Controller::withdrawable_shares)
                .unwrap_or_default()
        });
        let result = create_tray_menu(chinese(), pair, busy);
        match result {
            Ok((menu, bitmap)) => unsafe {
                if share.is_some() {
                    let label = wide(choose(chinese(), "Review sharing request", "查看共享申请"));
                    let _ = InsertMenuW(
                        menu,
                        2,
                        MF_BYPOSITION | MF_STRING,
                        SHARE_DEVICE,
                        label.as_ptr(),
                    );
                }
                if !revocable.is_empty() {
                    let submenu = CreatePopupMenu();
                    if !submenu.is_null() {
                        let mut added = 0;
                        for (index, receipt) in revocable.iter().enumerate() {
                            if SHARE_REVOKE_BASE + index > u16::MAX as usize {
                                break;
                            }
                            let label = wide(&format!(
                                "{} ({})",
                                shared_space_prompt::display_space_label(receipt.space_name())
                                    .replace('&', "&&"),
                                receipt.consent().space_id
                            ));
                            if AppendMenuW(
                                submenu,
                                MF_STRING,
                                SHARE_REVOKE_BASE + index,
                                label.as_ptr(),
                            ) != 0
                            {
                                added += 1;
                            }
                        }
                        let label = wide(choose(chinese(), "Revoke sharing", "撤销共享"));
                        if added == 0
                            || InsertMenuW(
                                menu,
                                2,
                                MF_BYPOSITION | MF_POPUP,
                                submenu as usize,
                                label.as_ptr(),
                            ) == 0
                        {
                            DestroyMenu(submenu);
                        }
                    }
                }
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
                    EXIT => begin_idle_exit(hwnd),
                    FORCE_EXIT => begin_exit(hwnd),
                    UNPAIR => ask_pair(hwnd, PairAction::Logout),
                    REPAIR => ask_pair(hwnd, PairAction::Repair),
                    CHECK_PAIR => ask_pair(hwnd, PairAction::Status),
                    CHECK_UPDATE => show_update(hwnd),
                    SHARE_DEVICE => {
                        CONTROLLER.with(|slot| {
                            if let Some(c) = slot.borrow_mut().as_mut() {
                                c.share_notice = None;
                                c.share_revoke_notice = None;
                                c.share_prompt = c.pending_share();
                            }
                        });
                        show_status(hwnd);
                    }
                    id if id >= SHARE_REVOKE_BASE => {
                        if let Some(receipt) = revocable.get(id - SHARE_REVOKE_BASE) {
                            CONTROLLER.with(|slot| {
                                if let Some(c) = slot.borrow_mut().as_mut() {
                                    c.share_notice = None;
                                    c.share_revoke_notice = None;
                                    if c.withdrawable_shares().iter().any(|r| r == receipt) {
                                        c.share_revoke = Some(receipt.clone());
                                    }
                                }
                            });
                            show_status(hwnd);
                        }
                    }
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
                    EXIT => begin_idle_exit(hwnd),
                    FORCE_EXIT => begin_exit(hwnd),
                    UNPAIR => ask_pair(hwnd, PairAction::Logout),
                    REPAIR => ask_pair(hwnd, PairAction::Repair),
                    CHECK_PAIR => ask_pair(hwnd, PairAction::Status),
                    CHECK_UPDATE => show_update(hwnd),
                    _ => {}
                }
                0
            }
            WM_TIMER => {
                let (changed, destroy, status, view, focus) = CONTROLLER.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    let Some(c) = slot.as_mut() else {
                        return (false, false, FAILED, None, false);
                    };
                    let previous_notice = c.idle_notice;
                    c.tick();
                    let notice_changed = c.idle_notice != previous_notice;
                    let status = c.status.load(Ordering::Acquire);
                    let changed = c.shown != status;
                    c.shown = status;
                    if changed {
                        record_status(&c.prefix, 19, status);
                    }
                    let view = c.view();
                    let pair_changed = c.shown_pair != view;
                    c.shown_pair = view.clone();
                    let focus =
                        !c.exiting && unsafe { WaitForSingleObject(c.instance.show, 0) } == 0;
                    (
                        changed,
                        c.exiting && c.idle(),
                        status,
                        (changed || pair_changed || notice_changed).then_some(view),
                        focus,
                    )
                });
                let update_changed = UPDATE.with(|slot| slot.borrow_mut().poll());
                if update_visible() {
                    if update_changed {
                        refresh_update_view();
                    }
                } else if let Some(view) = view {
                    update_panel(status);
                    update_pair_panel(&view);
                }
                if focus {
                    show_status(hwnd);
                }
                update_button_hover();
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
        let Some((prefix, launch, instance_guard, paired)) = verify_prefix(&input)? else {
            return Ok(());
        };
        let preferred = match prefix.read_installer_locale() {
            Ok(Some("zh")) => Some(true),
            Ok(Some("en")) => Some(false),
            Ok(_) => None,
            Err(_) => {
                eprintln!("AIC_TRAY_LOCALE_PREF_REFUSED");
                None
            }
        };
        PREFERRED_ZH.with(|locale| locale.set(preferred));
        let prefix = Rc::new(prefix);
        if take_stop_request(&instance_guard) {
            record_status(&prefix, 14, STOPPED);
            return Ok(());
        }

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
                if take_stop_request(&instance_guard) {
                    record_status(&prefix, 16, STOPPED);
                    unsafe {
                        DestroyWindow(hwnd);
                    }
                    return Ok(());
                }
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
        if take_stop_request(&instance_guard) {
            record_status(&prefix, 17, STOPPED);
            unsafe {
                DestroyWindow(hwnd);
            }
            return Ok(());
        }
        let controller =
            match Controller::launch(&prefix, launch, instance_guard, paired, taskbar_created) {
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
                if !panel_keyboard(&msg)
                    && !panel_hwnd().is_some_and(|panel| IsDialogMessageW(panel, &msg) != 0)
                {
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
                for zh in [false, true] {
                    let first = create_panel(owner, CONNECTING, zh).unwrap();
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
                    update_pair_panel(&PairView::Confirm(PairAction::Logout));
                    let label =
                        PANEL.with(|slot| window_text(slot.borrow().as_ref().unwrap().action));
                    assert_eq!(label, choose(zh, "Unpair", "解除配对"));
                    update_pair_panel(&PairView::Code("F0123456789B".into()));
                    assert_eq!(panel_hwnd(), Some(first));
                    let code =
                        PANEL.with(|slot| window_text(slot.borrow().as_ref().unwrap().state));
                    assert_eq!(code, "F0123456789B");
                    update_pair_panel(&PairView::Cancelling);
                    assert_eq!(panel_hwnd(), Some(first));
                    UPDATE.with(|slot| {
                        let mut u = slot.borrow_mut();
                        u.visible = true;
                        u.view = UpdateView::Available {
                            current: "v0.3.0".into(),
                            release: crate::agent_tray_update::PublishedRelease {
                                version: "v0.3.1".into(),
                                installer_sha256: "a".repeat(64),
                            },
                        };
                    });
                    refresh_update_view();
                    assert_eq!(show_panel(owner, READY).unwrap(), first);
                    refresh_update_view();
                    assert_eq!(panel_hwnd(), Some(first));
                    let (label, action) = PANEL.with(|slot| {
                        let slot = slot.borrow();
                        let p = slot.as_ref().unwrap();
                        (window_text(p.state), window_text(p.action))
                    });
                    assert_eq!(label, choose(zh, "New version available", "发现新版本"));
                    assert_eq!(action, choose(zh, "Update now", "立即更新"));
                    render_update_view(&UpdateView::Latest("v0.3.0".into()));
                    render_update_view(&UpdateView::Failed("v0.3.0".into()));
                    assert_eq!(panel_hwnd(), Some(first));
                    println!(
                        "PASS native single-window localized current/latest/update/error views without another popup"
                    );
                    SendMessageW(first, WM_CLOSE, 0, 0);
                    assert!(!update_visible());
                    assert_eq!(IsWindow(first), 0);
                    assert!(panel_hwnd().is_none());
                    assert_eq!(IsWindow(owner), 1);
                    let reopened = create_panel(owner, READY, zh).unwrap();
                    assert_eq!(IsWindow(reopened), 1);
                    SendMessageW(reopened, WM_COMMAND, IDCANCEL as WPARAM, 0);
                    assert_eq!(IsWindow(reopened), 0);
                    assert!(panel_hwnd().is_none());
                    assert_eq!(IsWindow(owner), 1);
                    let (menu, bitmap) = create_tray_menu(zh, PairState::Paired, false).unwrap();
                    assert_eq!(GetMenuItemCount(menu), 6);
                    assert_eq!(GetMenuState(menu, STATUS as u32, 0) & 1, 0);
                    let mut item: MENUITEMINFOW = std::mem::zeroed();
                    item.cbSize = std::mem::size_of::<MENUITEMINFOW>() as u32;
                    item.fMask = MIIM_BITMAP;
                    assert_ne!(GetMenuItemInfoW(menu, STATUS as u32, 0, &mut item), 0);
                    assert_eq!(item.hbmpItem, bitmap);
                    assert_ne!(GetMenuItemInfoW(menu, UNPAIR as u32, 0, &mut item), 0);
                    assert!(item.hbmpItem.is_null());
                    for (position, expected) in [
                        (0, choose(zh, "Status", "查看状态")),
                        (1, choose(zh, "Unpair device", "解除配对")),
                        (2, choose(zh, "Check for updates", "检查更新")),
                        (4, choose(zh, "Exit", "退出")),
                        (
                            5,
                            choose(zh, "Force exit (interrupt tasks)", "强制退出（中断任务）"),
                        ),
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
                    assert_ne!(GetMenuState(menu, 3, MF_BYPOSITION) & MF_SEPARATOR, 0);
                    DestroyMenu(menu);
                    if !bitmap.is_null() {
                        DeleteObject(bitmap as _);
                    }
                }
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
                    let (menu, bitmap) =
                        create_tray_menu(i % 2 == 0, PairState::Unknown, false).unwrap();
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
        fn actual_same_account_duplicate_notification_is_single_and_repeatable() {
            let subject = current_os_user_subject().unwrap();
            let sid = subject.as_str().strip_prefix("sid:").unwrap();
            if let Ok(identity) = std::env::var("AIC_TRAY_TEST_DUPLICATE_ID") {
                assert!(identity.starts_with("synthetic-tray-"));
                assert!(matches!(
                    reserve_instance(sid, &identity).unwrap(),
                    InstanceState::Duplicate
                ));
                return;
            }
            let identity = format!("synthetic-tray-{}", uuid::Uuid::new_v4());
            let InstanceState::Primary(instance) = reserve_instance(sid, &identity).unwrap() else {
                panic!("fresh synthetic notification must be primary");
            };
            for _ in 0..8 {
                assert!(matches!(
                    reserve_instance(sid, &identity).unwrap(),
                    InstanceState::Duplicate
                ));
                assert_eq!(unsafe { WaitForSingleObject(instance.show, 0) }, 0);
                assert_eq!(unsafe { WaitForSingleObject(instance.show, 0) }, 258); // WAIT_TIMEOUT, auto reset
            }
            // Exercise the exact same named-object path in independent
            // native processes under the ordinary fixture account.
            for _ in 0..3 {
                let mut child = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "gui::tests::actual_same_account_duplicate_notification_is_single_and_repeatable"])
                    .env("AIC_TRAY_TEST_DUPLICATE_ID", &identity)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn().unwrap();
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    if let Some(code) = child.try_wait().unwrap() {
                        assert!(code.success());
                        break;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "duplicate native test process did not exit"
                    );
                    thread::sleep(Duration::from_millis(20));
                }
                assert_eq!(unsafe { WaitForSingleObject(instance.show, 0) }, 0);
            }
            drop(instance);
            assert!(matches!(
                reserve_instance(sid, &identity).unwrap(),
                InstanceState::Primary(_)
            ));
        }
        #[test]
        fn actual_owner_bound_graceful_stop_event_refuses_wrong_identity_and_acl() {
            let subject = current_os_user_subject().unwrap();
            let sid = subject.as_str().strip_prefix("sid:").unwrap();
            let identity = format!("synthetic-tray-stop-{}", uuid::Uuid::new_v4());
            let InstanceState::Primary(instance) = reserve_instance(sid, &identity).unwrap() else {
                panic!("fresh graceful stop fixture must be primary");
            };
            assert!(!take_stop_request(&instance));
            assert!(request_named_stop(sid, &format!("{identity}-wrong")).is_err());
            // A different claimed owner must not be accepted, even when
            // the current ordinary account can open the object handle.
            assert!(request_named_stop("S-1-5-18", &identity).is_err());
            assert!(!take_stop_request(&instance));
            request_named_stop(sid, &identity).unwrap();
            assert!(take_stop_request(&instance));
            assert!(!take_stop_request(&instance));
            let hostile_identity = format!("synthetic-tray-stop-{}", uuid::Uuid::new_v4());
            let name = stop_event_name(&hostile_identity);
            let sddl = wide(&format!("O:{sid}D:P(A;;GA;;;{sid})(A;;GR;;;WD)"));
            let mut descriptor = LocalMemory(null_mut());
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        1,
                        &mut descriptor.0,
                        null_mut(),
                    )
                },
                0
            );
            let sa = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                    as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: 0,
            };
            let hostile = NamedHandle(unsafe { CreateEventW(&sa, 0, 0, name.as_ptr()) });
            assert!(!hostile.0.is_null());
            assert!(request_named_stop(sid, &hostile_identity).is_err());
            assert_eq!(unsafe { WaitForSingleObject(hostile.0, 0) }, 258);
            assert!(reserve_instance(sid, &hostile_identity).is_err());
            assert!(!take_stop_request(&instance));
            println!(
                "PASS actual owner-bound named stop event; wrong identity, owner and overbroad DACL refused"
            );
        }

        #[test]
        fn native_pairing_results_require_exact_marker_success_and_complete_output() {
            let mut out = PairOutput::default();
            out.line(b"runtime authorization revoked");
            out.done = true;
            assert_eq!(out.verified(PairAction::Status, true), None);
            out.line(b"Verified OS-user pairing status: revoked.");
            assert_eq!(out.verified(PairAction::Status, false), None);
            assert_eq!(
                out.verified(PairAction::Status, true),
                Some(PairState::Revoked)
            );
            assert_eq!(out.verified(PairAction::Repair, true), None);
            let mut repair = PairOutput::default();
            repair.line(b"Pairing code: F0123456789B");
            repair.line(b"Verified OS-user pairing repaired. Existing local consent retained; native runtime remains stopped.");
            assert_eq!(repair.verified(PairAction::Repair, true), None);
            repair.done = true;
            assert_eq!(repair.verified(PairAction::Repair, false), None); // cancellation or other failure
            assert_eq!(
                repair.verified(PairAction::Repair, true),
                Some(PairState::Paired)
            );
            repair.line(b"Pairing code: not-a-code");
            assert_eq!(repair.verified(PairAction::Repair, true), None);
            let mut logout = PairOutput::default();
            logout.line(b"Verified OS-user device revocation and local unpair. Existing local consent retained.");
            logout.done = true;
            assert_eq!(
                logout.verified(PairAction::Logout, true),
                Some(PairState::Unpaired)
            );
            logout.line(b"Verified OS-user device revocation and local unpair. Existing local consent retained.");
            assert_eq!(logout.verified(PairAction::Logout, true), None); // duplicate marker
        }
        #[test]
        fn button_focus_changes_only_the_fill_and_never_draws_a_border() {
            use windows_sys::Win32::Graphics::Gdi::GetPixel;
            let normal = button_fill_color(0, false);
            let focused = button_fill_color(0x0010, false);
            assert_ne!(normal, focused);
            assert_eq!(normal, button_fill_color(0x0010 | 0x0200, false));
            assert_eq!(button_fill_color(1, false), button_fill_color(0x0011, true));
            unsafe {
                let dc = CreateCompatibleDC(null_mut());
                assert!(!dc.is_null());
                let mut info: BITMAPINFO = std::mem::zeroed();
                info.bmiHeader.biSize = std::mem::size_of_val(&info.bmiHeader) as u32;
                info.bmiHeader.biWidth = 100;
                info.bmiHeader.biHeight = -30;
                info.bmiHeader.biPlanes = 1;
                info.bmiHeader.biBitCount = 32;
                info.bmiHeader.biCompression = BI_RGB;
                let mut bits = null_mut();
                let bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
                assert!(!bitmap.is_null() && !bits.is_null());
                let old = SelectObject(dc, bitmap as _);
                let background = CreateSolidBrush(0x00ffffff);
                assert!(!background.is_null());
                let bounds = RECT {
                    left: 0,
                    top: 0,
                    right: 100,
                    bottom: 30,
                };
                for state in [0, 0x0010, 0x0010 | 0x0200, 1] {
                    let fill = button_fill_color(state, false);
                    assert!(paint_button_surface(dc, &bounds, background, fill));
                    assert_eq!(GetPixel(dc, 50, 15), fill);
                    // Inspect the actual native GDI surface: every pixel must
                    // be background or fill, with no extra dark focus border.
                    for y in 0..30 {
                        for x in 0..100 {
                            let pixel = GetPixel(dc, x, y);
                            assert!(pixel == fill || pixel == 0x00ffffff);
                        }
                    }
                }
                SelectObject(dc, old);
                DeleteObject(background as _);
                DeleteObject(bitmap as _);
                DeleteDC(dc);
            }
        }

        #[test]
        fn dynamic_native_menu_actions_are_typed_and_busy_is_disabled() {
            for zh in [false, true] {
                for (pair, id) in [
                    (PairState::Unknown, CHECK_PAIR),
                    (PairState::Paired, UNPAIR),
                    (PairState::Revoked, REPAIR),
                    (PairState::Unpaired, REPAIR),
                ] {
                    for busy in [false, true] {
                        let (menu, bitmap) = create_tray_menu(zh, pair, busy).unwrap();
                        let state = unsafe { GetMenuState(menu, id as u32, 0) };
                        assert_ne!(state, u32::MAX);
                        assert_eq!(state & 1 != 0, busy);
                        unsafe {
                            DestroyMenu(menu);
                            if !bitmap.is_null() {
                                DeleteObject(bitmap as _);
                            }
                        }
                    }
                }
            }
        }
        #[test]
        #[ignore = "requires disposable ordinary-account native pairing fixture"]
        fn actual_controller_native_pairing_lifecycle() {
            // This is actual GUI-controller code and actual verified installed
            // agent.exe. The hosted runner has no Explorer notification shell;
            // only that shell registration is outside this proof.
            let prefix_path = PathBuf::from(std::env::var_os("AIC_TRAY_PAIR_CTRL_PREFIX").unwrap());
            let mock = PathBuf::from(std::env::var_os("AIC_TRAY_PAIR_CTRL_MOCK").unwrap());
            assert_eq!(
                std::env::var("AIC_TRAY_PAIR_CTRL_FIXTURE").as_deref(),
                Ok("disposable-ci")
            );
            let lab = prefix_path.parent().and_then(Path::parent).unwrap();
            let leaf = lab.file_name().unwrap().to_str().unwrap();
            let nonce = leaf.strip_prefix("aic-tray-repair-").unwrap();
            assert_eq!(nonce.len(), 32);
            assert!(nonce.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(prefix_path, lab.join("WorkingDirectory").join("good"));
            assert_eq!(mock, lab.join("mock"));
            require_unprivileged("ordinary fixture required").unwrap();
            let mut prefix = WindowsInstallPrefix::open_existing(&prefix_path).unwrap();
            let launch: Launch =
                serde_json::from_slice(prefix.launch_record().unwrap().bytes()).unwrap();
            let origin = reqwest::Url::parse(&launch.relay)
                .unwrap()
                .origin()
                .ascii_serialization();
            assert!(origin.starts_with("http://127.0.0.1:"));
            launch
                .os_user_grant
                .validate_launch(
                    launch.version,
                    &current_os_user_subject().unwrap(),
                    &launch.root,
                    &origin,
                    LegacyScope {
                        allow_write: launch.allow_write,
                        commands: launch.commands.len(),
                        review_commands: launch.review_commands.len(),
                        additional_roots: launch.additional_roots.len(),
                    },
                )
                .unwrap();
            prefix
                .bind_dormant_anchor(&launch.root, &origin, &launch.os_user_grant)
                .unwrap();
            if std::env::var("AIC_TRAY_GRACEFUL_STOP_FIXTURE").as_deref() == Ok("disposable-ci") {
                assert_eq!(prefix.read_installer_locale().unwrap(), Some("en"));
                PREFERRED_ZH.with(|locale| locale.set(Some(false)));
                assert!(!chinese());
                PREFERRED_ZH.with(|locale| locale.set(Some(true)));
                assert!(chinese());
                PREFERRED_ZH.with(|locale| locale.set(None));
                println!(
                    "PASS exact installed language preference independent of system UI culture"
                );
            }
            let prefix = Rc::new(prefix);
            // Real ordinary-account Win32 pipe semantics: a live empty
            // PIPE_NOWAIT endpoint must NOT be mistaken for owner EOF.
            {
                let (mut probe, peer) =
                    tray_idle_control::connected_pair(prefix.owner_sid()).unwrap();
                let start = Instant::now();
                assert!(
                    tray_idle_control::read_frame(&mut probe, || start.elapsed()
                        >= Duration::from_millis(125))
                    .unwrap()
                    .is_none()
                );
                assert!(
                    start.elapsed() >= Duration::from_millis(125),
                    "empty live pipe was falsely reported EOF"
                );
                drop(peer);
                let start = Instant::now();
                assert!(
                    tray_idle_control::read_frame(&mut probe, || start.elapsed()
                        >= Duration::from_secs(2))
                    .unwrap()
                    .is_none()
                );
                assert!(
                    start.elapsed() < Duration::from_secs(2),
                    "closed exact peer not recognized"
                );
                println!(
                    "PASS native ordinary-account idle pipe distinguishes empty live channel from disconnected peer"
                );
            }
            let paired = prefix.dormant_pair_record().unwrap();
            let before = paired.bytes().to_vec();
            let before_time = std::fs::metadata(prefix_path.join("os-user-pair.json"))
                .unwrap()
                .modified()
                .unwrap();
            drop(paired);
            let first: serde_json::Value = serde_json::from_slice(&before).unwrap();
            let first_id = first["device_id"].as_str().unwrap().to_owned();
            let ready: serde_json::Value =
                serde_json::from_slice(&std::fs::read(mock.join("ready.json")).unwrap()).unwrap();
            assert_eq!(first_id, ready["first_id"].as_str().unwrap());
            let InstanceState::Primary(guard) = one_instance(&prefix).unwrap() else {
                panic!("fresh GUI fixture instance");
            };
            let controller = Controller::launch(&prefix, launch.clone(), guard, true, 0).unwrap();
            CONTROLLER.with(|slot| *slot.borrow_mut() = Some(controller));
            unsafe extern "system" fn dummy(
                hwnd: HWND,
                msg: u32,
                wp: WPARAM,
                lp: LPARAM,
            ) -> LRESULT {
                unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
            }
            let instance = unsafe { GetModuleHandleW(null()) };
            let name = wide("AICommanderPairControllerTestOwner");
            let mut wc: WNDCLASSW = unsafe { std::mem::zeroed() };
            wc.hInstance = instance;
            wc.lpfnWndProc = Some(dummy);
            wc.lpszClassName = name.as_ptr();
            assert_ne!(unsafe { RegisterClassW(&wc) }, 0);
            let owner = unsafe {
                CreateWindowExW(
                    0,
                    name.as_ptr(),
                    wide("Synthetic pairing controller").as_ptr(),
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
            assert!(!owner.is_null());
            let drive = |label: &str, predicate: &dyn Fn(&Controller) -> bool| {
                let deadline = Instant::now() + Duration::from_secs(20);
                loop {
                    let (status, view, finished) = CONTROLLER.with(|slot| {
                        let mut slot = slot.borrow_mut();
                        let c = slot.as_mut().unwrap();
                        c.tick();
                        let status = c.status.load(Ordering::Acquire);
                        c.shown = status;
                        (status, c.view(), predicate(c))
                    });
                    update_panel(status);
                    update_pair_panel(&view);
                    if finished {
                        break;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "controller fixture deadline: {label}"
                    );
                    thread::sleep(Duration::from_millis(30));
                }
                println!("PASS {label}");
            };
            let stats = || -> serde_json::Value {
                for _ in 0..50 {
                    if let Ok(raw) = std::fs::read(mock.join("stats.json")) {
                        if let Ok(value) = serde_json::from_slice(&raw) {
                            return value;
                        }
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                panic!("synthetic statistics unavailable");
            };
            let click_action = || {
                let panel = panel_hwnd().unwrap();
                unsafe {
                    SendMessageW(panel, WM_COMMAND, PAIR_ACTION as WPARAM, 0);
                }
            };
            let check_preserved = || {
                assert_eq!(
                    prefix.dormant_pair_record().unwrap().bytes(),
                    before.as_slice()
                );
                assert_eq!(
                    std::fs::metadata(prefix_path.join("os-user-pair.json"))
                        .unwrap()
                        .modified()
                        .unwrap(),
                    before_time
                );
            };
            drive("actual tray starts exact paired native runtime", &|c| {
                c.pair == PairState::Paired
                    && c.status.load(Ordering::Acquire) == READY
                    && mock.join("old-active.marker").is_file()
            });
            if std::env::var("AIC_TRAY_GRACEFUL_STOP_FIXTURE").as_deref() == Ok("disposable-ci") {
                let tray = prefix_path.join("agent-tray.exe");
                let digest = format!("{:x}", Sha256::digest(std::fs::read(&tray).unwrap()));
                let invoke = |candidate: &Path, expected: &str| {
                    let mut p = Command::new(&tray)
                        .args(["--request-stop", "--prefix"])
                        .arg(candidate)
                        .args(["--sha256", expected])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .creation_flags(CREATE_NO_WINDOW)
                        .spawn()
                        .unwrap();
                    let until = Instant::now() + Duration::from_secs(5);
                    loop {
                        if let Some(status) = p.try_wait().unwrap() {
                            break status.code();
                        }
                        assert!(Instant::now() < until, "exact request helper timeout");
                        thread::sleep(Duration::from_millis(20));
                    }
                };
                assert_eq!(invoke(&prefix_path, &"0".repeat(64)), Some(125));
                assert_eq!(invoke(&lab.join("unexpected-prefix"), &digest), Some(125));
                assert!(CONTROLLER.with(|slot| !slot.borrow().as_ref().unwrap().exiting));
                check_preserved();
                let pid: u32 = std::fs::read_to_string(mock.join("owned-process.pid"))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                let process = NamedHandle(unsafe {
                    windows_sys::Win32::System::Threading::OpenProcess(0x0010_0000, 0, pid)
                });
                assert!(!process.0.is_null());
                assert_eq!(unsafe { WaitForSingleObject(process.0, 0) }, 258);
                let child_id = CONTROLLER
                    .with(|slot| slot.borrow().as_ref().unwrap().child.as_ref().unwrap().id());
                CONTROLLER.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    let c = slot.as_mut().unwrap();
                    c.request_idle_exit();
                    assert!(c.stop.as_ref().unwrap().pending.is_some());
                });
                drive(
                    "native idle-only stop returns Busy while real owned process is alive",
                    &|c| {
                        c.idle_notice == Some(IdleNotice::Busy)
                            && !c.exiting
                            && c.child.as_ref().is_some_and(|child| child.id() == child_id)
                    },
                );
                assert_eq!(unsafe { WaitForSingleObject(process.0, 0) }, 258);
                check_preserved();
                CONTROLLER.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    let c = slot.as_mut().unwrap();
                    let channel = c.stop.as_mut().unwrap();
                    channel.sequence += 1;
                    let expired = IdleRequest {
                        sequence: channel.sequence,
                        deadline: 1,
                    };
                    let bytes = expired.bytes();
                    assert_eq!(channel.writer.write(&bytes).unwrap(), bytes.len());
                    channel.pending = Some(expired);
                    // Retain the fixture outstanding request until the
                    // actual native exact reply is observed below. Directly
                    // poll the private reply rather than GUI timeout.
                });
                let until = Instant::now() + Duration::from_secs(3);
                loop {
                    let response = CONTROLLER.with(|slot| {
                        let slot = slot.borrow();
                        let c = slot.as_ref().unwrap();
                        let ctl = c.stop.as_ref().unwrap();
                        let response = *ctl.reply.lock().unwrap();
                        response
                    });
                    if let Some((request, IdleOutcome::Expired)) = response {
                        let expected = CONTROLLER.with(|slot| {
                            slot.borrow()
                                .as_ref()
                                .unwrap()
                                .stop
                                .as_ref()
                                .unwrap()
                                .pending
                        });
                        assert_eq!(Some(request), expected);
                        break;
                    }
                    assert!(
                        Instant::now() < until,
                        "missing exact native expired response"
                    );
                    thread::sleep(Duration::from_millis(20));
                }
                drive(
                    "expired native idle request never stops the same active child",
                    &|c| {
                        !c.exiting
                            && c.idle_notice == Some(IdleNotice::Unconfirmed)
                            && c.child.as_ref().is_some_and(|child| child.id() == child_id)
                    },
                );
                assert_eq!(unsafe { WaitForSingleObject(process.0, 0) }, 258);
                check_preserved();
                assert_eq!(invoke(&prefix_path, &digest), Some(0));
                drive(
                    "exact installed owner-bound stop helper gracefully stops actual native runtime",
                    &|c| c.exiting && c.idle(),
                );
                assert_eq!(unsafe { WaitForSingleObject(process.0, 5000) }, 0);
                check_preserved();
                assert_eq!(invoke(&prefix_path, &digest), Some(0)); // endpoint still held until controller exits
                CONTROLLER.with(|slot| *slot.borrow_mut() = None);
                assert_eq!(invoke(&prefix_path, &digest), Some(125));
                close_panel();
                unsafe {
                    DestroyWindow(owner);
                }
                println!(
                    "PASS native owned process stopped, exact pair receipt unchanged and absent endpoint refused"
                );
                let InstanceState::Primary(idle_guard) = one_instance(&prefix).unwrap() else {
                    panic!("fresh idle fixture controller")
                };
                let idle_controller =
                    Controller::launch(&prefix, launch.clone(), idle_guard, true, 0).unwrap();
                CONTROLLER.with(|slot| *slot.borrow_mut() = Some(idle_controller));
                drive(
                    "actual second paired native session ready with no active owned work",
                    &|c| {
                        c.status.load(Ordering::Acquire) == READY
                            && mock.join("idle-active.marker").is_file()
                            && c.control.is_none()
                    },
                );
                CONTROLLER.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    let c = slot.as_mut().unwrap();
                    c.request_idle_exit();
                    assert!(c.stop.as_ref().unwrap().pending.is_some());
                });
                drive(
                    "actual idle-only native Accepted shuts down exact child without force",
                    &|c| c.exiting && c.idle(),
                );
                check_preserved();
                CONTROLLER.with(|slot| *slot.borrow_mut() = None);
                // Exercise the actual native executable, not a fake marker
                // process. An inert PE overlay changes bytes without changing
                // the executable's code or native authorization contract.
                use ai_commander::auto_update::{self, ApplyResult, StagedPayload};
                let agent = prefix_path.join("agent.exe");
                let old_agent = std::fs::read(&agent).unwrap();
                let backup = prefix_path.join("agent.exe.bak");
                assert_eq!(
                    std::fs::read(&backup).unwrap(),
                    b"obsolete legacy backup fixture"
                );
                assert!(!auto_update::has_pending_update(&prefix_path));
                let old_tray = std::fs::read(&tray).unwrap();
                let old_launch = std::fs::read(prefix_path.join("launch.json")).unwrap();
                let mut next_agent = old_agent.clone();
                next_agent.extend_from_slice(b"AIC NATIVE UPDATE FIXTURE 1");
                let mut next_tray = old_tray.clone();
                next_tray.extend_from_slice(b"AIC NATIVE UPDATE TRAY FIXTURE 1");
                let next_hash = format!("{:x}", Sha256::digest(&next_agent));
                let old_hash = format!("{:x}", Sha256::digest(&old_agent));
                std::fs::write(mock.join("native-update-probe"), "probe").unwrap();
                auto_update::stage_update(
                    &prefix_path,
                    StagedPayload {
                        agent: &next_agent,
                        tray: Some(&next_tray),
                        boot_helper: None,
                        new_sha256: &next_hash,
                        new_version: "v0.3.3",
                        new_sequence: 3,
                        request_id: "native-real-probe",
                    },
                )
                .unwrap();
                assert_eq!(std::fs::read(&backup).unwrap(), old_agent);
                println!(
                    "PASS obsolete legacy backup replaced by the verified installed Windows image"
                );
                assert_eq!(
                    auto_update::apply_update_with_probe(
                        &prefix_path,
                        auto_update::run_readiness_probe
                    )
                    .unwrap(),
                    ApplyResult::Applied {
                        version: "v0.3.3".into(),
                        sequence: 3
                    }
                );
                let next_launch = String::from_utf8(old_launch.clone())
                    .unwrap()
                    .replace(&old_hash, &next_hash);
                assert_eq!(
                    prefix.launch_record().unwrap().bytes(),
                    next_launch.as_bytes()
                );
                assert_eq!(std::fs::read(&agent).unwrap(), next_agent);
                assert_eq!(std::fs::read(&tray).unwrap(), next_tray);
                assert_eq!(auto_update::read_sequence_floor(&prefix_path), Some(3));
                assert!(!auto_update::has_pending_update(&prefix_path));
                check_preserved();
                assert_eq!(
                    invoke(&prefix_path, &format!("{:x}", Sha256::digest(&next_tray))),
                    Some(125)
                );
                std::fs::remove_file(mock.join("native-update-probe")).unwrap();
                std::fs::write(mock.join("native-update-refuse"), "refuse").unwrap();
                let mut rejected_agent = next_agent.clone();
                rejected_agent.extend_from_slice(b"AIC NATIVE UPDATE FIXTURE 2");
                let rejected_hash = format!("{:x}", Sha256::digest(&rejected_agent));
                auto_update::stage_update(
                    &prefix_path,
                    StagedPayload {
                        agent: &rejected_agent,
                        tray: Some(&old_tray),
                        boot_helper: None,
                        new_sha256: &rejected_hash,
                        new_version: "v0.3.4",
                        new_sequence: 4,
                        request_id: "native-real-refusal",
                    },
                )
                .unwrap();
                assert!(matches!(
                    auto_update::apply_update_with_probe(
                        &prefix_path,
                        auto_update::run_readiness_probe
                    )
                    .unwrap(),
                    ApplyResult::RolledBack { .. }
                ));
                assert_eq!(
                    prefix.launch_record().unwrap().bytes(),
                    next_launch.as_bytes()
                );
                assert_eq!(std::fs::read(&agent).unwrap(), next_agent);
                assert_eq!(std::fs::read(&tray).unwrap(), next_tray);
                assert_eq!(auto_update::read_sequence_floor(&prefix_path), Some(3));
                assert!(!auto_update::has_pending_update(&prefix_path));
                check_preserved();
                println!(
                    "PASS actual Windows native update probe and refusal rollback preserved ACL, launch bytes, pairing and sequence floor"
                );
                return;
            }
            std::fs::write(mock.join("status-fault"), "403").unwrap();
            ask_pair(owner, PairAction::Status);
            drive(
                "ambiguous status never exposes re-pair or mutates active pairing",
                &|c| {
                    c.control.is_none()
                        && c.pair == PairState::Unknown
                        && !c.can_pair_action(PairAction::Repair)
                },
            );
            check_preserved();
            std::fs::remove_file(mock.join("status-fault")).unwrap();
            ask_pair(owner, PairAction::Status);
            drive(
                "authenticated typed status restores paired menu only",
                &|c| c.control.is_none() && c.pair == PairState::Paired,
            );
            std::fs::write(
                mock.join(format!("owner-revoke-{first_id}")),
                "synthetic owner revoke",
            )
            .unwrap();
            drive(
                "owner revoked native runtime stopped and exact status proves revoked",
                &|c| c.idle() && c.pair == PairState::Revoked,
            );
            ask_pair(owner, PairAction::Repair);
            assert_eq!(
                CONTROLLER.with(|slot| slot.borrow().as_ref().unwrap().view()),
                PairView::Confirm(PairAction::Repair)
            );
            unsafe {
                SendMessageW(panel_hwnd().unwrap(), WM_COMMAND, IDCANCEL as WPARAM, 0);
            }
            assert!(CONTROLLER.with(|slot| slot.borrow().as_ref().unwrap().confirm.is_none()));
            assert_eq!(stats()["start"], 1);
            check_preserved();
            println!("PASS close confirmation does not dispatch pairing or change receipt");
            ask_pair(owner, PairAction::Repair);
            click_action();
            drive(
                "actual repair code appears in same native modeless panel",
                &|c| matches!(c.view(), PairView::Code(_)),
            );
            click_action();
            drive(
                "actual GUI STOP cancels repair and revalidates revoked status",
                &|c| c.idle() && c.pair == PairState::Revoked,
            );
            check_preserved();
            assert_eq!(stats()["start"], 2);
            ask_pair(owner, PairAction::Repair);
            click_action();
            drive(
                "new actual paired native runtime resumes only after confirmed repair",
                &|c| {
                    c.control.is_none()
                        && c.pair == PairState::Paired
                        && c.status.load(Ordering::Acquire) == READY
                        && mock.join("new-active.marker").is_file()
                },
            );
            let after: serde_json::Value =
                serde_json::from_slice(prefix.dormant_pair_record().unwrap().bytes()).unwrap();
            assert_eq!(after["device_id"], ready["replacement_id"]);
            assert_eq!(after["local_receipt"], first["local_receipt"]);
            ask_pair(owner, PairAction::Logout);
            click_action();
            drive(
                "actual GUI unpair gracefully stops owned runtime then confirms native logout",
                &|c| c.idle() && c.pair == PairState::Unpaired,
            );
            prefix.ensure_fresh_dormant_pair().unwrap();
            assert_eq!(stats()["self_revoke"], 1);
            assert_eq!(stats()["start"], 3);
            assert_eq!(stats()["unexpected"], 0);
            close_panel();
            CONTROLLER.with(|slot| *slot.borrow_mut() = None);
            let InstanceState::Primary(guard) = one_instance(&prefix).unwrap() else {
                panic!("fresh unpaired tray instance");
            };
            CONTROLLER.with(|slot| {
                *slot.borrow_mut() =
                    Some(Controller::launch(&prefix, launch, guard, false, 0).unwrap())
            });
            drive(
                "unpaired tray reopen starts only read-only status and no native runtime",
                &|c| {
                    c.idle()
                        && c.pair == PairState::Unpaired
                        && c.can_pair_action(PairAction::Repair)
                },
            );
            assert_eq!(stats()["scenarios"].as_array().unwrap().len(), 2);
            CONTROLLER.with(|slot| *slot.borrow_mut() = None);
            unsafe {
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
    if let Some(code) = gui::request_mode() {
        std::process::exit(code);
    }
    if gui::run().is_err() {
        std::process::exit(gui::report_failure());
    }
}
