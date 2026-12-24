//! Windows process ownership. The permitted interpreter is the trusted system
//! Windows PowerShell, without profile execution or inherited credential env.
//! Job ownership is containment for our child tree, not an OS sandbox.
use super::{Output, decode_chunk};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, c_void},
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::ExitStatus,
    ptr::{null, null_mut},
    sync::{Arc, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Security::SECURITY_ATTRIBUTES,
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
            InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
            ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
            UpdateProcThreadAttribute, WaitForSingleObject,
        },
    },
};
mod pipe;
mod security;
pub(super) fn spawn_reader(pipe: Arc<OwnedHandle>, output: Arc<Output>, stream: usize) {
    pipe::spawn_reader(pipe, output, stream);
}

pub(super) const SHELL: &str = "powershell.exe";
pub(super) const SHELL_ERROR: &str = "only trusted system powershell.exe supported on Windows";
pub(super) const STOP_UNCONFIRMED: &str =
    "owned Windows Job or pipe cleanup not confirmed; session retained for follow-up";
const STOP_CODE: u32 = 0xA1C;
const HANDLE_LIST: usize = 0x0002_0002; // PROC_THREAD_ATTRIBUTE_HANDLE_LIST
const CLEANUP_MS: u32 = 1000;
pub(super) fn shell_supported(shell: &str) -> bool {
    shell.eq_ignore_ascii_case(SHELL) || shell.eq_ignore_ascii_case("powershell")
}
fn api(ok: i32, name: &str) -> Result<()> {
    if ok == 0 {
        Err(std::io::Error::last_os_error()).context(name.to_owned())
    } else {
        Ok(())
    }
}
fn wide(value: impl AsRef<OsStr>) -> Result<Vec<u16>> {
    let mut v: Vec<_> = value.as_ref().encode_wide().collect();
    ensure!(
        !v.contains(&0),
        "NUL not allowed in Windows process argument"
    );
    v.push(0);
    Ok(v)
}
fn handle(h: HANDLE) -> Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().into());
    }
    // Returned Win32 handle, no borrowed or pseudo handles.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}
fn raw(h: &OwnedHandle) -> HANDLE {
    h.as_raw_handle()
}
fn wait(h: &OwnedHandle, ms: u32) -> Result<bool> {
    match unsafe { WaitForSingleObject(raw(h), ms) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(std::io::Error::last_os_error().into()),
    }
}
fn new_job() -> Result<OwnedHandle> {
    let h = handle(unsafe { CreateJobObjectW(null(), null()) })?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    api(
        unsafe {
            SetInformationJobObject(
                raw(&h),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of_val(&limits) as u32,
            )
        },
        "configure owned Job kill-on-close",
    )?;
    Ok(h)
}
fn active(job: &OwnedHandle) -> Result<u32> {
    let mut stats = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    api(
        unsafe {
            QueryInformationJobObject(
                raw(job),
                JobObjectBasicAccountingInformation,
                (&mut stats as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of_val(&stats) as u32,
                null_mut(),
            )
        },
        "query owned Job",
    )?;
    Ok(stats.ActiveProcesses)
}

struct Attributes {
    _storage: Vec<usize>,
    ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
}
impl Attributes {
    fn handles(handles: &[HANDLE]) -> Result<Self> {
        let mut n = 0usize;
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut n);
        }
        ensure!(n > 0 && n < 65536, "unexpected attribute list size");
        let mut storage = vec![0usize; n.div_ceil(size_of::<usize>())];
        let ptr = storage.as_mut_ptr().cast();
        api(
            unsafe { InitializeProcThreadAttributeList(ptr, 1, 0, &mut n) },
            "initialize process attributes",
        )?;
        let result = Self {
            _storage: storage,
            ptr,
        };
        api(
            unsafe {
                UpdateProcThreadAttribute(
                    result.ptr,
                    0,
                    HANDLE_LIST,
                    handles.as_ptr().cast_mut().cast::<c_void>(),
                    size_of_val(handles),
                    null_mut(),
                    null_mut(),
                )
            },
            "set exact inherited handle list",
        )?;
        Ok(result)
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.ptr);
        }
    }
}

// Match the system Windows argument quoting convention used by Node/libuv
// for PowerShell's single -Command argument. Never apply CMD quoting rules.
fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for ch in value.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        if ch == '"' {
            out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
        } else {
            out.extend(std::iter::repeat_n('\\', slashes));
        }
        slashes = 0;
        out.push(ch);
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}
fn environment(root: &Path, win: &Path, sys: &Path, exe: &Path) -> Result<Vec<u16>> {
    let home = root
        .to_str()
        .context("non-Unicode capability root unsupported on Windows")?;
    let win = win.to_str().context("non-Unicode Windows directory")?;
    let sys_s = sys.to_str().context("non-Unicode system directory")?;
    let shell_dir = exe
        .parent()
        .context("shell parent directory missing")?
        .to_str()
        .context("non-Unicode shell directory")?;
    let drive = Path::new(win)
        .components()
        .next()
        .context("missing Windows drive")?
        .as_os_str()
        .to_str()
        .context("non-Unicode Windows drive")?;
    let modules = security::trusted_modules(Path::new(win), sys, exe)?;
    let modules = modules
        .to_str()
        .context("non-Unicode trusted Windows PowerShell module directory")?;
    // Unlike inherited Desktop Commander host environment, use a small
    // explicit environment. No host token/API keys, profile or PATH lookup.
    let env = BTreeMap::from([
        ("APPDATA", home.to_owned()),
        (
            "COMSPEC",
            sys.join("cmd.exe")
                .to_str()
                .context("non-Unicode ComSpec")?
                .to_owned(),
        ),
        ("HOME", home.to_owned()),
        ("LOCALAPPDATA", home.to_owned()),
        ("PATH", format!("{sys_s};{shell_dir}")),
        ("PATHEXT", ".COM;.EXE;.BAT;.CMD".into()),
        ("PROGRAMDATA", home.to_owned()),
        // Explicit system module discovery fixes non-console standard-account
        // PowerShell startup without inheriting a user-supplied module path.
        ("PSMODULEPATH", modules.to_owned()),
        ("SYSTEMDRIVE", drive.to_owned()),
        ("SYSTEMROOT", win.to_owned()),
        ("TEMP", home.to_owned()),
        ("TERM", "dumb".into()),
        ("TMP", home.to_owned()),
        ("USERPROFILE", home.to_owned()),
        ("WINDIR", win.to_owned()),
    ]);
    let mut block = Vec::new();
    for (k, v) in env {
        block.extend(wide(format!("{k}={v}"))?);
    }
    block.push(0);
    Ok(block)
}

pub(super) struct OwnedChild {
    job: OwnedHandle,
    process: OwnedHandle,
    stdin: pipe::SharedPipe,
    pending: Option<pipe::Io>,
    exited_at: Option<Instant>,
    termination_requested: bool,
}
pub(super) struct Spawned {
    pub(super) child: OwnedChild,
    pub(super) id: u32,
    pub(super) stdout: Arc<OwnedHandle>,
    pub(super) stderr: Arc<OwnedHandle>,
}
pub(super) fn spawn(root: &Path, cmd: &str) -> Result<Spawned> {
    let (win, sys) = security::trusted_system()?;
    let exe = sys.join("WindowsPowerShell/v1.0/powershell.exe");
    ensure!(
        exe.is_file(),
        "trusted system Windows PowerShell is unavailable"
    );
    let exe_s = exe.to_str().context("non-Unicode trusted shell path")?;
    let line = format!("{} -NoProfile -Command {}", quote(exe_s), quote(cmd));
    let executable = wide(&exe)?;
    let mut line = wide(&line)?;
    ensure!(
        line.len() <= 32767,
        "Windows PowerShell command exceeds native command-line limit"
    );
    let cwd = wide(root)?;
    let env = environment(root, &win, &sys, &exe)?;
    let job = new_job()?;
    let acl = security::PipeAcl::new()?;
    let (child_in, stdin) = pipe::pair(&acl, true)?;
    let (child_out, stdout) = pipe::pair(&acl, false)?;
    let (child_err, stderr) = pipe::pair(&acl, false)?;
    let handles = [raw(&child_in), raw(&child_out), raw(&child_err)];
    let attrs = Attributes::handles(&handles)?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = attrs.ptr;
    let mut info = PROCESS_INFORMATION::default();
    let flags = CREATE_SUSPENDED
        | CREATE_NO_WINDOW
        | EXTENDED_STARTUPINFO_PRESENT
        | CREATE_UNICODE_ENVIRONMENT;
    api(
        unsafe {
            CreateProcessW(
                executable.as_ptr(),
                line.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                env.as_ptr().cast(),
                cwd.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        },
        "start suspended owned Windows shell",
    )?;
    let process = handle(info.hProcess)?;
    let primary = handle(info.hThread)?;
    // Assign the actual newly created, still suspended process before any
    // user command runs. No breakaway flags, no arbitrary PID resolution.
    if unsafe { AssignProcessToJobObject(raw(&job), raw(&process)) } == 0 {
        let err = std::io::Error::last_os_error();
        let killed = unsafe { TerminateProcess(raw(&process), STOP_CODE) } != 0;
        let confirmed = killed && wait(&process, CLEANUP_MS).unwrap_or(false);
        bail!(
            "owned suspended process Job assignment failed: {err}; termination confirmed={confirmed}"
        );
    }
    let prior = unsafe { ResumeThread(raw(&primary)) };
    if prior != 1 {
        drop(job); // kill-on-close only targets this assigned tree
        let confirmed = wait(&process, CLEANUP_MS).unwrap_or(false);
        bail!("owned shell resume failed; termination confirmed={confirmed}");
    }
    drop(primary);
    drop(attrs);
    drop(child_in);
    drop(child_out);
    drop(child_err);
    Ok(Spawned {
        id: info.dwProcessId,
        child: OwnedChild {
            job,
            process,
            stdin,
            pending: None,
            exited_at: None,
            termination_requested: false,
        },
        stdout,
        stderr,
    })
}
impl OwnedChild {
    pub(super) fn poll_end(&mut self) -> Result<Option<ExitStatus>> {
        // Never use a caller-supplied PID for liveness or termination.
        if !wait(&self.process, 0)? {
            return Ok(None);
        }
        let at = *self.exited_at.get_or_insert_with(Instant::now);
        if active(&self.job)? > 0 {
            // Root handle and pipe EOF do not prove Job drain. Allow a
            // bounded natural-exit grace for Windows console helpers.
            if at.elapsed() >= Duration::from_millis(100) && !self.termination_requested {
                self.request_stop(false)?;
            }
            return Ok(None);
        }
        // A canceled write remains owned until conclusively complete.
        if !pipe::reap_pending(&mut self.pending) {
            return Ok(None);
        }
        let mut code = 0;
        api(
            unsafe { GetExitCodeProcess(raw(&self.process), &mut code) },
            "get owned shell exit status",
        )?;
        Ok(Some(ExitStatus::from_raw(code)))
    }
    pub(super) fn request_stop(&mut self, _grace: bool) -> Result<()> {
        // Windows has no generic POSIX TERM for this non-console Job tree.
        // Terminate only the owned Job; do not fake a graceful POSIX signal.
        api(
            unsafe { TerminateJobObject(raw(&self.job), STOP_CODE) },
            "terminate owned Windows Job",
        )?;
        self.termination_requested = true;
        Ok(())
    }
    pub(super) fn send(&mut self, bytes: &[u8]) -> Result<()> {
        pipe::send(&self.stdin, &mut self.pending, bytes)
    }
}
pub(super) fn ending(status: ExitStatus) -> String {
    // Win32 exit status is a DWORD; avoid signed truncation for NTSTATUS.
    format!("exit code {}", status.code().unwrap_or(0) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::{MAX_OUTPUT, Processes, Snapshot};
    use serde_json::{Value, json};
    use std::io::Write;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p =
                std::env::temp_dir().join(format!("aic-native-process-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    struct Sentinel(Child);
    impl Drop for Sentinel {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn until(mut check: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(8);
        while !check() {
            assert!(Instant::now() < deadline, "native process fixture deadline");
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn call(p: &Processes, tool: &str, args: Value) -> Value {
        p.invoke(tool, &args, 1000)
    }
    fn text(r: &Value) -> &str {
        r["content"][0]["text"].as_str().unwrap_or("")
    }
    fn start(p: &Processes, command: &str) -> u32 {
        let r = call(
            p,
            "start_process",
            json!({"command":command,"timeout_ms":100}),
        );
        assert!(r.get("isError").is_none(), "{r}");
        assert_eq!(r["structuredContent"]["shell"], SHELL);
        r["structuredContent"]["pid"].as_u64().unwrap() as u32
    }
    fn raw_output(p: &Processes, id: u32) -> String {
        let s = p.owned(id).unwrap();
        let b = s.output.buffer.lock().unwrap();
        b.since(Snapshot {
            bytes: 0,
            streams: [0, 0],
        })
        .0
    }
    fn child_command(role: &str) -> String {
        let e = std::env::current_exe().unwrap();
        format!(
            "& '{}' --ignored --exact process::windows::tests::{role} --nocapture",
            e.to_str().unwrap().replace('\'', "''")
        )
    }
    fn fixture_child(role: &str) -> Child {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                &format!("process::windows::tests::{role}"),
                "--nocapture",
            ])
            .spawn()
            .unwrap()
    }
    #[test]
    #[ignore]
    fn fixture_sentinel() {
        thread::sleep(Duration::from_secs(30));
    }
    fn bulk_bytes(a: u8, b: u8, out_end: &[u8], err_end: &[u8]) {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let mut out = vec![a; 4096];
        out.push(b'\n');
        let mut err = vec![b; 4096];
        err.push(b'\n');
        for _ in 0..128 {
            stdout.write_all(&out).unwrap();
            stderr.write_all(&err).unwrap();
        }
        stdout.write_all(out_end).unwrap();
        stderr.write_all(err_end).unwrap();
        stdout.flush().unwrap();
        stderr.flush().unwrap();
    }
    #[test]
    #[ignore]
    fn fixture_bulk_root() {
        bulk_bytes(b'R', b'r', b"AIC_ROOT_OUT_END\n", b"AIC_ROOT_ERR_END\n");
        let _descendant = fixture_child("fixture_bulk_descendant");
        thread::sleep(Duration::from_secs(25));
    }
    #[test]
    #[ignore]
    fn fixture_bulk_descendant() {
        bulk_bytes(b'D', b'd', b"AIC_DESC_OUT_END\n", b"AIC_DESC_ERR_END\n");
        thread::sleep(Duration::from_secs(25));
    }
    #[test]
    fn native_trusted_module_environment_rejects_redirected_directory() {
        let (win, sys) = security::trusted_system().unwrap();
        let exe = sys.join("WindowsPowerShell/v1.0/powershell.exe");
        let modules = security::trusted_modules(&win, &sys, &exe).unwrap();
        assert_eq!(modules, exe.parent().unwrap().join("Modules"));
        let temp = Temp::new();
        let block = environment(&temp.0, &win, &sys, &exe).unwrap();
        let module_values: Vec<_> = block
            .split(|u| *u == 0)
            .filter(|entry| !entry.is_empty())
            .map(|entry| String::from_utf16(entry).unwrap())
            .filter(|entry| entry.starts_with("PSMODULEPATH="))
            .collect();
        assert_eq!(
            module_values,
            vec![format!("PSMODULEPATH={}", modules.to_str().unwrap())]
        );

        // Synthetic local junction only: neither the real system nor its
        // permissions are modified. The private helper is normally passed
        // only directories obtained from the Win32 system path APIs.
        let fake_win = temp.0.join("Windows");
        let fake_sys = fake_win.join("System32");
        let fake_shell = fake_sys.join("WindowsPowerShell").join("v1.0");
        std::fs::create_dir_all(&fake_shell).unwrap();
        let fake_exe = fake_shell.join("powershell.exe");
        std::fs::write(&fake_exe, b"synthetic fixture only").unwrap();
        assert!(security::trusted_modules(&fake_win, &fake_sys, &fake_exe).is_err());
        let target = temp.0.join("Other");
        std::fs::create_dir(&target).unwrap();
        let junction = fake_shell.join("Modules");
        // PowerShell's documented Junction provider avoids cmd.exe's
        // special /C built-in quoting and forward-slash parsing.
        let mut creation = Command::new(&exe);
        creation
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "New-Item -ItemType Junction -Path $env:AIC_SYNTHETIC_JUNCTION -Target $env:AIC_SYNTHETIC_TARGET -ErrorAction Stop | Out-Null",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for entry in block.split(|unit| *unit == 0).filter(|s| !s.is_empty()) {
            let value = String::from_utf16(entry).unwrap();
            let (key, val) = value.split_once('=').unwrap();
            creation.env(key, val);
        }
        creation
            .env("AIC_SYNTHETIC_JUNCTION", &junction)
            .env("AIC_SYNTHETIC_TARGET", &target);
        let mut fixture = creation.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        let status = loop {
            if let Some(status) = fixture.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                fixture.kill().unwrap();
                fixture.wait().unwrap();
                panic!("bounded synthetic junction creation timed out");
            }
            thread::sleep(Duration::from_millis(20));
        };
        assert!(
            status.success(),
            "synthetic junction creation exit code {:?}",
            status.code()
        );
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            let metadata = std::fs::symlink_metadata(&junction).unwrap();
            assert_ne!(metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT, 0);
            assert_eq!(junction.canonicalize().unwrap(), target.canonicalize().unwrap());
        }
        let refused = security::trusted_modules(&fake_win, &fake_sys, &fake_exe).is_err();
        std::fs::remove_dir(&junction).unwrap();
        assert!(!junction.exists() && target.is_dir());
        assert!(refused, "redirected module directory was accepted");
        println!("PASS native fixed module environment and synthetic reparse rejection");
    }

    #[test]
    fn native_pipe_acl_is_current_user_and_system_only() {
        let acl = security::PipeAcl::new().unwrap();
        for parent_writes in [false, true] {
            let (_child, parent) = pipe::pair(&acl, parent_writes).unwrap();
            security::verify_pipe_acl(&parent).unwrap();
        }
        println!("PASS actual object DACL checked for both pipe directions");
    }
    #[test]
    fn native_owned_process_tools() {
        let temp = Temp::new();
        let root = temp.0.clone();
        let sentinel = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "process::windows::tests::fixture_sentinel",
                "--nocapture",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut sentinel = Sentinel(sentinel);
        let default = "[Console]::WriteLine('AIC_PS_DEFAULT_你好')";
        let utf8 = "$b=[Text.Encoding]::UTF8.GetBytes('AIC_PS_UTF8_你好'); [Console]::OpenStandardOutput().Write($b,0,$b.Length)";
        let quoting = "[Console]::WriteLine('a\"b\\c')";
        let prompt = "[Console]::Write('>>> '); $x=[Console]::ReadLine(); [Console]::WriteLine('answer:'+$x); [Console]::Write('>>> '); [Console]::ReadLine() | Out-Null";
        let blocked = "Start-Sleep -Seconds 20";
        let bulk = child_command("fixture_bulk_root");
        let reviewed = "[Console]::WriteLine('review once')";
        let mut p = Processes::new(root.clone());
        p.set_allowed(
            [default, utf8, quoting, prompt, blocked, &bulk]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        );
        p.set_review_commands(vec![reviewed.into()]);
        let (_, sys) = security::trusted_system().unwrap();
        let exe = sys.join("WindowsPowerShell/v1.0/powershell.exe");
        for cmd in [default, utf8, quoting] {
            let expected = Command::new(&exe)
                .args(["-NoProfile", "-Command", cmd])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .unwrap();
            assert!(expected.status.success());
            let id = start(&p, cmd);
            until(|| p.owned(id).unwrap().refresh().unwrap().is_some());
            let raw = raw_output(&p, id);
            assert_eq!(raw, String::from_utf8_lossy(&expected.stdout), "{cmd}");
            println!("PASS PowerShell native output matched on-host reference: {raw:?}");
            let reply = call(&p, "read_process_output", json!({"pid":id,"timeout_ms":0}));
            assert!(text(&reply).contains("exit code 0"), "{reply}");
        }
        assert!(
            call(
                &p,
                "start_process",
                json!({"command":default,"shell":"cmd.exe"})
            )["isError"]
                == true
        );
        assert!(
            call(
                &p,
                "start_process",
                json!({"command":"Write-Output 'unapproved'"})
            )["isError"]
                == true
        );
        assert!(call(&p, "kill_process", json!({"pid":sentinel.0.id()}))["isError"] == true);
        assert!(call(&p, "read_process_output", json!({"pid":sentinel.0.id()}))["isError"] == true);
        let denied = call(&p, "start_process", json!({"command":reviewed}));
        assert_eq!(denied["structuredContent"]["review_required"], true);
        let approved =
            p.invoke_reviewed_start(&json!({"command":reviewed,"timeout_ms":3000}), 1000);
        assert!(approved.get("isError").is_none(), "{approved}");
        let id = approved["structuredContent"]["pid"].as_u64().unwrap() as u32;
        until(|| p.owned(id).unwrap().refresh().unwrap().is_some());
        assert!(raw_output(&p, id).contains("review once"));
        assert!(call(&p, "start_process", json!({"command":reviewed}))["isError"] == true);
        let prompt_id = start(&p, prompt);
        until(|| {
            p.owned(prompt_id)
                .unwrap()
                .output
                .buffer
                .lock()
                .unwrap()
                .prompt(None)
        });
        let r = call(
            &p,
            "interact_with_process",
            json!({"pid":prompt_id,"input":"hello","verbose_timing":true,"timeout_ms":1000}),
        );
        assert_eq!(r["structuredContent"]["status"], "waiting_for_input", "{r}");
        assert!(
            text(&r).contains("answer:hello") && text(&r).contains("early_exit_periodic_check"),
            "{r}"
        );
        let listed = call(&p, "list_processes", json!({}));
        assert_eq!(listed["structuredContent"]["scope"], "owned_sessions");
        assert!(text(&listed).contains("system-wide CPU and memory metrics are not available"));
        let r = call(&p, "force_terminate", json!({"pid":prompt_id}));
        assert!(r.get("isError").is_none(), "{r}");
        let sleep_id = start(&p, blocked);
        let begin = Instant::now();
        let refused = call(
            &p,
            "interact_with_process",
            json!({"pid":sleep_id,"input":"X".repeat(65536),"wait_for_prompt":false}),
        );
        let elapsed = begin.elapsed().as_millis();
        assert!(
            refused["isError"] == true && text(&refused).contains("do not retry automatically"),
            "{refused}"
        );
        assert!((350..1200).contains(&elapsed), "blocked write ms={elapsed}");
        println!("PASS actual bounded input on nonreading child: {elapsed}ms");
        let r = call(&p, "force_terminate", json!({"pid":sleep_id}));
        assert!(r.get("isError").is_none(), "{r}");
        let bulk_id = start(&p, &bulk);
        let session = p.owned(bulk_id).unwrap();
        until(|| {
            let out = raw_output(&p, bulk_id);
            out.contains("AIC_DESC_OUT_END") && out.contains("AIC_DESC_ERR_END")
        });
        {
            let b = session.output.buffer.lock().unwrap();
            assert!(b.streams[0].bytes >= 1_048_576 && b.streams[1].bytes >= 1_048_576);
            assert!(b.bytes <= MAX_OUTPUT && b.evicted_lines > 0);
            println!(
                "PASS actual bulk output bounded, stdout={} stderr={} retained={}",
                b.streams[0].bytes, b.streams[1].bytes, b.bytes
            );
        }
        {
            let c = session.child.lock().unwrap();
            assert!(
                active(&c.child.job).unwrap() >= 3,
                "owned shell/root/descendant not present"
            );
        }
        p.disconnect().unwrap();
        assert!(p.sessions.lock().unwrap().is_empty());
        {
            let c = session.child.lock().unwrap();
            assert_eq!(active(&c.child.job).unwrap(), 0);
            assert!(wait(&c.child.process, 0).unwrap());
            assert!(c.end.is_some());
        }
        assert_eq!(session.output.buffer.lock().unwrap().readers, 0);
        assert!(sentinel.0.try_wait().unwrap().is_none());
        println!(
            "PASS actual process tools: review, prompt, blocked input, bounded output, owned disconnect and unowned sentinel"
        );
    }
}

#[cfg(test)]
mod standard_module_probe;
