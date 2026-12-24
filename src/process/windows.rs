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
mod standard_user_diagnostic {
    use super::*;
    use crate::{process::{Processes, Snapshot}, tools::Executor};
    use serde_json::json;
    use std::{io::Read, os::windows::process::CommandExt, process::{Command, Stdio}, sync::mpsc};
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};

    fn identity(path: &Path) -> (u32,u32,u32) {
        let file=std::fs::File::open(path).unwrap();
        let mut info=BY_HANDLE_FILE_INFORMATION::default();
        assert_ne!(unsafe {GetFileInformationByHandle(file.as_raw_handle(), &mut info)},0);
        (info.dwVolumeSerialNumber,info.nFileIndexHigh,info.nFileIndexLow)
    }
    // Same trusted shell/argv/environment/current directory/no console/open
    // stdin as product; independent std anonymous pipes (not its owned Job).
    fn direct(root:&Path, cmd:&str, tag:&str, marker:&str) {
        let (win,sys)=security::trusted_system().unwrap();
        let exe=sys.join("WindowsPowerShell/v1.0/powershell.exe");
        let env=environment(root,&win,&sys,&exe).unwrap();
        let mut c=Command::new(&exe);
        c.args(["-NoProfile","-Command",cmd]).creation_flags(CREATE_NO_WINDOW)
            .current_dir(root).env_clear().stdin(Stdio::piped())
            .stdout(Stdio::piped()).stderr(Stdio::piped());
        for e in env.split(|u| *u==0).filter(|s| !s.is_empty()) {
            let entry=String::from_utf16(e).unwrap();
            let (key,value)=entry.split_once('=').unwrap();
            c.env(key,value);
        }
        let mut child=match c.spawn(){
            Ok(x)=>x,Err(e)=>{println!("OBS direct {tag}: spawn_error={:?}",e.raw_os_error());return;}
        };
        let (tx,rx)=mpsc::channel();
        fn collect(mut r:impl Read+Send+'static, tx:mpsc::Sender<(usize,bool,Vec<u8>)>, stream:usize){
            thread::spawn(move || {let mut data=Vec::new();let eof=r.read_to_end(&mut data).is_ok();let _=tx.send((stream,eof,data));});
        }
        collect(child.stdout.take().unwrap(),tx.clone(),0);
        collect(child.stderr.take().unwrap(),tx,1);
        let deadline=Instant::now()+Duration::from_secs(8);
        let status=loop {
            if let Some(s)=child.try_wait().unwrap(){break Some(s);}
            if Instant::now()>=deadline{break None;}
            thread::sleep(Duration::from_millis(25));
        };
        if status.is_none(){child.kill().unwrap();child.wait().unwrap();}
        drop(child.stdin.take());
        let mut result=[(false,0,false),(false,0,false)];
        for _ in 0..2 {
            if let Ok((stream,eof,data))=rx.recv_timeout(Duration::from_secs(1)){
                result[stream]=(eof,data.len(),String::from_utf8_lossy(&data).contains(marker));
            }
        }
        println!("OBS direct {tag}: exit={:?} timed_out={} stdout={:?} stderr={:?}",status.and_then(|x|x.code()),status.is_none(),result[0],result[1]);
    }
    fn owned(root:&Path,cmd:&str,tag:&str,marker:&str){
        let mut p=Processes::new(root.to_owned());
        p.set_allowed(vec![cmd.to_owned()]);
        let s=p.invoke("start_process",&json!({"command":cmd,"timeout_ms":100}),1000);
        if s.get("isError").is_some(){println!("OBS owned {tag}: start_error=true");return;}
        let pid=s["structuredContent"]["pid"].as_u64().unwrap() as u32;
        let session=p.owned(pid).unwrap();
        let deadline=Instant::now()+Duration::from_secs(8);
        let end=loop{
            if let Some(e)=session.refresh().unwrap(){break Some(e);}
            if Instant::now()>=deadline{break None;}
            thread::sleep(Duration::from_millis(25));
        };
        let (root_ended, job_active)={
            let c=session.child.lock().unwrap();
            (wait(&c.child.process,0).unwrap(),active(&c.child.job).unwrap())
        };
        let (readers,read_error,bytes,seen)={
            let b=session.output.buffer.lock().unwrap();
            (b.readers,b.read_error,[b.streams[0].bytes,b.streams[1].bytes],
             b.since(Snapshot{bytes:0,streams:[0,0]}).0.contains(marker))
        };
        println!("OBS owned {tag}: exit={:?} root_ended={root_ended} job_active={job_active} readers={readers} read_error={read_error} bytes={bytes:?} marker={seen}",end.map(|x|x.status.code()));
        if end.is_none(){
            let r=p.invoke("force_terminate",&json!({"pid":pid}),1000);
            assert!(r.get("isError").is_none(),"owned cleanup failed");
        }
        p.disconnect().unwrap();
    }
    fn executor(root:&Path,cmd:&str,tag:&str,marker:&str){
        let e=Executor::new(root).unwrap().with_commands(vec![cmd.to_owned()]);
        let s=e.invoke("start_process",&json!({"command":cmd,"timeout_ms":3000}));
        assert!(s.get("isError").is_none(),"Executor start error");
        let pid=s["structuredContent"]["pid"].as_u64().unwrap() as u32;
        let t=s["content"][0]["text"].as_str().unwrap_or("");
        let mut seen=t.contains(marker);
        let mut exit=t.contains("exit code 0");
        let deadline=Instant::now()+Duration::from_secs(8);
        let mut polls=0;
        while !exit&&Instant::now()<deadline{
            let r=e.invoke("read_process_output",&json!({"pid":pid,"offset":-10,"length":10,"timeout_ms":100}));
            let t=r["content"][0]["text"].as_str().unwrap_or("");
            seen|=t.contains(marker);exit|=t.contains("exit code 0");polls+=1;
            if !exit{thread::sleep(Duration::from_millis(75));}
        }
        println!("OBS executor {tag}: marker={seen} exit0={exit} polls={polls}");
        if !exit{let _=e.invoke("force_terminate",&json!({"pid":pid}));}
        e.disconnect().unwrap();
    }
    #[test]
    #[ignore]
    fn actual_standard_user_terminal_diagnostic(){
        let dos=PathBuf::from(std::env::var_os("AIC_NATIVE_PROBE_ROOT").unwrap());
        let canonical=dos.canonicalize().unwrap();
        assert_ne!(dos.as_os_str(),canonical.as_os_str());
        assert_eq!(identity(&dos.join("fixture.txt")),identity(&canonical.join("fixture.txt")));
        println!("PASS ordinary and extended paths verified same synthetic file physical ID");
        for (kind,cmd,marker) in [
            ("pipeline","Write-Output 'AIC_CONFIG_SHELL_OK'","AIC_CONFIG_SHELL_OK"),
            ("console","[Console]::WriteLine('AIC_NATIVE_CONSOLE_OK')","AIC_NATIVE_CONSOLE_OK"),
        ]{
            for (label,root) in [("dos",&dos),("extended",&canonical)]{
                let tag=format!("{label}/{kind}");
                direct(root,cmd,&tag,marker);
                owned(root,cmd,&tag,marker);
            }
            executor(&dos,cmd,kind,marker);
        }
        println!("PASS completed exact synthetic diagnostic matrix and owned cleanup");
    }
    fn controlled_direct(root:&Path, cmd:&str, tag:&str, marker:&str, noninteractive:bool, eof:bool, module_path:bool, cache:bool, home_pair:bool) {
        let (win,sys)=security::trusted_system().unwrap();
        let exe=sys.join("WindowsPowerShell/v1.0/powershell.exe");
        let env=environment(root,&win,&sys,&exe).unwrap();
        let mut c=Command::new(&exe);
        c.arg("-NoProfile");
        if noninteractive {c.arg("-NonInteractive");}
        c.args(["-Command",cmd]).creation_flags(CREATE_NO_WINDOW)
            .current_dir(root).env_clear().stdin(Stdio::piped())
            .stdout(Stdio::piped()).stderr(Stdio::piped());
        for e in env.split(|u| *u==0).filter(|s| !s.is_empty()) {
            let entry=String::from_utf16(e).unwrap();
            let (key,value)=entry.split_once('=').unwrap();
            c.env(key,value);
        }
        if module_path {
            let trusted=exe.parent().unwrap().join("Modules");
            assert!(trusted.is_dir());
            c.env("PSModulePath",trusted);
        }
        if cache {
            let ordinary=root.to_str().unwrap().strip_prefix(r"\\?\").unwrap_or(root.to_str().unwrap());
            let cache_dir=Path::new(ordinary).join("analysis-cache");
            std::fs::create_dir_all(&cache_dir).unwrap();
            c.env("PSModuleAnalysisCachePath",cache_dir.join(tag));
        }
        if home_pair {
            // Keep home synthetic; derive only its DOS drive and path.
            let canonical_home=root.to_str().unwrap();
            let dos_home=canonical_home.strip_prefix(r"\\?\").unwrap_or(canonical_home);
            assert_eq!(dos_home.as_bytes()[1],b':');
            c.env("HOMEDRIVE",&dos_home[..2]).env("HOMEPATH",&dos_home[2..]);
        }
        let began=Instant::now();
        let mut child=match c.spawn(){
            Ok(x)=>x,Err(e)=>{println!("OBS controlled {tag}: spawn_error={:?}",e.raw_os_error());return;}
        };
        if eof {drop(child.stdin.take());}
        let (tx,rx)=mpsc::channel();
        fn collect(mut r:impl Read+Send+'static, tx:mpsc::Sender<(usize,bool,Vec<u8>)>, stream:usize){
            thread::spawn(move || {let mut data=Vec::new();let eof=r.read_to_end(&mut data).is_ok();let _=tx.send((stream,eof,data));});
        }
        collect(child.stdout.take().unwrap(),tx.clone(),0);
        collect(child.stderr.take().unwrap(),tx,1);
        let deadline=Instant::now()+Duration::from_secs(8);
        let status=loop {
            if let Some(s)=child.try_wait().unwrap(){break Some(s);}
            if Instant::now()>=deadline{break None;}
            thread::sleep(Duration::from_millis(25));
        };
        if status.is_none(){child.kill().unwrap();child.wait().unwrap();}
        drop(child.stdin.take());
        let mut result=[(false,0,false),(false,0,false)];
        for _ in 0..2 {
            if let Ok((stream,eof,data))=rx.recv_timeout(Duration::from_secs(1)){
                result[stream]=(eof,data.len(),String::from_utf8_lossy(&data).contains(marker));
            }
        }
        println!("OBS controlled {tag}: exit={:?} timed_out={} stdout={:?} stderr={:?} elapsed_ms={}",status.and_then(|x|x.code()),status.is_none(),result[0],result[1],began.elapsed().as_millis());
    }

    #[test]
    #[ignore]
    fn actual_standard_user_terminal_controls(){
        let dos=PathBuf::from(std::env::var_os("AIC_NATIVE_PROBE_ROOT").unwrap());
        let root=dos.canonicalize().unwrap();
        assert_eq!(identity(&dos.join("fixture.txt")),identity(&root.join("fixture.txt")));
        println!("PASS exact ordinary/extended synthetic file identity");
        // All commands fixed, no user/host environment inheritance. Change
        // only the named factor; run repeat baseline after all controls.
        let pipeline="Write-Output 'AIC_CONFIG_SHELL_OK'";
        let marker="AIC_CONFIG_SHELL_OK";
        for (tag,noninteractive,eof,module_path,cache,home_pair) in [
            ("baseline-first",false,false,false,false,false),
            ("noninteractive",true,false,false,false,false),
            ("stdin-eof",false,true,false,false,false),
            ("noninteractive-eof",true,true,false,false,false),
            ("trusted-system-modules",false,false,true,false,false),
            ("synthetic-analysis-cache",false,false,false,true,false),
            ("module-and-cache",false,false,true,true,false),
            ("synthetic-home-pair",false,false,false,false,true),
            ("baseline-repeat",false,false,false,false,false),
        ] {
            controlled_direct(&root,pipeline,tag,marker,noninteractive,eof,module_path,cache,home_pair);
        }
        controlled_direct(&root,"[Console]::WriteLine('AIC_NATIVE_CONSOLE_OK')","console-control","AIC_NATIVE_CONSOLE_OK",false,false,false,false,false);
        println!("PASS completed exact controlled standard-account diagnostic matrix");
    }
}
