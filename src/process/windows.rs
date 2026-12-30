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
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
            InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcess,
            PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, ResumeThread,
            STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
            WaitForSingleObject,
        },
    },
};
mod pipe;
mod security;
pub(super) fn spawn_reader(pipe: Arc<OwnedHandle>, output: Arc<Output>, stream: usize) {
    pipe::spawn_reader(pipe, output, stream);
}

// Private current-token scratch, exclusive open, no inherited handles and
// automatic deletion on close/crash. Never reopen this by name.
pub(super) fn scrollback_file() -> Result<std::fs::File> {
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_DELETE_ON_CLOSE,
        FILE_FLAG_OPEN_REPARSE_POINT,
    };
    let directory = std::env::temp_dir().canonicalize()?;
    ensure!(
        directory.is_absolute() && directory.is_dir(),
        "scratch unavailable"
    );
    let path = directory.join(format!(".aic-terminal-{}", uuid::Uuid::new_v4()));
    let path = wide(path)?;
    let acl = security::PipeAcl::new()?;
    let attributes = acl.attributes(false);
    let h = handle(unsafe {
        CreateFileW(
            path.as_ptr(),
            0xc000_0000 | 0x0001_0000, // GENERIC_READ | GENERIC_WRITE | DELETE
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    })?;
    Ok(std::fs::File::from(h))
}
pub(super) fn scrollback_space(file: &std::fs::File) -> Result<(u64, u64)> {
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetFinalPathNameByHandleW};
    // Derive the actually opened file's volume GUID from the handle. A
    // caller-supplied directory or a later mount-path replacement cannot
    // change which volume is used for the capacity check.
    let mut path = vec![0u16; 32768];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            path.as_mut_ptr(),
            path.len() as u32,
            0x9,
        )
    } as usize; // FILE_NAME_OPENED | VOLUME_NAME_GUID
    let prefix: Vec<_> = r"\\?\Volume{".encode_utf16().collect();
    let end = prefix.len() + 36;
    ensure!(
        len > end + 1
            && len < path.len()
            && path.starts_with(&prefix)
            && path[end] == b'}' as u16
            && path[end + 1] == b'\\' as u16,
        "scratch volume unavailable"
    );
    let id = String::from_utf16(&path[prefix.len()..end])?;
    ensure!(uuid::Uuid::parse_str(&id).is_ok(), "invalid scratch volume");
    path.truncate(end + 2);
    path.push(0);
    let mut available = 0;
    let mut capacity = 0;
    api(
        unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut available, &mut capacity, null_mut()) },
        "query scratch volume",
    )?;
    Ok((available, capacity))
}

pub(super) const SHELL: &str = "powershell.exe";
pub(super) const SHELL_ERROR: &str = "only trusted system powershell.exe supported on Windows";
pub(super) const OS_USER_SHELL_ERROR: &str =
    "supported Windows shells are powershell.exe, pwsh.exe (if installed), and cmd.exe";
pub(super) const STOP_UNCONFIRMED: &str =
    "owned Windows Job or pipe cleanup not confirmed; session retained for follow-up";
const STOP_CODE: u32 = 0xA1C;
const HANDLE_LIST: usize = 0x0002_0002; // PROC_THREAD_ATTRIBUTE_HANDLE_LIST
const CLEANUP_MS: u32 = 1000;
pub(super) fn shell_supported(shell: &str) -> bool {
    shell.eq_ignore_ascii_case(SHELL) || shell.eq_ignore_ascii_case("powershell")
}
fn find_pwsh() -> Option<PathBuf> {
    for env_key in ["ProgramFiles", "ProgramW6432"] {
        if let Some(root) = std::env::var_os(env_key) {
            let p = PathBuf::from(root).join("PowerShell/7/pwsh.exe");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join("pwsh.exe");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}
pub(super) fn os_user_available_shells() -> Vec<&'static str> {
    let mut shells = vec!["powershell.exe", "cmd.exe"];
    if find_pwsh().is_some() {
        shells.insert(1, "pwsh.exe");
    }
    shells
}
pub(super) fn resolve_os_user_shell(shell: &str) -> Option<&'static str> {
    if shell.eq_ignore_ascii_case("powershell.exe") || shell.eq_ignore_ascii_case("powershell") {
        Some("powershell.exe")
    } else if shell.eq_ignore_ascii_case("cmd.exe") || shell.eq_ignore_ascii_case("cmd") {
        Some("cmd.exe")
    } else if (shell.eq_ignore_ascii_case("pwsh.exe") || shell.eq_ignore_ascii_case("pwsh"))
        && find_pwsh().is_some()
    {
        Some("pwsh.exe")
    } else {
        None
    }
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
    // The same trusted System32 interpreter must load its built-in
    // Cmdlets without inheriting user/profile module paths. A standard
    // account with a cleared environment otherwise stalls during module
    // discovery (Console-only commands can still appear healthy).
    let modules = exe
        .parent()
        .context("shell parent directory missing")?
        .join("Modules");
    ensure!(
        modules.is_dir(),
        "trusted system PowerShell module directory is unavailable"
    );
    let module_path = modules
        .to_str()
        .context("non-Unicode trusted shell module path")?;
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
        ("PSModulePath", module_path.to_owned()),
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
// Rust canonicalizes ordinary Windows paths to a verbatim DOS spelling.
// Windows PowerShell 5.1's FileSystem provider cannot reliably read relative
// names from that spelling, even though writing succeeds. Convert only a
// short local DOS path that resolves back to the exact same canonical cwd.
// Long, UNC, volume and other spellings retain the existing behavior.
fn powershell_cwd(root: &Path) -> Result<PathBuf> {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(prefix)) = root.components().next() else {
        return Ok(root.to_owned());
    };
    if !matches!(prefix.kind(), Prefix::VerbatimDisk(_)) {
        return Ok(root.to_owned());
    }
    let text = root.to_str().context("non-Unicode canonical shell cwd")?;
    let dos = PathBuf::from(
        text.strip_prefix(r"\\?\")
            .context("invalid verbatim DOS cwd")?,
    );
    if dos.as_os_str().encode_wide().count() >= 260 {
        return Ok(root.to_owned());
    }
    ensure!(
        matches!(dos.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)))
            && dos.is_absolute(),
        "ordinary DOS shell cwd is invalid"
    );
    ensure!(
        std::fs::canonicalize(&dos)? == std::fs::canonicalize(root)?,
        "ordinary DOS shell cwd canonical identity differs"
    );
    Ok(dos)
}

fn environment_os_user(home: &Path, win: &Path, sys: &Path, ps_exe: &Path) -> Result<Vec<u16>> {
    let home_s = home
        .to_str()
        .context("non-Unicode home directory on Windows")?;
    let win_s = win.to_str().context("non-Unicode Windows directory")?;
    let sys_s = sys.to_str().context("non-Unicode system directory")?;
    let shell_dir = ps_exe
        .parent()
        .context("shell parent directory missing")?
        .to_str()
        .context("non-Unicode shell directory")?;
    let mut env: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (k, v) in std::env::vars_os() {
        let Some(ks) = k.to_str() else { continue };
        let Some(vs) = v.to_str() else { continue };
        if ks.is_empty()
            || ks.contains('=')
            || ks.as_bytes().contains(&0)
            || vs.as_bytes().contains(&0)
            || ks.to_ascii_uppercase().starts_with("AIC_")
        {
            continue;
        }
        env.insert(ks.to_ascii_uppercase(), (ks.to_owned(), vs.to_owned()));
    }
    env.insert("HOME".into(), ("HOME".into(), home_s.to_owned()));
    env.insert(
        "USERPROFILE".into(),
        ("USERPROFILE".into(), home_s.to_owned()),
    );
    env.insert("SYSTEMROOT".into(), ("SYSTEMROOT".into(), win_s.to_owned()));
    env.insert("WINDIR".into(), ("WINDIR".into(), win_s.to_owned()));
    env.entry("COMSPEC".into()).or_insert_with(|| {
        (
            "COMSPEC".into(),
            sys.join("cmd.exe").to_string_lossy().into_owned(),
        )
    });
    env.entry("TERM".into())
        .or_insert_with(|| ("TERM".into(), "dumb".into()));
    let existing_path = env.get("PATH").map(|(_, v)| v.clone()).unwrap_or_default();
    let final_path = if existing_path.is_empty() {
        format!("{sys_s};{shell_dir}")
    } else {
        existing_path
    };
    env.insert("PATH".into(), ("PATH".into(), final_path));
    let mut block = Vec::new();
    for (_, (k, v)) in env {
        block.extend(wide(format!("{k}={v}"))?);
    }
    block.push(0);
    Ok(block)
}

pub(super) fn spawn(root: &Path, cmd: &str) -> Result<Spawned> {
    spawn_fixed_mode(root, cmd, "-Command")
}

pub(super) fn spawn_os_user(
    root: &Path,
    home: &Path,
    shell_name: &str,
    cmd: &str,
) -> Result<Spawned> {
    let (win, sys) = security::trusted_system()?;
    let ps_exe = sys.join("WindowsPowerShell/v1.0/powershell.exe");
    let (exe, line_str) = if shell_name.eq_ignore_ascii_case("cmd.exe") {
        let cmd_exe = sys.join("cmd.exe");
        ensure!(cmd_exe.is_file(), "trusted system cmd.exe is unavailable");
        let line = {
            let exe_s = cmd_exe.to_str().context("non-Unicode cmd.exe path")?;
            format!("{} /d /c {}", quote(exe_s), cmd)
        };
        (cmd_exe, line)
    } else if shell_name.eq_ignore_ascii_case("pwsh.exe") {
        let pwsh_exe = find_pwsh().context("pwsh.exe is not installed")?;
        let line = {
            let exe_s = pwsh_exe.to_str().context("non-Unicode pwsh.exe path")?;
            format!("{} -NoProfile -Command {}", quote(exe_s), quote(cmd))
        };
        (pwsh_exe, line)
    } else {
        ensure!(
            ps_exe.is_file(),
            "trusted system Windows PowerShell is unavailable"
        );
        let exe_s = ps_exe.to_str().context("non-Unicode trusted shell path")?;
        (
            ps_exe.clone(),
            format!("{} -NoProfile -Command {}", quote(exe_s), quote(cmd)),
        )
    };
    let executable = wide(&exe)?;
    let mut line = wide(&line_str)?;
    ensure!(
        line.len() <= 32767,
        "Windows shell command exceeds native command-line limit"
    );
    let shell_root = powershell_cwd(root)?;
    let cwd = wide(&shell_root)?;
    let env = environment_os_user(home, &win, &sys, &ps_exe)?;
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
        "start suspended owned Windows OS-user shell",
    )?;
    let process = handle(info.hProcess)?;
    let primary = handle(info.hThread)?;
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
        drop(job);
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

fn spawn_fixed_mode(root: &Path, arg: &str, mode: &'static str) -> Result<Spawned> {
    ensure!(
        matches!(mode, "-Command" | "-EncodedCommand"),
        "invalid fixed PowerShell mode"
    );
    let (win, sys) = security::trusted_system()?;
    let exe = sys.join("WindowsPowerShell/v1.0/powershell.exe");
    ensure!(
        exe.is_file(),
        "trusted system Windows PowerShell is unavailable"
    );
    let exe_s = exe.to_str().context("non-Unicode trusted shell path")?;
    let options = if mode == "-EncodedCommand" {
        "-NoLogo -NoProfile -NonInteractive"
    } else {
        "-NoProfile"
    };
    let line = format!("{} {} {} {}", quote(exe_s), options, mode, quote(arg));
    let executable = wide(&exe)?;
    let mut line = wide(&line)?;
    ensure!(
        line.len() <= 32767,
        "Windows PowerShell command exceeds native command-line limit"
    );
    let shell_root = powershell_cwd(root)?;
    let cwd = wide(&shell_root)?;
    let env = environment(&shell_root, &win, &sys, &exe)?;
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
const MAX_PERSISTENT_AST_REQUESTS: usize = 500;
const MAX_PERSISTENT_AST_BUFFER: usize = 512 * 1024;
const MAX_AST_RESPONSE_BYTES: u64 = 262_144;

struct PersistentAstWorker {
    root: PathBuf,
    child: OwnedChild,
    output: Arc<Output>,
    cursor: super::Snapshot,
    requests: usize,
}

impl PersistentAstWorker {
    fn spawn(root: &Path, shell_root: PathBuf) -> Result<Self> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let script = include_str!("../command_policy/windows_ast_worker.ps1");
        let encoded = STANDARD.encode(
            script
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        );
        let Spawned {
            child,
            stdout,
            stderr,
            ..
        } = spawn_fixed_mode(root, &encoded, "-EncodedCommand")?;
        let output = Arc::new(Output::new());
        spawn_reader(stdout, output.clone(), 0);
        spawn_reader(stderr, output.clone(), 1);
        Ok(Self {
            root: shell_root,
            child,
            output,
            cursor: super::Snapshot {
                bytes: 0,
                streams: [0, 0],
            },
            requests: 0,
        })
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.poll_end(), Ok(None))
            && self
                .output
                .buffer
                .lock()
                .is_ok_and(|b| b.streams[1].bytes == 0 && !b.read_error)
    }

    fn parse(&mut self, source: &str) -> Result<serde_json::Value> {
        use serde_json::json;
        let payload = format!("{}\n", json!({"inputs":[source]}));
        let before = self.cursor;
        let base_stdout = self.output.buffer.lock().unwrap().streams[0].bytes;
        self.child.send(payload.as_bytes())?;
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut guard = self.output.buffer.lock().unwrap();
        loop {
            ensure!(
                guard.streams[1].bytes == 0
                    && !guard.read_error
                    && guard.split_lines == 0
                    && guard.evicted_lines == 0,
                "fixed Windows command parser failed or output was incomplete"
            );
            let grown = guard.streams[0].bytes.saturating_sub(base_stdout);
            ensure!(
                grown <= MAX_AST_RESPONSE_BYTES,
                "Windows command parser output exceeded bound"
            );
            let (delta, evicted) = guard.since(before);
            ensure!(
                !evicted,
                "Windows command parser output exceeded buffer bound"
            );
            if let Some((line, rest)) = delta.split_once('\n') {
                ensure!(
                    rest.trim().is_empty(),
                    "fixed Windows command parser returned unexpected trailing data"
                );
                let trimmed = line.trim().to_owned();
                self.cursor = guard.snapshot();
                self.requests += 1;
                drop(guard);
                let value: serde_json::Value = serde_json::from_str(&trimmed)?;
                ensure!(
                    value.is_object(),
                    "fixed Windows command parser returned invalid data"
                );
                return Ok(value);
            }
            if guard.readers == 0 {
                bail!("fixed Windows command parser exited before returning a response");
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                bail!("fixed Windows command parser timed out");
            };
            let wait_for = remaining.min(Duration::from_millis(50));
            let (next, _) = self.output.changed.wait_timeout(guard, wait_for).unwrap();
            guard = next;
            if guard.streams[0].bytes == base_stdout && self.child.poll_end()?.is_some() {
                if guard.readers == 0 {
                    bail!("fixed Windows command parser exited before returning a response");
                }
            }
        }
    }

    fn should_recycle(&self) -> bool {
        self.requests >= MAX_PERSISTENT_AST_REQUESTS
            || self
                .output
                .buffer
                .lock()
                .is_ok_and(|b| b.bytes >= MAX_PERSISTENT_AST_BUFFER)
    }
}

impl Drop for PersistentAstWorker {
    fn drop(&mut self) {
        self.output.closing.store(true, Ordering::Release);
        let _ = self.child.request_stop(false);
    }
}

fn ast_worker_slot() -> &'static std::sync::Mutex<Option<PersistentAstWorker>> {
    static SLOT: std::sync::OnceLock<std::sync::Mutex<Option<PersistentAstWorker>>> =
        std::sync::OnceLock::new();
    SLOT.get_or_init(|| std::sync::Mutex::new(None))
}

pub(super) fn shutdown_ast_worker() {
    if let Ok(mut guard) = ast_worker_slot().lock() {
        guard.take();
    }
}

// Parse command text in a fixed trusted System32 PowerShell process.
// The embedded script is the exact proven parser worker and never evaluates
// input; the request crosses stdin only as bounded JSON, never as code or a
// selected executable. Reuses a single owned Job-bound persistent worker per
// root to avoid paying ~250ms PowerShell cold-start latency on every command,
// failing closed and respawning cleanly on any error or bound violation.
pub(super) fn parse_os_user_command(root: &Path, source: &str) -> Result<serde_json::Value> {
    ensure!(
        !source.trim().is_empty()
            && source.len() <= 32 * 1024
            && !source
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n')),
        "command outside verified Windows parser bounds"
    );
    let shell_root = powershell_cwd(root)?;
    let mut guard = ast_worker_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut reused = false;
    let needs_spawn = match guard.as_mut() {
        Some(worker) => {
            if worker.root == shell_root && worker.is_alive() {
                reused = true;
                false
            } else {
                guard.take();
                true
            }
        }
        None => true,
    };
    if needs_spawn {
        *guard = Some(PersistentAstWorker::spawn(root, shell_root.clone())?);
    }
    let attempt = guard.as_mut().unwrap().parse(source);
    match attempt {
        Ok(value) => {
            if guard
                .as_ref()
                .is_some_and(PersistentAstWorker::should_recycle)
            {
                guard.take();
            }
            Ok(value)
        }
        Err(err) => {
            // Always destroy the failed worker's owned Job immediately.
            guard.take();
            if reused {
                // Retry once on a fresh worker in case the reused worker exited
                // or hit a pipe tear between calls.
                let mut fresh = PersistentAstWorker::spawn(root, shell_root)?;
                let value = fresh.parse(source)?;
                if !fresh.should_recycle() {
                    *guard = Some(fresh);
                }
                Ok(value)
            } else {
                Err(err)
            }
        }
    }
}

impl OwnedChild {
    pub(super) fn exit_waiter(&self) -> Option<impl Fn() -> Result<bool> + Send + 'static + use<>> {
        let process = self.process.try_clone().ok()?;
        Some(move || wait(&process, 50))
    }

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
pub(super) fn system_list_os_user() -> Result<serde_json::Value> {
    let snap = handle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })
        .context("create Windows process snapshot")?;
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut rows = Vec::new();
    let mut items = Vec::new();
    if unsafe { Process32FirstW(raw(&snap), &mut entry) } != 0 {
        loop {
            let pid = entry.th32ProcessID;
            let nul = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
            let mem_mb = query_process_memory_mb(pid);
            let mem_display = match mem_mb {
                Some(mb) => format!("{mb:.1}MB"),
                None => "N/A".to_owned(),
            };
            rows.push(format!(
                "PID: {pid}, Command: {name}, CPU: N/A, Memory: {mem_display}"
            ));
            items.push(serde_json::json!({
                "pid": pid,
                "command": name,
                "memoryMb": mem_mb.map(|mb| (mb * 10.0).round() / 10.0),
            }));
            if rows.len() >= 1000 {
                break;
            }
            if unsafe { Process32NextW(raw(&snap), &mut entry) } == 0 {
                break;
            }
        }
    }
    Ok(serde_json::json!({
        "content": [{"type": "text", "text": rows.join("\n")}],
        "structuredContent": {"scope": "system", "processes": items},
    }))
}

fn query_process_memory_mb(pid: u32) -> Option<f64> {
    if pid == 0 {
        return None;
    }
    let proc = handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }).ok()?;
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            raw(&proc),
            &mut counters,
            size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    };
    (ok != 0).then_some(counters.WorkingSetSize as f64 / (1024.0 * 1024.0))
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
    #[test]
    fn windows_exit_waiter_preserves_real_cmd_status() -> Result<()> {
        let temp = Temp::new();
        let root = temp.0.canonicalize()?;
        let mut spawned = spawn_os_user(&root, &root, "cmd.exe", "exit /b 17")?;
        let signaled = spawned
            .child
            .exit_waiter()
            .context("duplicate process handle")?;
        until(|| signaled().unwrap());
        let mut status = None;
        until(|| {
            status = spawned.child.poll_end().unwrap();
            status.is_some()
        });
        assert_eq!(status.unwrap().code(), Some(17));
        Ok(())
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

    #[test]
    fn native_windows_system_list_and_persistent_ast_worker() {
        let listed = system_list_os_user().unwrap();
        assert_eq!(listed["structuredContent"]["scope"], "system");
        let self_pid = std::process::id();
        let text = listed["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains(&format!("PID: {self_pid},")),
            "expected current PID {self_pid} in system process list"
        );

        let temp = Temp::new();
        // First parse warms the persistent worker; subsequent parses reuse it
        // without spawning a new PowerShell process each time.
        let t0 = Instant::now();
        let first = parse_os_user_command(&temp.0, "Write-Output 'hello'").unwrap();
        let cold_ms = t0.elapsed().as_millis();
        assert_eq!(first["errors"].as_u64(), Some(0));

        let t1 = Instant::now();
        for i in 0..10 {
            let cmd = format!("Write-Output 'item_{i}'");
            let parsed = parse_os_user_command(&temp.0, &cmd).unwrap();
            assert_eq!(parsed["errors"].as_u64(), Some(0));
        }
        let warm_avg_ms = t1.elapsed().as_secs_f64() * 1000.0 / 10.0;
        println!(
            "PASS persistent Windows AST worker: cold={cold_ms}ms, warm_avg={warm_avg_ms:.2}ms"
        );
        // Malformed/oversized input fails closed without breaking subsequent calls.
        assert!(parse_os_user_command(&temp.0, "Write-Output \x07").is_err());
        let after = parse_os_user_command(&temp.0, "Get-ChildItem").unwrap();
        assert_eq!(after["errors"].as_u64(), Some(0));
        shutdown_ast_worker();
    }
}
