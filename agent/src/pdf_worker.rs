// Keep untrusted PDF parsing out of the long-lived agent. Only bounded,
// already-authorized bytes enter this internal mode, never paths or credentials.
// Resource/process isolation, not a complete sandbox against native code execution.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{Read, Write};

const MIB: usize = 1024 * 1024;
const MAX_INPUT: usize = 7 * MIB;
const MAX_OUTPUT: usize = 2 * MIB;
pub const MODE: &str = "--internal-pdf-worker";

// The local public tool matches the frozen adapter. Other callers,
// including URL reads and existing internal requests, keep their prior format.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub(crate) enum PdfReadPresentation {
    #[default]
    EmbeddedInfo,
    LegacyLocal,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
enum Request {
    ValidateImage {
        format: String,
        bytes: String,
    },
    ExcelMetadata {
        bytes: String,
    },
    DocxMetadata {
        bytes: String,
    },
    OfficeSearch {
        format: String,
        bytes: String,
        pattern: String,
        insensitive: bool,
        max: usize,
    },
    CollectImages {
        markdown: String,
        options: Value,
        insert: Value,
    },
    Generate {
        markdown: String,
        options: Value,
        assets: Vec<String>,
    },
    Read {
        pdf: String,
        offset: i64,
        length: u64,
        #[serde(default)]
        presentation: PdfReadPresentation,
    },
    Metadata {
        pdf: String,
    },
    Modify {
        pdf: String,
        operations: Vec<Value>,
        options: Value,
        sources: Vec<String>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", deny_unknown_fields)]
enum Response {
    Ok { result: Value },
    Error { message: String },
}

// Count exactly the serde_json worker envelope without creating a second
// large serialized response. The existing entry() output limit remains
// authoritative; a speculative local blank LF is simply not applied if it
// would move a previously successful result over that limit.
#[derive(Serialize)]
#[serde(tag = "status")]
enum BorrowedResponse<'a> {
    Ok { result: &'a Value },
}

struct ResponseSize(usize);
impl Write for ResponseSize {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .filter(|n| *n <= MAX_OUTPUT)
            .ok_or_else(|| std::io::Error::other("PDF worker output limit"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn blank_response_has_room(result: &Value, growth: usize) -> bool {
    let mut size = ResponseSize(0);
    serde_json::to_writer(&mut size, &BorrowedResponse::Ok { result }).is_ok()
        && size.0.checked_add(growth).is_some_and(|n| n <= MAX_OUTPUT)
}

fn encode(bytes: &[u8]) -> Result<String> {
    ensure!(bytes.len() <= MIB, "PDF input exceeds preview limit");
    Ok(STANDARD.encode(bytes))
}
fn decode(encoded: &str) -> Result<Vec<u8>> {
    ensure!(
        encoded.len() <= MIB.div_ceil(3) * 4,
        "encoded PDF exceeds preview limit"
    );
    let bytes = STANDARD.decode(encoded)?;
    ensure!(bytes.len() <= MIB, "PDF input exceeds preview limit");
    Ok(bytes)
}

#[cfg(target_os = "linux")]
fn limits() -> std::io::Result<()> {
    // Applied in the child before exec, then again before reading input when
    // directly invoked. No ambient privilege elevation, dumps or file output.
    for (resource, current, max) in [
        (libc::RLIMIT_AS, 256 * MIB as u64, 256 * MIB as u64),
        (libc::RLIMIT_CPU, 3, 4),
        (libc::RLIMIT_CORE, 0, 0),
        (libc::RLIMIT_FSIZE, 0, 0),
        (libc::RLIMIT_NOFILE, 32, 32),
        (libc::RLIMIT_NPROC, 0, 0),
    ] {
        // Preserve an already stricter inherited limit.
        let mut inherited = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(resource, &mut inherited) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let max = inherited.rlim_max.min(max as libc::rlim_t);
        let current = inherited.rlim_cur.min(current as libc::rlim_t).min(max);
        let r = libc::rlimit {
            rlim_cur: current,
            rlim_max: max,
        };
        if unsafe { libc::setrlimit(resource, &r) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn limits() -> std::io::Result<()> {
    // Apply POSIX resource bounds safe with macOS dyld shared cache (avoiding
    // 256 MiB RLIMIT_AS which breaks dyld virtual address mapping on arm64).
    for (resource, current, max) in [
        (libc::RLIMIT_CPU, 3u64, 4u64),
        (libc::RLIMIT_CORE, 0, 0),
        (libc::RLIMIT_FSIZE, 0, 0),
        (libc::RLIMIT_NOFILE, 64, 64),
    ] {
        let mut inherited = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(resource, &mut inherited) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let max = inherited.rlim_max.min(max as libc::rlim_t);
        let current = inherited.rlim_cur.min(current as libc::rlim_t).min(max);
        let r = libc::rlimit {
            rlim_cur: current,
            rlim_max: max,
        };
        if unsafe { libc::setrlimit(resource, &r) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn execute(request: Request) -> Result<Value> {
    match request {
        Request::ValidateImage { format, bytes } => {
            crate::image_write::validate(&format, &decode(&bytes)?)?;
            Ok(Value::Bool(true))
        }
        Request::ExcelMetadata { bytes } => {
            Ok(json!(crate::excel_read::metadata(&decode(&bytes)?)?))
        }
        Request::DocxMetadata { bytes } => crate::docx_edit::metadata(&decode(&bytes)?),
        Request::OfficeSearch {
            format,
            bytes,
            pattern,
            insensitive,
            max,
        } => Ok(json!(crate::office_search::extract(
            &format,
            &decode(&bytes)?,
            &pattern,
            insensitive,
            max
        )?)),
        Request::CollectImages {
            markdown,
            options,
            insert,
        } => Ok(json!(crate::pdf_markdown_images::references(
            &markdown, &options, &insert
        )?)),
        Request::Generate {
            markdown,
            options,
            assets,
        } => {
            ensure!(
                assets.len() <= crate::pdf_markdown_images::MAX_IMAGES,
                "PDF image count limit"
            );
            let decoded = assets
                .iter()
                .map(|v| decode(v))
                .collect::<Result<Vec<_>>>()?;
            Ok(json!(encode(&crate::pdf_markdown::generate_with_assets(
                &markdown,
                &options,
                None,
                &Value::Null,
                &decoded
            )?)?))
        }
        Request::Read {
            pdf,
            offset,
            length,
            presentation,
        } => crate::documents::pdf_read_local(
            &decode(&pdf)?,
            &json!({"offset":offset,"length":length}),
            presentation,
        ),
        Request::Metadata { pdf } => crate::documents::pdf_metadata_local(&decode(&pdf)?),
        Request::Modify {
            pdf,
            operations,
            options,
            sources,
        } => {
            ensure!(
                operations.len() <= 100 && sources.len() <= 100,
                "too many PDF operations"
            );
            let pdf = decode(&pdf)?;
            let mut input_size = pdf.len();
            let mut decoded = Vec::with_capacity(sources.len());
            for source in sources {
                let bytes = decode(&source)?;
                input_size += bytes.len();
                ensure!(
                    input_size <= 4 * MIB,
                    "total PDF input exceeds preview limit"
                );
                decoded.push(bytes);
            }
            let bytes = crate::documents::modify_pdf_local(&pdf, &operations, &options, |index| {
                // The parent replaces authorized source paths with opaque indices.
                let index = index.parse::<usize>()?;
                decoded
                    .get(index)
                    .cloned()
                    .context("invalid PDF source index")
            })?;
            Ok(json!(encode(&bytes)?))
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn entry() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "PDF worker must be non-root"
    );
    limits()?;
    let mut input = Vec::new();
    std::io::stdin()
        .lock()
        .take((MAX_INPUT + 1) as u64)
        .read_to_end(&mut input)?;
    ensure!(input.len() <= MAX_INPUT, "PDF worker input limit");
    let response = match serde_json::from_slice::<Request>(&input)
        .context("invalid PDF worker request")
        .and_then(execute)
    {
        Ok(result) => Response::Ok { result },
        Err(e) => Response::Error {
            message: format!("{e:#}").chars().take(1024).collect(),
        },
    };
    let encoded = serde_json::to_vec(&response)?;
    ensure!(encoded.len() <= MAX_OUTPUT, "PDF worker output limit");
    std::io::stdout().lock().write_all(&encoded)?;
    Ok(())
}

#[cfg(windows)]
pub fn entry() -> Result<()> {
    let mut input = Vec::new();
    std::io::stdin()
        .lock()
        .take((MAX_INPUT + 1) as u64)
        .read_to_end(&mut input)?;
    ensure!(input.len() <= MAX_INPUT, "PDF worker input limit");
    let response = match serde_json::from_slice::<Request>(&input)
        .context("invalid PDF worker request")
        .and_then(execute)
    {
        Ok(result) => Response::Ok { result },
        Err(e) => Response::Error {
            message: format!("{e:#}").chars().take(1024).collect(),
        },
    };
    let encoded = serde_json::to_vec(&response)?;
    ensure!(encoded.len() <= MAX_OUTPUT, "PDF worker output limit");
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&encoded)?;
    stdout.flush()?;
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn entry() -> Result<()> {
    bail!("PDF worker isolation is unsupported on this platform")
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn run(request: Request) -> Result<Value> {
    run_controlled(request, std::time::Duration::from_secs(6), &|| false)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_controlled(
    request: Request,
    duration: std::time::Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<Value> {
    use std::{
        os::unix::process::CommandExt,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "PDF worker must be non-root"
    );
    let input = serde_json::to_vec(&request)?;
    ensure!(input.len() <= MAX_INPUT, "PDF worker input limit");
    // Only the same installed executable is launched, not user-supplied paths.
    // The child does not inherit the relay token, environment or working directory.
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg(MODE)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // setrlimit/prctl are async-signal-safe syscalls; no allocation in pre_exec.
    unsafe {
        cmd.pre_exec(limits);
    }
    let until = Instant::now() + duration.min(Duration::from_secs(6));
    let output = transfer_child(
        WorkerChild(cmd.spawn().context("start bounded PDF worker")?),
        &input,
        until,
        cancelled,
    )?;
    match serde_json::from_slice::<Response>(&output).context("invalid PDF worker response")? {
        Response::Ok { result } => Ok(result),
        Response::Error { message } => bail!("{message}"),
    }
}

#[cfg(windows)]
fn new_worker_job() -> Result<std::os::windows::io::OwnedHandle> {
    use std::{
        mem::size_of_val,
        os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
        ptr::null,
    };
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_PROCESS_TIME,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
    };
    let raw_job = unsafe { CreateJobObjectW(null(), null()) };
    if raw_job.is_null() || raw_job == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error()).context("create PDF worker Job object");
    }
    let job = unsafe { OwnedHandle::from_raw_handle(raw_job) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_PROCESS_TIME;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    // 4 seconds user CPU limit in 100-nanosecond ticks (matches Linux RLIMIT_CPU).
    limits.BasicLimitInformation.PerProcessUserTimeLimit = 4 * 10_000_000;
    limits.ProcessMemoryLimit = 256 * MIB;
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error()).context("configure PDF worker Job limits");
    }
    Ok(job)
}

#[cfg(windows)]
struct WindowsWorkerChild {
    child: std::process::Child,
    job: std::os::windows::io::OwnedHandle,
}

#[cfg(windows)]
impl WindowsWorkerChild {
    fn terminate(&mut self) {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        unsafe {
            let _ = TerminateJobObject(self.job.as_raw_handle(), 1);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(windows)]
impl Drop for WindowsWorkerChild {
    fn drop(&mut self) {
        self.terminate();
    }
}

#[cfg(windows)]
fn run_controlled(
    request: Request,
    duration: std::time::Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<Value> {
    use std::{
        os::windows::{io::AsRawHandle, process::CommandExt},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    use windows_sys::Win32::System::{
        JobObjects::AssignProcessToJobObject, Threading::CREATE_NO_WINDOW,
    };
    let input = serde_json::to_vec(&request)?;
    ensure!(input.len() <= MAX_INPUT, "PDF worker input limit");
    let job = new_worker_job()?;
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(&exe);
    cmd.arg(MODE)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    // Keep only trusted SystemRoot for Windows system DLL loading; never pass
    // user credentials, relay tokens, or ambient PATH.
    if let Some(sysroot) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", &sysroot);
        cmd.current_dir(&sysroot);
    } else if let Some(parent) = exe.parent() {
        cmd.current_dir(parent);
    }
    let mut child = cmd.spawn().context("start bounded PDF worker")?;
    // Assign to the resource-limited Job Object before sending any untrusted
    // input bytes over stdin (child blocks on stdin until we write).
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
        let err = std::io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(err).context("assign PDF worker to Job object");
    }
    let until = Instant::now() + duration.min(Duration::from_secs(6));
    let output =
        transfer_child_windows(WindowsWorkerChild { child, job }, &input, until, cancelled)?;
    match serde_json::from_slice::<Response>(&output).context("invalid PDF worker response")? {
        Response::Ok { result } => Ok(result),
        Response::Error { message } => bail!("{message}"),
    }
}

#[cfg(windows)]
fn transfer_child_windows(
    worker: WindowsWorkerChild,
    input: &[u8],
    until: std::time::Instant,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>> {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    };
    let oversized = AtomicBool::new(false);
    std::thread::scope(|scope| {
        // Bind worker inside the scope closure so its Drop terminates the Job
        // before std::thread::scope joins the pipe threads on any early return.
        let mut worker = worker;
        let mut stdin = worker.child.stdin.take().context("PDF worker stdin")?;
        let mut stdout = worker.child.stdout.take().context("PDF worker stdout")?;
        let writer = scope.spawn(move || -> std::io::Result<usize> {
            let mut sent = 0usize;
            while sent < input.len() {
                match stdin.write(&input[sent..(sent + 32 * 1024).min(input.len())]) {
                    Ok(0) => break,
                    Ok(n) => sent += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => break,
                    Err(e) => return Err(e),
                }
            }
            let _ = stdin.flush();
            drop(stdin);
            Ok(sent)
        });
        let oversized_ref = &oversized;
        let reader = scope.spawn(move || -> Result<Vec<u8>> {
            let mut output = Vec::new();
            let mut block = [0u8; 32 * 1024];
            loop {
                match stdout.read(&mut block) {
                    Ok(0) => break,
                    Ok(n) => {
                        if output.len() + n > MAX_OUTPUT {
                            oversized_ref.store(true, Ordering::Release);
                            drop(stdout);
                            bail!("PDF worker output limit");
                        }
                        output.extend_from_slice(&block[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(output)
        });
        let mut status = None;
        while Instant::now() < until {
            if cancelled() {
                worker.terminate();
                bail!("document worker cancelled");
            }
            if oversized.load(Ordering::Acquire) {
                worker.terminate();
                bail!("PDF worker output limit");
            }
            if let Some(exit) = worker.child.try_wait()? {
                status = Some(exit);
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let Some(status) = status else {
            worker.terminate();
            bail!("PDF worker exceeded wall time limit");
        };
        let sent = writer
            .join()
            .map_err(|_| anyhow::anyhow!("PDF worker stdin thread panicked"))??;
        let output = reader
            .join()
            .map_err(|_| anyhow::anyhow!("PDF worker stdout thread panicked"))??;
        ensure!(
            status.success() && sent == input.len(),
            "PDF worker terminated (invalid PDF or resource limit)"
        );
        Ok(output)
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct WorkerChild(std::process::Child);
#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for WorkerChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// No user-supplied executable reaches this helper: production callers create
// only the same agent's internal worker. Unit tests use a harmless local sleep.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn transfer_child(
    mut child: WorkerChild,
    input: &[u8],
    until: std::time::Instant,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>> {
    use std::{
        os::fd::AsRawFd,
        time::{Duration, Instant},
    };
    let mut writer = Some(child.0.stdin.take().context("PDF worker stdin")?);
    let mut reader = child.0.stdout.take().context("PDF worker stdout")?;
    // Drive both pipes nonblocking, so neither an input stall nor a full output
    // pipe can bypass the wall deadline. The guard always kills/reaps on errors.
    for fd in [writer.as_ref().unwrap().as_raw_fd(), reader.as_raw_fd()] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        ensure!(
            flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0,
            "configure PDF worker pipes"
        );
    }
    let mut sent = 0;
    let mut output = Vec::new();
    let mut eof = false;
    let mut block = [0u8; 32 * 1024];
    let mut status = None;
    while Instant::now() < until {
        ensure!(!cancelled(), "document worker cancelled");
        if let Some(w) = writer.as_mut() {
            match w.write(&input[sent..(sent + block.len()).min(input.len())]) {
                Ok(n) => {
                    sent += n;
                    if sent == input.len() {
                        writer = None;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                    writer = None;
                }
                Err(e) => return Err(e.into()),
            }
        }
        if !eof {
            match reader.read(&mut block) {
                Ok(0) => eof = true,
                Ok(n) => {
                    ensure!(output.len() + n <= MAX_OUTPUT, "PDF worker output limit");
                    output.extend_from_slice(&block[..n]);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        if status.is_none() {
            status = child.0.try_wait()?;
        }
        if eof && status.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let status = status
        .filter(|_| eof)
        .context("PDF worker exceeded wall time limit")?;
    ensure!(
        status.success() && sent == input.len(),
        "PDF worker terminated (invalid PDF or resource limit)"
    );
    Ok(output)
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    #[test]
    fn cancelled_document_child_is_killed_and_reaped() {
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        let child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        let start = Instant::now();
        let result = transfer_child(
            WorkerChild(child),
            b"small",
            start + Duration::from_secs(6),
            &|| start.elapsed() > Duration::from_millis(30),
        );
        assert!(result.unwrap_err().to_string().contains("cancelled"));
        assert!(start.elapsed() < Duration::from_secs(2));
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }
    #[test]
    fn stalled_child_has_wall_deadline_and_is_reaped() {
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        let child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        let start = Instant::now();
        let input = vec![0u8; MIB];
        let result = transfer_child(
            WorkerChild(child),
            &input,
            start + Duration::from_millis(150),
            &|| false,
        );
        assert!(result.unwrap_err().to_string().contains("wall time limit"));
        assert!(start.elapsed() < Duration::from_secs(3));
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn windows_worker_job_creation_and_cancel_cleanup() {
        use std::{
            os::windows::{io::AsRawHandle, process::CommandExt},
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        use windows_sys::Win32::System::{
            JobObjects::AssignProcessToJobObject, Threading::CREATE_NO_WINDOW,
        };
        let job = new_worker_job().unwrap();
        let child = Command::new("ping.exe")
            .args(["-n", "30", "127.0.0.1"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        assert_ne!(
            unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) },
            0
        );
        let start = Instant::now();
        let err = transfer_child_windows(
            WindowsWorkerChild { child, job },
            b"small",
            start + Duration::from_secs(6),
            &|| start.elapsed() > Duration::from_millis(30),
        )
        .unwrap_err();
        assert!(err.to_string().contains("cancelled"), "{err:#}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn run(_: Request) -> Result<Value> {
    bail!("PDF worker isolation is unsupported on this platform")
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn run_controlled(_: Request, _: std::time::Duration, _: &dyn Fn() -> bool) -> Result<Value> {
    bail!("document worker isolation is unsupported on this platform")
}

pub(crate) fn office_search(
    format: &str,
    bytes: &[u8],
    pattern: &str,
    insensitive: bool,
    max: usize,
    duration: std::time::Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<crate::office_search::Hits> {
    let result = run_controlled(
        Request::OfficeSearch {
            format: format.to_owned(),
            bytes: encode(bytes)?,
            pattern: pattern.to_owned(),
            insensitive,
            max,
        },
        duration,
        cancelled,
    )?;
    let hits: crate::office_search::Hits =
        serde_json::from_value(result).context("invalid Office search worker result")?;
    ensure!(
        hits.rows.len() <= max
            && hits
                .rows
                .iter()
                .all(|r| r.line > 0 && r.suffix.len() <= 1024 && r.text.chars().count() <= 101),
        "invalid Office search worker rows"
    );
    Ok(hits)
}

pub fn read(bytes: &[u8], args: &Value) -> Result<Value> {
    read_with_presentation(bytes, args, PdfReadPresentation::EmbeddedInfo)
}

pub(crate) fn read_local_display(bytes: &[u8], args: &Value) -> Result<Value> {
    read_with_presentation(bytes, args, PdfReadPresentation::LegacyLocal)
}

fn read_with_presentation(
    bytes: &[u8],
    args: &Value,
    presentation: PdfReadPresentation,
) -> Result<Value> {
    let mut result = run(Request::Read {
        pdf: encode(bytes)?,
        offset: args["offset"].as_i64().unwrap_or(0),
        length: args["length"].as_u64().unwrap_or(1000),
        presentation,
    })?;
    // Keep the user path in the parent; only substitute the display header.
    let summary = result["content"][0]["text"]
        .as_str()
        .context("missing PDF summary")?;
    let suffix = summary
        .strip_prefix("PDF file: URL")
        .context("invalid PDF summary")?;
    let path = args["path"].as_str().unwrap_or("URL");
    ensure!(path.len() <= 8192, "PDF path display limit");
    result["content"][0]["text"] = json!(format!("PDF file: {path}{suffix}"));
    Ok(result)
}

pub(crate) fn validate_image(format: &str, bytes: &[u8]) -> Result<()> {
    ensure!(
        run(Request::ValidateImage {
            format: format.to_owned(),
            bytes: encode(bytes)?,
        })? == Value::Bool(true),
        "invalid image validation response"
    );
    Ok(())
}

pub(crate) fn excel_metadata(bytes: &[u8]) -> Result<Vec<Value>> {
    let result = run(Request::ExcelMetadata {
        bytes: encode(bytes)?,
    })?;
    serde_json::from_value(result).context("invalid Excel metadata worker response")
}
pub(crate) fn docx_metadata(bytes: &[u8]) -> Result<Value> {
    run(Request::DocxMetadata {
        bytes: encode(bytes)?,
    })
}
pub fn metadata(bytes: &[u8]) -> Result<Value> {
    run(Request::Metadata {
        pdf: encode(bytes)?,
    })
}

fn collect_images(markdown: &str, options: &Value, insert: &Value) -> Result<Vec<String>> {
    ensure!(markdown.len() <= 100_000, "PDF markdown input limit");
    // Fast path for documents with no possible Markdown image syntax. The
    // renderer still checks its parsed reference count against supplied bytes.
    if !markdown.contains("![") {
        return Ok(vec![]);
    }
    let result = run(Request::CollectImages {
        markdown: markdown.to_owned(),
        options: options.clone(),
        insert: insert.clone(),
    })?;
    let paths: Vec<String> =
        serde_json::from_value(result).context("invalid PDF image reference response")?;
    ensure!(
        paths.len() <= crate::pdf_markdown_images::MAX_IMAGES,
        "PDF image reference limit"
    );
    Ok(paths)
}
pub fn generate(
    markdown: &str,
    options: &Value,
    read_image: impl Fn(&str) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let mut assets = Vec::new();
    let mut total = 0usize;
    for reference in collect_images(markdown, options, &Value::Null)? {
        let bytes = read_image(&reference)?;
        total = total
            .checked_add(bytes.len())
            .context("PDF asset byte overflow")?;
        ensure!(
            total <= crate::pdf_markdown_images::MAX_ASSET_BYTES,
            "PDF asset byte limit"
        );
        assets.push(encode(&bytes)?);
    }
    let result = run(Request::Generate {
        markdown: markdown.to_owned(),
        options: options.clone(),
        assets,
    })?;
    decode(result.as_str().context("invalid PDF worker output")?)
}

pub fn modify(
    bytes: &[u8],
    ops: &[Value],
    options: &Value,
    read_source: impl Fn(&str) -> Result<Vec<u8>>,
    read_image: impl Fn(&str) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    ensure!(ops.len() <= 100, "too many PDF operations");
    let mut total = bytes.len();
    let mut operations = Vec::new();
    let mut sources = Vec::new();
    let mut image_count = 0usize;
    for op in ops {
        match op["type"].as_str() {
            Some("delete") => {
                operations.push(json!({"type":"delete","pageIndexes":op["pageIndexes"]}))
            }
            Some("insert") => {
                let md = op["markdown"].as_str();
                let src = op["sourcePdfPath"].as_str();
                ensure!(
                    md.is_some() != src.is_some(),
                    "insert requires exactly one markdown or sourcePdfPath"
                );
                let mut item = json!({"type":"insert","pageIndex":op["pageIndex"]});
                if let Some(md) = md {
                    ensure!(md.len() <= 100_000, "PDF markdown input limit");
                    item["markdown"] = json!(md);
                    item["pdfOptions"] = op["pdfOptions"].clone();
                    let mut ids = Vec::new();
                    for reference in collect_images(md, options, &op["pdfOptions"])? {
                        image_count += 1;
                        ensure!(
                            image_count <= crate::pdf_markdown_images::MAX_IMAGES,
                            "PDF insert total image asset limit"
                        );
                        let data = read_image(&reference)?;
                        total = total
                            .checked_add(data.len())
                            .context("PDF input size overflow")?;
                        ensure!(total <= 4 * MIB, "total PDF input exceeds preview limit");
                        ids.push(sources.len().to_string());
                        sources.push(encode(&data)?);
                    }
                    item["imageSources"] = json!(ids);
                } else if let Some(src) = src {
                    let data = read_source(src)?;
                    total = total
                        .checked_add(data.len())
                        .context("PDF input size overflow")?;
                    ensure!(total <= 4 * MIB, "total PDF input exceeds preview limit");
                    item["sourcePdfPath"] = json!(sources.len().to_string());
                    sources.push(encode(&data)?);
                }
                operations.push(item);
            }
            _ => bail!("unsupported PDF operation"),
        }
    }
    let result = run(Request::Modify {
        pdf: encode(bytes)?,
        operations,
        options: options.clone(),
        sources,
    })?;
    let bytes = decode(result.as_str().context("invalid PDF worker output")?)?;
    ensure!(
        bytes.starts_with(b"%PDF-"),
        "invalid PDF worker output signature"
    );
    Ok(bytes)
}

#[cfg(test)]
mod presentation_tests {
    use super::*;

    #[test]
    fn read_presentation_defaults_to_previous_worker_behavior() {
        let old = r#"{"op":"Read","pdf":"","offset":0,"length":0}"#;
        let request = serde_json::from_str::<Request>(old).unwrap();
        assert!(matches!(
            request,
            Request::Read {
                presentation: PdfReadPresentation::EmbeddedInfo,
                ..
            }
        ));
        let local = r#"{"op":"Read","pdf":"","offset":0,"length":0,"presentation":"LegacyLocal"}"#;
        assert!(matches!(
            serde_json::from_str::<Request>(local).unwrap(),
            Request::Read {
                presentation: PdfReadPresentation::LegacyLocal,
                ..
            }
        ));
        let invalid = r#"{"op":"Read","pdf":"","offset":0,"length":0,"presentation":"unexpected"}"#;
        assert!(serde_json::from_str::<Request>(invalid).is_err());
    }
}

#[cfg(test)]
mod blank_output_size_tests {
    use super::*;

    #[test]
    fn exact_worker_envelope_counts_escaped_text_and_limit() {
        let fixture = json!({"content":[{"type":"text","text":"中文🙂 \n\r\t\u{0000} \"\\"},{"type":"image","mimeType":"image/webp","data":"YWJj"}]});
        let expected = serde_json::to_vec(&Response::Ok {
            result: fixture.clone(),
        })
        .unwrap();
        let mut counted = ResponseSize(0);
        serde_json::to_writer(&mut counted, &BorrowedResponse::Ok { result: &fixture }).unwrap();
        assert_eq!(counted.0, expected.len());

        for exact in [MAX_OUTPUT - 1, MAX_OUTPUT, MAX_OUTPUT + 1] {
            let skeleton = json!({"content":[{"type":"text","text":""}]});
            let base = serde_json::to_vec(&Response::Ok { result: skeleton })
                .unwrap()
                .len();
            let value = json!({"content":[{"type":"text","text":"x".repeat(exact - base)}]});
            assert_eq!(
                serde_json::to_vec(&Response::Ok {
                    result: value.clone()
                })
                .unwrap()
                .len(),
                exact
            );
            for growth in 0..=2 {
                assert_eq!(
                    blank_response_has_room(&value, growth),
                    exact + growth <= MAX_OUTPUT
                );
            }
        }
        // Small raw size can still exceed the serialized bound after escaping.
        let escaped = json!({"content":[{"type":"text","text":"\u{0000}".repeat(400_000)}]});
        assert!(!blank_response_has_room(&escaped, 0));
    }
}
