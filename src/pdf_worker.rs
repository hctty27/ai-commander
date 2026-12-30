// Keep untrusted PDF parsing out of the long-lived agent. Only bounded,
// already-authorized bytes enter this internal mode, never paths or credentials.
// Resource/process isolation, not a complete sandbox against native code execution.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{Read, Write};

const MIB: usize = 1024 * 1024;
const MAX_OPT_IN_FILE_BYTES: usize = 32 * MIB;
const MAX_INPUT: usize = 48 * MIB;
const MAX_OUTPUT: usize = 2 * MIB;
const BATCH_MAGIC: &[u8; 4] = b"PB01";
const MAX_BATCH_REQUESTS: usize = 64;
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
        #[serde(default)]
        max_bytes: Option<usize>,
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
    encode_bounded(bytes, MIB)
}
fn encode_bounded(bytes: &[u8], max_bytes: usize) -> Result<String> {
    let cap = max_bytes.min(MAX_OPT_IN_FILE_BYTES);
    ensure!(bytes.len() <= cap, "PDF input exceeds preview limit");
    Ok(STANDARD.encode(bytes))
}
fn decode(encoded: &str) -> Result<Vec<u8>> {
    decode_bounded(encoded, MIB)
}
fn decode_bounded(encoded: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let cap = max_bytes.min(MAX_OPT_IN_FILE_BYTES);
    ensure!(
        encoded.len() <= cap.div_ceil(3) * 4,
        "encoded PDF exceeds preview limit"
    );
    let bytes = STANDARD.decode(encoded)?;
    ensure!(bytes.len() <= cap, "PDF input exceeds preview limit");
    Ok(bytes)
}

#[cfg(target_os = "linux")]
fn set_rlimit_capped(resource: libc::c_int, current: u64, max: u64) -> std::io::Result<()> {
    // libc uses different resource argument signedness on GNU and musl;
    // cast only the platform-provided RLIMIT_* constants at the FFI boundary.
    // Preserve an already stricter inherited limit.
    let mut inherited = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(resource as _, &mut inherited) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let max = inherited.rlim_max.min(max as libc::rlim_t);
    let current = inherited.rlim_cur.min(current as libc::rlim_t).min(max);
    let r = libc::rlimit {
        rlim_cur: current,
        rlim_max: max,
    };
    if unsafe { libc::setrlimit(resource as _, &r) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn limits_non_cpu() -> std::io::Result<()> {
    // Applied in the child before exec, then again before reading input when
    // directly invoked. No ambient privilege elevation, dumps or file output.
    for (resource, current, max) in [
        (libc::RLIMIT_AS, 256 * MIB as u64, 256 * MIB as u64),
        (libc::RLIMIT_CORE, 0, 0),
        (libc::RLIMIT_FSIZE, 0, 0),
        (libc::RLIMIT_NOFILE, 32, 32),
        (libc::RLIMIT_NPROC, 0, 0),
    ] {
        set_rlimit_capped(resource as libc::c_int, current, max)?;
    }
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn limits() -> std::io::Result<()> {
    limits_non_cpu()?;
    set_rlimit_capped(libc::RLIMIT_CPU as libc::c_int, 3, 4)
}

#[cfg(target_os = "linux")]
fn limits_batch() -> std::io::Result<()> {
    limits_non_cpu()?;
    set_rlimit_capped(libc::RLIMIT_CPU as libc::c_int, 12, 16)
}

#[cfg(target_os = "macos")]
fn set_rlimit_capped(resource: libc::c_int, current: u64, max: u64) -> std::io::Result<()> {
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
    Ok(())
}

#[cfg(target_os = "macos")]
fn limits_non_cpu() -> std::io::Result<()> {
    // Apply POSIX resource bounds safe with macOS dyld shared cache (avoiding
    // 256 MiB RLIMIT_AS which breaks dyld virtual address mapping on arm64).
    for (resource, current, max) in [
        (libc::RLIMIT_CORE, 0, 0),
        (libc::RLIMIT_FSIZE, 0, 0),
        (libc::RLIMIT_NOFILE, 64, 64),
    ] {
        set_rlimit_capped(resource, current, max)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn limits() -> std::io::Result<()> {
    limits_non_cpu()?;
    set_rlimit_capped(libc::RLIMIT_CPU, 3, 4)
}

#[cfg(target_os = "macos")]
fn limits_batch() -> std::io::Result<()> {
    limits_non_cpu()?;
    set_rlimit_capped(libc::RLIMIT_CPU, 12, 16)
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
            max_bytes,
        } => {
            let limit = max_bytes.unwrap_or(MIB).min(MAX_OPT_IN_FILE_BYTES);
            crate::documents::pdf_read_local_bounded(
                &decode_bounded(&pdf, limit)?,
                &json!({"offset":offset,"length":length}),
                presentation,
                limit,
            )
        }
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

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn execute_encoded(input: &[u8]) -> Result<Vec<u8>> {
    let response = match serde_json::from_slice::<Request>(input)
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
    Ok(encoded)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn entry_io<R: Read, W: Write>(
    mut stdin: R,
    mut stdout: W,
    apply_cpu_limit: impl FnOnce(bool) -> std::io::Result<()>,
) -> Result<()> {
    let mut prefix = [0u8; 4];
    let n = read_up_to(&mut stdin, &mut prefix)?;
    if n == 4 && &prefix == BATCH_MAGIC {
        apply_cpu_limit(true)?;
        let mut input = Vec::new();
        for _ in 0..MAX_BATCH_REQUESTS {
            let mut len_buf = [0u8; 4];
            let got = read_up_to(&mut stdin, &mut len_buf)?;
            if got == 0 {
                return Ok(());
            }
            ensure!(got == 4, "truncated PDF worker batch header");
            let len = u32::from_be_bytes(len_buf) as usize;
            ensure!(len > 0 && len <= MAX_INPUT, "PDF worker input limit");
            input.resize(len, 0);
            stdin.read_exact(&mut input)?;
            let encoded = execute_encoded(&input)?;
            stdout.write_all(&(encoded.len() as u32).to_be_bytes())?;
            stdout.write_all(&encoded)?;
            stdout.flush()?;
        }
        return Ok(());
    }
    apply_cpu_limit(false)?;
    let mut input = Vec::with_capacity(n);
    input.extend_from_slice(&prefix[..n]);
    stdin
        .take((MAX_INPUT + 1 - n) as u64)
        .read_to_end(&mut input)?;
    ensure!(input.len() <= MAX_INPUT, "PDF worker input limit");
    let encoded = execute_encoded(&input)?;
    stdout.write_all(&encoded)?;
    stdout.flush()?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn entry() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "PDF worker must be non-root"
    );
    limits_non_cpu()?;
    entry_io(std::io::stdin().lock(), std::io::stdout().lock(), |batch| {
        if batch {
            set_rlimit_capped(libc::RLIMIT_CPU as _, 12, 16)
        } else {
            set_rlimit_capped(libc::RLIMIT_CPU as _, 3, 4)
        }
    })
}

#[cfg(windows)]
pub fn entry() -> Result<()> {
    entry_io(
        std::io::stdin().lock(),
        std::io::stdout().lock(),
        |_| Ok(()),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn entry() -> Result<()> {
    bail!("PDF worker isolation is unsupported on this platform")
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod batch {
    use std::{cell::RefCell, marker::PhantomData};

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use super::PersistentUnixWorker as PlatformWorker;
    #[cfg(windows)]
    use super::PersistentWindowsWorker as PlatformWorker;

    struct BatchSlot {
        depth: usize,
        worker: Option<PlatformWorker>,
    }

    thread_local! {
        static SLOT: RefCell<BatchSlot> = const {
            RefCell::new(BatchSlot {
                depth: 0,
                worker: None,
            })
        };
    }

    pub(crate) struct BatchGuard {
        _not_send: PhantomData<*const ()>,
    }

    impl Drop for BatchGuard {
        fn drop(&mut self) {
            SLOT.with(|slot| {
                let mut slot = slot.borrow_mut();
                slot.depth = slot.depth.saturating_sub(1);
                if slot.depth == 0 {
                    slot.worker.take();
                }
            });
        }
    }

    pub(crate) fn enter() -> BatchGuard {
        SLOT.with(|slot| slot.borrow_mut().depth += 1);
        BatchGuard {
            _not_send: PhantomData,
        }
    }

    pub(super) fn is_active() -> bool {
        SLOT.with(|slot| slot.borrow().depth > 0)
    }

    pub(super) fn take_worker() -> Option<PlatformWorker> {
        SLOT.with(|slot| slot.borrow_mut().worker.take())
    }

    pub(super) fn put_worker(worker: PlatformWorker) {
        SLOT.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.depth > 0 {
                slot.worker = Some(worker);
            }
        });
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod batch {
    pub(crate) struct BatchGuard;
    pub(crate) fn enter() -> BatchGuard {
        BatchGuard
    }
}

pub(crate) fn enter_batch() -> batch::BatchGuard {
    batch::enter()
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn run(request: Request) -> Result<Value> {
    run_controlled(request, std::time::Duration::from_secs(6), &|| false)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct PersistentUnixWorker {
    child: WorkerChild,
    stdin: Option<std::process::ChildStdin>,
    stdout: std::process::ChildStdout,
    header_sent: bool,
    requests: usize,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl PersistentUnixWorker {
    fn spawn() -> Result<Self> {
        use std::{
            os::{fd::AsRawFd, unix::process::CommandExt},
            process::{Command, Stdio},
        };
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg(MODE)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(limits_batch);
        }
        let mut child = WorkerChild(cmd.spawn().context("start bounded PDF worker")?);
        let stdin = child.0.stdin.take().context("PDF worker stdin")?;
        let stdout = child.0.stdout.take().context("PDF worker stdout")?;
        for fd in [stdin.as_raw_fd(), stdout.as_raw_fd()] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            ensure!(
                flags >= 0
                    && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0,
                "configure PDF worker pipes"
            );
        }
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout,
            header_sent: false,
            requests: 0,
        })
    }

    fn is_reusable(&mut self) -> bool {
        self.requests < MAX_BATCH_REQUESTS
            && self.stdin.is_some()
            && matches!(self.child.0.try_wait(), Ok(None))
    }

    fn exchange(
        &mut self,
        input: &[u8],
        until: std::time::Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>> {
        use std::{
            os::fd::AsRawFd,
            time::{Duration, Instant},
        };
        let prefix_len = if self.header_sent {
            0
        } else {
            BATCH_MAGIC.len()
        };
        let mut frame = Vec::with_capacity(prefix_len + 4 + input.len());
        if !self.header_sent {
            frame.extend_from_slice(BATCH_MAGIC);
            self.header_sent = true;
        }
        frame.extend_from_slice(&(input.len() as u32).to_be_bytes());
        frame.extend_from_slice(input);

        let mut sent = 0usize;
        let mut len_buf = [0u8; 4];
        let mut len_got = 0usize;
        let mut expected_len: Option<usize> = None;
        let mut response = Vec::new();
        let mut block = [0u8; 32 * 1024];

        let stdin_fd = self.stdin.as_ref().context("PDF worker stdin")?.as_raw_fd();
        let stdout_fd = self.stdout.as_raw_fd();

        while Instant::now() < until {
            ensure!(!cancelled(), "document worker cancelled");
            if sent < frame.len() {
                if let Some(w) = self.stdin.as_mut() {
                    match w.write(&frame[sent..(sent + block.len()).min(frame.len())]) {
                        Ok(0) => bail!("PDF worker terminated (invalid PDF or resource limit)"),
                        Ok(n) => sent += n,
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => {
                            bail!("PDF worker terminated (invalid PDF or resource limit)");
                        }
                    }
                }
            }
            if len_got < 4 {
                match self.stdout.read(&mut len_buf[len_got..]) {
                    Ok(0) => bail!("PDF worker terminated (invalid PDF or resource limit)"),
                    Ok(n) => {
                        len_got += n;
                        if len_got == 4 {
                            let resp_len = u32::from_be_bytes(len_buf) as usize;
                            ensure!(resp_len <= MAX_OUTPUT, "PDF worker output limit");
                            response.reserve_exact(resp_len);
                            expected_len = Some(resp_len);
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            if let Some(resp_len) = expected_len {
                if response.len() < resp_len {
                    let want = (resp_len - response.len()).min(block.len());
                    match self.stdout.read(&mut block[..want]) {
                        Ok(0) => bail!("PDF worker terminated (invalid PDF or resource limit)"),
                        Ok(n) => response.extend_from_slice(&block[..n]),
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                            ) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                if response.len() == resp_len && sent == frame.len() {
                    self.requests += 1;
                    return Ok(response);
                }
            }
            let now = Instant::now();
            if now >= until {
                break;
            }
            let wait_ms = (until - now)
                .min(Duration::from_millis(15))
                .as_millis()
                .max(1)
                .min(i32::MAX as u128) as i32;
            let mut fds = [
                libc::pollfd {
                    fd: stdout_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: if sent < frame.len() { stdin_fd } else { -1 },
                    events: libc::POLLOUT,
                    revents: 0,
                },
            ];
            let _ = unsafe { libc::poll(fds.as_mut_ptr(), 2, wait_ms) };
        }
        bail!("PDF worker exceeded wall time limit")
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for PersistentUnixWorker {
    fn drop(&mut self) {
        self.stdin.take();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(30);
        while std::time::Instant::now() < deadline {
            if !matches!(self.child.0.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // WorkerChild::drop kills and reaps any remaining child.
    }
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
    let until = Instant::now() + duration.min(Duration::from_secs(6));
    let output = if batch::is_active() {
        let mut worker = match batch::take_worker() {
            Some(mut existing) => {
                if existing.is_reusable() {
                    existing
                } else {
                    drop(existing);
                    PersistentUnixWorker::spawn()?
                }
            }
            None => PersistentUnixWorker::spawn()?,
        };
        let output = worker.exchange(&input, until, cancelled)?;
        if worker.is_reusable() {
            batch::put_worker(worker);
        }
        output
    } else {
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
        transfer_child(
            WorkerChild(cmd.spawn().context("start bounded PDF worker")?),
            &input,
            until,
            cancelled,
        )?
    };
    match serde_json::from_slice::<Response>(&output).context("invalid PDF worker response")? {
        Response::Ok { result } => Ok(result),
        Response::Error { message } => bail!("{message}"),
    }
}

#[cfg(windows)]
fn new_worker_job() -> Result<std::os::windows::io::OwnedHandle> {
    new_worker_job_with_cpu_secs(4)
}

#[cfg(windows)]
fn new_worker_job_with_cpu_secs(cpu_secs: i64) -> Result<std::os::windows::io::OwnedHandle> {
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
    // User CPU limit in 100-nanosecond ticks (matches Linux RLIMIT_CPU).
    limits.BasicLimitInformation.PerProcessUserTimeLimit = cpu_secs * 10_000_000;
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
    fn spawn() -> Result<Self> {
        use std::{
            os::windows::{io::AsRawHandle, process::CommandExt},
            process::{Command, Stdio},
        };
        use windows_sys::Win32::System::{
            JobObjects::AssignProcessToJobObject, Threading::CREATE_NO_WINDOW,
        };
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
        Ok(Self { child, job })
    }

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
struct BatchReaderState {
    response: Option<Vec<u8>>,
    error: Option<&'static str>,
    closed: bool,
}

#[cfg(windows)]
struct PersistentWindowsWorker {
    child: std::process::Child,
    job: std::os::windows::io::OwnedHandle,
    req_tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    writer_thread: Option<std::thread::JoinHandle<()>>,
    reader_state: std::sync::Arc<(std::sync::Mutex<BatchReaderState>, std::sync::Condvar)>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
    requests: usize,
    terminated: bool,
}

#[cfg(windows)]
impl PersistentWindowsWorker {
    fn spawn() -> Result<Self> {
        use std::{
            os::windows::{io::AsRawHandle, process::CommandExt},
            process::{Command, Stdio},
            sync::{Arc, Condvar, Mutex, mpsc},
        };
        use windows_sys::Win32::System::{
            JobObjects::AssignProcessToJobObject, Threading::CREATE_NO_WINDOW,
        };
        let job = new_worker_job_with_cpu_secs(12)?;
        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(&exe);
        cmd.arg(MODE)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        if let Some(sysroot) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", &sysroot);
            cmd.current_dir(&sysroot);
        } else if let Some(parent) = exe.parent() {
            cmd.current_dir(parent);
        }
        let mut child = cmd.spawn().context("start bounded PDF worker")?;
        if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
            let err = std::io::Error::last_os_error();
            let _ = child.kill();
            let _ = child.wait();
            return Err(err).context("assign PDF worker to Job object");
        }
        let mut stdin = child.stdin.take().context("PDF worker stdin")?;
        let mut stdout = child.stdout.take().context("PDF worker stdout")?;
        let (req_tx, req_rx) = mpsc::sync_channel::<Vec<u8>>(1);
        let writer_thread = std::thread::spawn(move || {
            if stdin.write_all(BATCH_MAGIC).is_err() || stdin.flush().is_err() {
                return;
            }
            while let Ok(frame) = req_rx.recv() {
                if stdin.write_all(&frame).is_err() || stdin.flush().is_err() {
                    break;
                }
            }
            drop(stdin);
        });
        let reader_state = Arc::new((
            Mutex::new(BatchReaderState {
                response: None,
                error: None,
                closed: false,
            }),
            Condvar::new(),
        ));
        let reader_state_bg = Arc::clone(&reader_state);
        let reader_thread = std::thread::spawn(move || {
            loop {
                let mut len_buf = [0u8; 4];
                match read_up_to(&mut stdout, &mut len_buf) {
                    Ok(4) => {}
                    _ => {
                        let (lock, cvar) = &*reader_state_bg;
                        lock.lock().unwrap().closed = true;
                        cvar.notify_all();
                        return;
                    }
                }
                let len = u32::from_be_bytes(len_buf) as usize;
                if len > MAX_OUTPUT {
                    let (lock, cvar) = &*reader_state_bg;
                    let mut st = lock.lock().unwrap();
                    st.error = Some("PDF worker output limit");
                    st.closed = true;
                    cvar.notify_all();
                    return;
                }
                let mut payload = vec![0u8; len];
                if stdout.read_exact(&mut payload).is_err() {
                    let (lock, cvar) = &*reader_state_bg;
                    lock.lock().unwrap().closed = true;
                    cvar.notify_all();
                    return;
                }
                let (lock, cvar) = &*reader_state_bg;
                let mut st = lock.lock().unwrap();
                st.response = Some(payload);
                cvar.notify_all();
            }
        });
        Ok(Self {
            child,
            job,
            req_tx: Some(req_tx),
            writer_thread: Some(writer_thread),
            reader_state,
            reader_thread: Some(reader_thread),
            requests: 0,
            terminated: false,
        })
    }

    fn is_reusable(&mut self) -> bool {
        if self.terminated || self.requests >= MAX_BATCH_REQUESTS || self.req_tx.is_none() {
            return false;
        }
        let closed = self.reader_state.0.lock().unwrap().closed;
        !closed && matches!(self.child.try_wait(), Ok(None))
    }

    fn terminate(&mut self) {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        self.terminated = true;
        self.req_tx.take();
        unsafe {
            let _ = TerminateJobObject(self.job.as_raw_handle(), 1);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(t) = self.writer_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.reader_thread.take() {
            let _ = t.join();
        }
    }

    fn exchange(
        &mut self,
        input: &[u8],
        until: std::time::Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>> {
        use std::time::{Duration, Instant};
        let mut frame = Vec::with_capacity(4 + input.len());
        frame.extend_from_slice(&(input.len() as u32).to_be_bytes());
        frame.extend_from_slice(input);
        let Some(tx) = self.req_tx.as_ref() else {
            self.terminate();
            bail!("PDF worker terminated (invalid PDF or resource limit)");
        };
        if tx.send(frame).is_err() {
            self.terminate();
            bail!("PDF worker terminated (invalid PDF or resource limit)");
        }
        let (lock, cvar) = &*self.reader_state;
        let mut state = lock.lock().unwrap();
        loop {
            if let Some(resp) = state.response.take() {
                self.requests += 1;
                return Ok(resp);
            }
            if let Some(err) = state.error.take() {
                drop(state);
                self.terminate();
                bail!("{err}");
            }
            if state.closed {
                drop(state);
                self.terminate();
                bail!("PDF worker terminated (invalid PDF or resource limit)");
            }
            if cancelled() {
                drop(state);
                self.terminate();
                bail!("document worker cancelled");
            }
            let now = Instant::now();
            if now >= until {
                drop(state);
                self.terminate();
                bail!("PDF worker exceeded wall time limit");
            }
            let wait = (until - now).min(Duration::from_millis(15));
            let (next, _) = cvar.wait_timeout(state, wait).unwrap();
            state = next;
        }
    }
}

#[cfg(windows)]
impl Drop for PersistentWindowsWorker {
    fn drop(&mut self) {
        if !self.terminated {
            self.req_tx.take();
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(30);
            let mut exited = false;
            while std::time::Instant::now() < deadline {
                if !matches!(self.child.try_wait(), Ok(None)) {
                    exited = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            if !exited {
                self.terminate();
                return;
            }
            self.terminated = true;
        }
        if let Some(t) = self.writer_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.reader_thread.take() {
            let _ = t.join();
        }
    }
}

// Only the producer fills this slot; a child leaves it before receiving any input.
#[cfg(windows)]
mod standby {
    use super::WindowsWorkerChild;
    use std::{
        sync::{Condvar, Mutex},
        time::Duration,
    };

    enum Slot {
        Idle,
        Starting,
        Ready(WindowsWorkerChild),
    }
    struct Standby {
        slot: Mutex<Slot>,
        taken: Condvar,
    }

    pub(super) fn acquire() -> anyhow::Result<WindowsWorkerChild> {
        static STANDBY: Standby = Standby::new();
        if let Some(worker) = STANDBY.take() {
            return Ok(worker);
        }
        // Don't let speculative startup get ahead of the first real request.
        let worker = WindowsWorkerChild::spawn()?;
        let mut slot = STANDBY.slot.lock().unwrap();
        if matches!(*slot, Slot::Idle)
            && std::thread::Builder::new()
                .spawn(|| STANDBY.replenish())
                .is_ok()
        {
            *slot = Slot::Starting;
        }
        Ok(worker)
    }

    impl Standby {
        const fn new() -> Self {
            Self {
                slot: Mutex::new(Slot::Idle),
                taken: Condvar::new(),
            }
        }

        fn replenish(&self) {
            loop {
                let Ok(worker) = WindowsWorkerChild::spawn() else {
                    *self.slot.lock().unwrap() = Slot::Idle;
                    return;
                };
                let mut slot = self.slot.lock().unwrap();
                *slot = Slot::Ready(worker);
                let (mut slot, _) = self
                    .taken
                    .wait_timeout_while(slot, Duration::from_secs(30), |s| {
                        matches!(s, Slot::Ready(_))
                    })
                    .unwrap();
                if matches!(*slot, Slot::Ready(_)) {
                    let unused = std::mem::replace(&mut *slot, Slot::Idle);
                    drop(slot);
                    drop(unused);
                    return;
                }
            }
        }

        fn take(&self) -> Option<WindowsWorkerChild> {
            let mut slot = self.slot.lock().unwrap();
            let mut worker = match std::mem::replace(&mut *slot, Slot::Starting) {
                Slot::Ready(worker) => worker,
                other => {
                    *slot = other;
                    return None;
                }
            };
            drop(slot);
            self.taken.notify_one();
            matches!(worker.child.try_wait(), Ok(None)).then_some(worker)
        }
    }

    #[test]
    fn checkout_is_one_shot_and_rejects_exited_children() {
        static TEST: Standby = Standby::new();
        let worker = super::windows_tests::stalled_worker();
        let pid = worker.child.id();
        *TEST.slot.lock().unwrap() = Slot::Ready(worker);
        let mut worker = TEST.take().unwrap();
        assert_eq!(worker.child.id(), pid);
        assert!(TEST.take().is_none());
        worker.terminate();
        *TEST.slot.lock().unwrap() = Slot::Ready(worker);
        assert!(TEST.take().is_none());
    }
}

#[cfg(windows)]
fn run_controlled(
    request: Request,
    duration: std::time::Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<Value> {
    use std::time::{Duration, Instant};
    let input = serde_json::to_vec(&request)?;
    ensure!(input.len() <= MAX_INPUT, "PDF worker input limit");
    let until = Instant::now() + duration.min(Duration::from_secs(6));
    let output = if batch::is_active() {
        let mut worker = match batch::take_worker() {
            Some(mut existing) => {
                if existing.is_reusable() {
                    existing
                } else {
                    drop(existing);
                    PersistentWindowsWorker::spawn()?
                }
            }
            None => PersistentWindowsWorker::spawn()?,
        };
        let output = worker.exchange(&input, until, cancelled)?;
        if worker.is_reusable() {
            batch::put_worker(worker);
        }
        output
    } else {
        let worker = match request {
            Request::Read { .. } => standby::acquire()?,
            _ => WindowsWorkerChild::spawn()?,
        };
        transfer_child_windows(worker, &input, until, cancelled)?
    };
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
    use std::os::windows::io::AsRawHandle;
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::WaitForSingleObject,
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
            // Wake at exit, retaining the short cancellation polling interval.
            let wait = until
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(2));
            match unsafe {
                WaitForSingleObject(worker.child.as_raw_handle(), wait.as_millis() as u32)
            } {
                WAIT_OBJECT_0 => {
                    ensure!(
                        Instant::now() < until,
                        "PDF worker exceeded wall time limit"
                    );
                    status = Some(worker.child.wait()?);
                    break;
                }
                WAIT_TIMEOUT => continue,
                _ => return Err(std::io::Error::last_os_error()).context("wait for PDF worker"),
            }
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

    use std::time::{Duration, Instant};

    pub(super) fn stalled_worker() -> WindowsWorkerChild {
        use std::{
            os::windows::{io::AsRawHandle, process::CommandExt},
            process::{Command, Stdio},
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
        WindowsWorkerChild { child, job }
    }

    #[test]
    fn stalled_windows_worker_respects_wall_deadline() {
        let worker = stalled_worker();
        let start = Instant::now();
        let err = transfer_child_windows(
            worker,
            &vec![0; MIB],
            start + Duration::from_millis(100),
            &|| false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("wall time limit"), "{err:#}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn windows_worker_job_creation_and_cancel_cleanup() {
        let worker = stalled_worker();
        let start = Instant::now();
        let err = transfer_child_windows(worker, b"small", start + Duration::from_secs(6), &|| {
            start.elapsed() > Duration::from_millis(30)
        })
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
    read_with_presentation_bounded(bytes, args, PdfReadPresentation::EmbeddedInfo, MIB)
}

pub(crate) fn read_bounded(bytes: &[u8], args: &Value, max_bytes: usize) -> Result<Value> {
    read_with_presentation_bounded(bytes, args, PdfReadPresentation::EmbeddedInfo, max_bytes)
}

pub(crate) fn read_local_display_bounded(
    bytes: &[u8],
    args: &Value,
    max_bytes: usize,
) -> Result<Value> {
    read_with_presentation_bounded(bytes, args, PdfReadPresentation::LegacyLocal, max_bytes)
}

fn read_with_presentation_bounded(
    bytes: &[u8],
    args: &Value,
    presentation: PdfReadPresentation,
    max_bytes: usize,
) -> Result<Value> {
    let limit = max_bytes.clamp(MIB, MAX_OPT_IN_FILE_BYTES);
    let mut result = run(Request::Read {
        pdf: encode_bounded(bytes, limit)?,
        offset: args["offset"].as_i64().unwrap_or(0),
        length: args["length"].as_u64().unwrap_or(1000),
        presentation,
        max_bytes: (limit > MIB).then_some(limit),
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
    let _batch = enter_batch();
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
    let _batch = enter_batch();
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

    #[test]
    fn entry_io_supports_both_oneshot_json_and_framed_batch_protocol() {
        use std::io::Cursor;

        // 1. Legacy one-shot JSON request (no magic header, raw JSON response).
        let oneshot_req = serde_json::to_vec(&Request::CollectImages {
            markdown: "hello ![pic](a.png)".into(),
            options: Value::Null,
            insert: Value::Null,
        })
        .unwrap();
        let mut oneshot_out = Vec::new();
        let mut saw_batch = None;
        entry_io(Cursor::new(oneshot_req), &mut oneshot_out, |is_batch| {
            saw_batch = Some(is_batch);
            Ok(())
        })
        .unwrap();
        assert_eq!(saw_batch, Some(false));
        let parsed: Response = serde_json::from_slice(&oneshot_out).unwrap();
        match parsed {
            Response::Ok { result } => assert_eq!(result, json!(["a.png"])),
            Response::Error { message } => panic!("unexpected oneshot error: {message}"),
        }

        // 2. Framed batch protocol: magic + multiple length-prefixed requests,
        // including both ok and error responses, followed by clean EOF.
        let mut batch_in = Vec::new();
        batch_in.extend_from_slice(BATCH_MAGIC);
        let req1 = serde_json::to_vec(&Request::CollectImages {
            markdown: "![one](one.png)".into(),
            options: Value::Null,
            insert: Value::Null,
        })
        .unwrap();
        let req2 = br#"{"op":"UnknownOp"}"#.to_vec();
        let req3 = serde_json::to_vec(&Request::CollectImages {
            markdown: "![two](two.png) ![three](three.png)".into(),
            options: Value::Null,
            insert: Value::Null,
        })
        .unwrap();
        for req in [&req1, &req2, &req3] {
            batch_in.extend_from_slice(&(req.len() as u32).to_be_bytes());
            batch_in.extend_from_slice(req);
        }
        let mut batch_out = Vec::new();
        saw_batch = None;
        entry_io(Cursor::new(batch_in), &mut batch_out, |is_batch| {
            saw_batch = Some(is_batch);
            Ok(())
        })
        .unwrap();
        assert_eq!(saw_batch, Some(true));

        let mut cursor = Cursor::new(batch_out);
        let mut read_frame = || -> Response {
            let mut len_buf = [0u8; 4];
            cursor.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut payload = vec![0u8; len];
            cursor.read_exact(&mut payload).unwrap();
            serde_json::from_slice(&payload).unwrap()
        };
        match read_frame() {
            Response::Ok { result } => assert_eq!(result, json!(["one.png"])),
            Response::Error { message } => panic!("unexpected req1 error: {message}"),
        }
        match read_frame() {
            Response::Error { message } => assert!(message.contains("invalid PDF worker request")),
            Response::Ok { .. } => panic!("expected error for unknown op"),
        }
        match read_frame() {
            Response::Ok { result } => assert_eq!(result, json!(["two.png", "three.png"])),
            Response::Error { message } => panic!("unexpected req3 error: {message}"),
        }
        assert_eq!(cursor.position() as usize, cursor.get_ref().len());
    }

    #[test]
    fn batch_guard_tracks_nested_depth_cleanly() {
        assert!(!batch::is_active());
        {
            let _outer = enter_batch();
            assert!(batch::is_active());
            {
                let _inner = enter_batch();
                assert!(batch::is_active());
            }
            assert!(batch::is_active());
        }
        assert!(!batch::is_active());
    }
}
