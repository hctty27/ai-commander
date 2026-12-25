//! Named pipes with synchronous inherited child handles and overlapped parent ends.
//! A record owns its buffer, event and pipe until terminal kernel completion.
use super::*;
use windows_sys::Win32::{
    Foundation::{
        ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_NO_DATA,
        ERROR_NOT_FOUND, ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, GENERIC_READ,
        GENERIC_WRITE,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
        PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, ReadFile, WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
            PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
        },
        Threading::{CreateEventW, INFINITE},
    },
};
const CHUNK: usize = 4096;
const INPUT_CHUNK: usize = 1024;
pub(super) type SharedPipe = Arc<OwnedHandle>;

struct Record {
    pipe: SharedPipe,
    event: OwnedHandle,
    overlapped: OVERLAPPED,
    bytes: Vec<u8>,
    pending: bool,
}
// The only non-Send fields are raw pointers inside OVERLAPPED. The heap
// allocation and backing Vec never move or resize while an operation is live.
// Ownership may move between threads, not shared references to a pending
// operation. Only the kernel writes OVERLAPPED/results until completion.
unsafe impl Send for Record {}

pub(super) struct Io(Option<Box<Record>>);
impl Io {
    fn new(pipe: SharedPipe, bytes: Vec<u8>) -> Result<Self> {
        let event = handle(unsafe { CreateEventW(null(), 1, 0, null()) })?;
        let mut overlapped = OVERLAPPED::default();
        overlapped.hEvent = raw(&event);
        Ok(Self(Some(Box::new(Record {
            pipe,
            event,
            overlapped,
            bytes,
            pending: false,
        }))))
    }
    fn record(&mut self) -> &mut Record {
        self.0.as_mut().unwrap()
    }
    fn begin(&mut self, write: bool) -> Result<()> {
        let r = self.record();
        let ok = unsafe {
            if write {
                WriteFile(
                    raw(&r.pipe),
                    r.bytes.as_ptr(),
                    r.bytes.len() as u32,
                    null_mut(),
                    &mut r.overlapped,
                )
            } else {
                ReadFile(
                    raw(&r.pipe),
                    r.bytes.as_mut_ptr(),
                    r.bytes.len() as u32,
                    null_mut(),
                    &mut r.overlapped,
                )
            }
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(err.into());
            }
        }
        r.pending = true;
        Ok(())
    }
    pub(super) fn write(pipe: SharedPipe, data: &[u8]) -> Result<Self> {
        let mut op = Self::new(pipe, data.to_vec())?;
        op.begin(true)?;
        Ok(op)
    }
    fn read(pipe: SharedPipe) -> Result<Self> {
        let mut op = Self::new(pipe, vec![0; CHUNK])?;
        op.begin(false)?;
        Ok(op)
    }
    pub(super) fn poll(&mut self) -> Result<Option<usize>> {
        let r = self.record();
        let mut n = 0;
        let ok = unsafe { GetOverlappedResult(raw(&r.pipe), &r.overlapped, &mut n, 0) };
        if ok != 0 {
            r.pending = false;
            return Ok(Some(n as usize));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_IO_INCOMPLETE as i32) {
            return Ok(None);
        }
        r.pending = false; // terminal completion, including cancellation and broken pipe
        Err(err.into())
    }
    pub(super) fn wait(&self, ms: u32) -> Result<bool> {
        wait(&self.0.as_ref().unwrap().event, ms)
    }
    pub(super) fn cancel(&self) -> Result<()> {
        let r = self.0.as_ref().unwrap();
        if unsafe { CancelIoEx(raw(&r.pipe), &r.overlapped) } != 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
            return Ok(());
        } // completion raced cancel
        Err(e.into())
    }
    fn data(&self, n: usize) -> &[u8] {
        let r = self.0.as_ref().unwrap();
        assert!(!r.pending && n <= r.bytes.len());
        &r.bytes[..n]
    }
}
impl Drop for Io {
    fn drop(&mut self) {
        let Some(record) = self.0.take() else {
            return;
        };
        if !record.pending {
            return;
        }
        // Last-resort shutdown/unwind path. Never release buffers or handles
        // while kernel I/O could still access them. Normal session code
        // retains pending writes and the read worker waits for completion.
        // If the OS does not complete cancellation, this bounded operation
        // remains owned until the process exits. Never abort the daemon.
        unsafe {
            CancelIoEx(raw(&record.pipe), &record.overlapped);
        }
        let p = Box::into_raw(record) as usize;
        let _ = thread::Builder::new()
            .name("aic-win-io-drain".into())
            .spawn(move || {
                // SAFETY: sole owner transferred by Box::into_raw, stable address,
                // and nothing accesses the record after terminal completion.
                let mut r = unsafe { Box::from_raw(p as *mut Record) };
                let mut n = 0;
                loop {
                    let ok = unsafe { GetOverlappedResult(raw(&r.pipe), &r.overlapped, &mut n, 0) };
                    if ok != 0 || last_code() != ERROR_IO_INCOMPLETE {
                        break;
                    }
                    let _ = wait(&r.event, INFINITE);
                    thread::sleep(Duration::from_millis(5));
                }
                r.pending = false;
            });
        // If thread creation itself fails, p remains allocated (no UAF).
    }
}
fn last_code() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}
fn terminal_pipe_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::raw_os_error)
        .is_some_and(|x| {
            matches!(
                x as u32,
                ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_HANDLE_EOF
            )
        })
}
fn cancelled(err: &anyhow::Error) -> bool {
    err.downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::raw_os_error)
        == Some(ERROR_OPERATION_ABORTED as i32)
}
pub(super) fn pair(
    acl: &security::PipeAcl,
    parent_writes: bool,
) -> Result<(OwnedHandle, SharedPipe)> {
    let name = wide(format!(
        r"\\.\pipe\aic-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ))?;
    let mode = if parent_writes {
        PIPE_ACCESS_OUTBOUND
    } else {
        PIPE_ACCESS_INBOUND
    };
    let sa = acl.attributes(false);
    let server = handle(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            mode | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            CHUNK as u32,
            CHUNK as u32,
            0,
            &sa,
        )
    })?;
    let server = Arc::new(server);
    let access = if parent_writes {
        GENERIC_READ
    } else {
        GENERIC_WRITE
    };
    let inherit = acl.attributes(true);
    let child = handle(unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            0,
            &inherit,
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    })?;
    let mut op = Io::new(server.clone(), Vec::new())?;
    let r = op.record();
    if unsafe { ConnectNamedPipe(raw(&server), &mut r.overlapped) } == 0 {
        let err = last_code();
        if err == ERROR_IO_PENDING {
            r.pending = true;
            op.cancel()?;
            bail!("named pipe connect unexpectedly pending");
        }
        ensure!(
            err == ERROR_PIPE_CONNECTED,
            "named pipe connect failed ({err})"
        );
    }
    let mut peer = 0;
    api(
        unsafe { GetNamedPipeClientProcessId(raw(&server), &mut peer) },
        "GetNamedPipeClientProcessId",
    )?;
    ensure!(
        peer == std::process::id(),
        "named pipe connected to unexpected peer"
    );
    Ok((child, server))
}
pub(super) fn reap_pending(pending: &mut Option<Io>) -> bool {
    if let Some(op) = pending.as_mut() {
        if matches!(op.poll(), Ok(None)) {
            return false;
        }
        pending.take(); // terminal result; input outcome already reported to caller
    }
    true
}
pub(super) fn send(pipe: &SharedPipe, pending: &mut Option<Io>, bytes: &[u8]) -> Result<()> {
    ensure!(
        reap_pending(pending),
        "previous input cancellation not confirmed; no new input sent"
    );
    let deadline = Instant::now() + Duration::from_millis(400);
    let mut sent = 0;
    while sent < bytes.len() {
        if Instant::now() >= deadline {
            bail!(
                "process input write deadline reached after {sent}/{} bytes; outcome may be partial, do not retry automatically",
                bytes.len()
            );
        }
        let chunk = &bytes[sent..(sent + INPUT_CHUNK).min(bytes.len())];
        let mut op = Io::write(pipe.clone(), chunk).with_context(|| {
            format!(
                "process input failed after {sent}/{} bytes; do not retry automatically",
                bytes.len()
            )
        })?;
        let left = deadline.saturating_duration_since(Instant::now());
        match op.wait(left.as_millis().max(1) as u32) {
            Ok(true) => match op.poll() {
                Ok(Some(n)) if n > 0 && n <= chunk.len() => {
                    sent += n;
                    continue;
                }
                Ok(Some(_)) => bail!(
                    "process input completion count invalid after {sent}/{} bytes; do not retry automatically",
                    bytes.len()
                ),
                Err(e) => bail!(
                    "process input failed after {sent}/{} bytes: {e}; do not retry automatically",
                    bytes.len()
                ),
                Ok(None) => {}
            },
            Ok(false) => {}
            Err(_) => {}
        }
        // Cancellation only targets this exact owned operation. Terminal
        // completion is required before the buffer/event can be reused.
        let cancel = op.cancel();
        if op.wait(25).unwrap_or(false) {
            match op.poll() {
                Ok(Some(n)) if n <= chunk.len() => sent += n,
                Ok(None) => {
                    *pending = Some(op);
                }
                _ => {}
            }
        } else {
            *pending = Some(op);
        }
        let detail = if cancel.is_err() || pending.is_some() {
            "; cancellation not yet confirmed"
        } else {
            ""
        };
        bail!(
            "process input write deadline reached after {sent}/{} bytes{detail}; outcome may be partial, do not retry automatically",
            bytes.len()
        );
    }
    Ok(())
}
pub(super) fn spawn_reader(pipe: SharedPipe, output: Arc<Output>, stream: usize) {
    thread::spawn(move || {
        let mut utf8 = Vec::new();
        let mut closing_at = None;
        let mut error = false;
        #[cfg(aic_synthetic_terminal_diag)]
        let mut end_reason = "unknown";
        'reading: loop {
            let closing = output.closing.load(Ordering::Acquire);
            if closing {
                let start = *closing_at.get_or_insert_with(Instant::now);
                if start.elapsed() >= Duration::from_millis(100) {
                    #[cfg(aic_synthetic_terminal_diag)]
                    { end_reason = "closing_grace"; }
                    break;
                }
            }
            let mut op = match Io::read(pipe.clone()) {
                Ok(op) => op,
                Err(e) if terminal_pipe_error(&e) => {
                    #[cfg(aic_synthetic_terminal_diag)]
                    { end_reason = "pipe_terminal_before_read"; }
                    break
                },
                Err(_) => {
                    error = true;
                    #[cfg(aic_synthetic_terminal_diag)]
                    { end_reason = "read_start_error"; }
                    break;
                }
            };
            let mut cancelling = false;
            loop {
                match op.poll() {
                    Ok(Some(0)) => {
                        #[cfg(aic_synthetic_terminal_diag)]
                        { end_reason = "zero_byte_eof"; }
                        break 'reading
                    },
                    Ok(Some(n)) if n <= CHUNK => {
                        #[cfg(aic_synthetic_terminal_diag)]
                        {
                            let mut b = output.buffer.lock().unwrap();
                            b.diagnostic_raw_bytes[stream] = b.diagnostic_raw_bytes[stream].saturating_add(n as u64);
                        }
                        let decoded = decode_chunk(&mut utf8, op.data(n), false);
                        if !decoded.is_empty() {
                            output.buffer.lock().unwrap().append(stream, &decoded);
                            output.changed.notify_all();
                        }
                        break;
                    }
                    Ok(Some(_)) => {
                        error = true;
                        #[cfg(aic_synthetic_terminal_diag)]
                        { end_reason = "invalid_read_count"; }
                        break 'reading;
                    }
                    Err(e) if terminal_pipe_error(&e) || cancelling && cancelled(&e) => {
                        #[cfg(aic_synthetic_terminal_diag)]
                        { end_reason = if terminal_pipe_error(&e) { "pipe_terminal" } else { "cancelled" }; }
                        break 'reading;
                    }
                    Err(_) => {
                        error = true;
                        #[cfg(aic_synthetic_terminal_diag)]
                        { end_reason = "read_completion_error"; }
                        break 'reading;
                    }
                    Ok(None) => {}
                }
                if output.closing.load(Ordering::Acquire) && !cancelling {
                    cancelling = true;
                    if op.cancel().is_err() {
                        error = true;
                    }
                }
                // If cancellation is delayed, keep ownership in this reader.
                // Never free a pending OVERLAPPED or its data.
                if op.wait(if cancelling { 25 } else { 5 }).is_err() {
                    error = true;
                    let _ = op.cancel();
                    cancelling = true;
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
        let last = decode_chunk(&mut utf8, &[], true);
        let mut b = output.buffer.lock().unwrap();
        b.append(stream, &last);
        b.readers = b.readers.saturating_sub(1);
        b.read_error |= error;
        #[cfg(aic_synthetic_terminal_diag)]
        { b.diagnostic_reader_end[stream] = Some(end_reason); }
        drop(b);
        output.changed.notify_all();
    });
}
