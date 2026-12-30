//! Private inherited tray lifecycle control; not a public command service.
//! A private connected duplex channel is inherited by the exact native child.
//! Stdout, stderr and all native tool output are never authority for a stop.
#[cfg(windows)]
use anyhow::{Context, Result, ensure};
use std::future::pending;
#[cfg(windows)]
use std::{
    fs::File,
    io::Write,
    os::windows::io::{AsRawHandle, FromRawHandle},
};

pub const FRAME_LEN: usize = 32;
const MAGIC: &[u8; 8] = b"AICIDLE2";
#[cfg(any(windows, test))]
const MAX_REQUEST_MS: u64 = 5_000;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub sequence: u64,
    pub deadline: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Outcome {
    Accepted = 2,
    Busy = 3,
    Expired = 4,
}
fn encode(code: u8, sequence: u64, deadline: u64) -> [u8; FRAME_LEN] {
    let mut frame = [0; FRAME_LEN];
    frame[..8].copy_from_slice(MAGIC);
    frame[8] = code;
    frame[16..24].copy_from_slice(&sequence.to_le_bytes());
    frame[24..].copy_from_slice(&deadline.to_le_bytes());
    frame
}
fn decode(frame: &[u8; FRAME_LEN]) -> Option<(u8, Request)> {
    if &frame[..8] != MAGIC || frame[9..16].iter().any(|&b| b != 0) {
        return None;
    }
    Some((
        frame[8],
        Request {
            sequence: u64::from_le_bytes(frame[16..24].try_into().ok()?),
            deadline: u64::from_le_bytes(frame[24..].try_into().ok()?),
        },
    ))
}
impl Request {
    #[cfg(windows)]
    pub fn new(sequence: u64) -> Option<Self> {
        (sequence != 0).then(|| Self {
            sequence,
            deadline: tick().saturating_add(MAX_REQUEST_MS),
        })
    }
    pub fn bytes(self) -> [u8; FRAME_LEN] {
        encode(1, self.sequence, self.deadline)
    }
    #[cfg(windows)]
    pub fn expired_after(self, grace_ms: u64) -> bool {
        tick() >= self.deadline.saturating_add(grace_ms)
    }
    pub fn force_bytes() -> [u8; FRAME_LEN] {
        encode(5, 0, 0)
    }
}
pub fn read_reply(frame: &[u8; FRAME_LEN]) -> Option<(Request, Outcome)> {
    let (code, request) = decode(frame)?;
    if request.sequence == 0 || request.deadline == 0 {
        return None;
    }
    let outcome = match code {
        2 => Outcome::Accepted,
        3 => Outcome::Busy,
        4 => Outcome::Expired,
        _ => return None,
    };
    Some((request, outcome))
}
#[cfg(any(windows, test))]
fn outcome_at(request: Request, busy: bool, now: u64) -> Outcome {
    if request.deadline <= now || request.deadline.saturating_sub(now) > MAX_REQUEST_MS {
        Outcome::Expired
    } else if busy {
        Outcome::Busy
    } else {
        Outcome::Accepted
    }
}
#[cfg(windows)]
fn tick() -> u64 {
    // Shared OS monotonic origin; not a wall-clock timestamp.
    unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() }
}
#[cfg(windows)]
fn set_nonblocking(handle: &File) -> Result<()> {
    use windows_sys::Win32::{
        Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
        System::Pipes::{PIPE_NOWAIT, SetNamedPipeHandleState},
    };
    let handle = handle.as_raw_handle();
    let mode = PIPE_NOWAIT;
    ensure!(
        unsafe { GetFileType(handle) } == FILE_TYPE_PIPE,
        "private tray control endpoint is not a pipe"
    );
    ensure!(
        unsafe { SetNamedPipeHandleState(handle, &mode, std::ptr::null(), std::ptr::null()) } != 0,
        "private tray control endpoint does not support bounded nonblocking I/O"
    );
    Ok(())
}
#[cfg(windows)]
fn peer_pid(file: &File, server_end: bool) -> Result<u32> {
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    };
    let mut pid = 0;
    // Query the opposite, connected endpoint; do not require the Win32 API
    // to accept a reverse/end-specific query on the same handle.
    ensure!(
        unsafe {
            if server_end {
                GetNamedPipeClientProcessId(file.as_raw_handle(), &mut pid)
            } else {
                GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid)
            }
        } != 0
            && pid != 0,
        "private tray pipe process binding unavailable"
    );
    Ok(pid)
}
#[cfg(windows)]
fn parent_pid() -> Result<u32> {
    use std::os::windows::io::OwnedHandle;
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
            Threading::GetCurrentProcessId,
        },
    };
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    ensure!(
        raw != INVALID_HANDLE_VALUE,
        "native controller process identity unavailable"
    );
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let current = unsafe { GetCurrentProcessId() };
    let mut next = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
    while next != 0 {
        if entry.th32ProcessID == current {
            ensure!(
                entry.th32ParentProcessID != 0 && entry.th32ParentProcessID != current,
                "native controller parent identity refused"
            );
            return Ok(entry.th32ParentProcessID);
        }
        next = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
    }
    anyhow::bail!("native controller parent identity unavailable")
}
#[cfg(windows)]
fn isolate(file: &File) -> Result<()> {
    use windows_sys::Win32::Foundation::{
        GetHandleInformation, HANDLE_FLAG_INHERIT, SetHandleInformation,
    };
    let raw = file.as_raw_handle();
    let mut flags = 0;
    ensure!(
        unsafe {
            SetHandleInformation(raw, HANDLE_FLAG_INHERIT, 0) != 0
                && GetHandleInformation(raw, &mut flags) != 0
        } && flags & HANDLE_FLAG_INHERIT == 0,
        "cannot isolate private tray control handle"
    );
    Ok(())
}
#[cfg(windows)]
pub fn clone_endpoint(file: &File) -> Result<File> {
    let clone = file.try_clone()?;
    isolate(&clone)?;
    Ok(clone)
}
#[cfg(windows)]
pub fn connected_pair(owner_sid: &str) -> Result<(File, std::process::Stdio)> {
    use std::{
        mem::size_of,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::{INVALID_HANDLE_VALUE, LocalFree},
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        },
        System::{
            Pipes::{
                CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
                PIPE_WAIT,
            },
            Threading::GetCurrentProcessId,
        },
    };
    ensure!(
        owner_sid.starts_with("S-1-")
            && owner_sid
                .bytes()
                .all(|c| c == b'S' || c == b'-' || c.is_ascii_digit()),
        "invalid controller owner SID"
    );
    let sddl: Vec<u16> = format!("O:{owner_sid}D:P(A;;GA;;;{owner_sid})")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut descriptor = null_mut();
    ensure!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } != 0,
        "private tray pipe security descriptor failed"
    );
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let name: Vec<u16> = format!(r"\\.\pipe\aic-tray-private-{}", uuid::Uuid::new_v4())
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let server = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            &sa,
        )
    };
    unsafe { LocalFree(descriptor) };
    ensure!(
        server != INVALID_HANDLE_VALUE,
        "private tray pipe creation failed"
    );
    let server = unsafe { File::from_raw_handle(server) };
    // Both endpoints are opened by this exact process before starting its
    // child. No network listener or published pipe name exists thereafter.
    let client = unsafe {
        CreateFileW(
            name.as_ptr(),
            0xc000_0000,
            0,
            null(),
            OPEN_EXISTING,
            0x0010_0000 | 0x0001_0000,
            null_mut(),
        )
    }; // SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
    ensure!(
        client != INVALID_HANDLE_VALUE,
        "private tray pipe connection failed"
    );
    let client = unsafe { File::from_raw_handle(client) };
    let pid = unsafe { GetCurrentProcessId() };
    ensure!(
        peer_pid(&server, true)? == pid && peer_pid(&client, false)? == pid,
        "private tray pipe peer race refused"
    );
    isolate(&server)?;
    isolate(&client)?;
    set_nonblocking(&server)?;
    set_nonblocking(&client)?;
    Ok((server, std::process::Stdio::from(client)))
}
#[cfg(windows)]
pub fn read_frame(
    file: &mut File,
    closing: impl Fn() -> bool,
) -> std::io::Result<Option<[u8; FRAME_LEN]>> {
    // PIPE_NOWAIT returns ERROR_NO_DATA when the peer has sent no bytes.
    // This is bounded, low-duty polling on an already-connected local
    // control channel. A complete fixed-size frame is required.
    let mut frame = [0; FRAME_LEN];
    let mut at = 0;
    while at < FRAME_LEN {
        if closing() {
            return Ok(None);
        }
        // Rust's File::read maps *both* ERROR_NO_DATA (232) and
        // ERROR_BROKEN_PIPE (109) to BrokenPipe, then returns Ok(0) for
        // either. In PIPE_NOWAIT mode that would turn an empty, still
        // connected pipe into a false owner-disappearance stop. Preserve
        // the exact native status instead.
        use windows_sys::Win32::Storage::FileSystem::ReadFile;
        let mut received = 0u32;
        let ok = unsafe {
            ReadFile(
                file.as_raw_handle(),
                frame[at..].as_mut_ptr(),
                (FRAME_LEN - at) as u32,
                &mut received,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            if received > 0 {
                at += received as usize;
            } else {
                // A successful zero-byte pipe write is not a disconnect.
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            continue;
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(109 | 233) => return Ok(None),
            Some(232) => {
                // Empty live nonblocking pipe. Peek only to distinguish
                // actual peer closure from ERROR_NO_DATA; never treat 232
                // alone as EOF.
                use windows_sys::Win32::System::Pipes::PeekNamedPipe;
                if unsafe {
                    PeekNamedPipe(
                        file.as_raw_handle(),
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                } == 0
                {
                    let peek_error = std::io::Error::last_os_error();
                    if matches!(peek_error.raw_os_error(), Some(109 | 233)) {
                        return Ok(None);
                    }
                    if peek_error.raw_os_error() != Some(232) {
                        return Err(peek_error);
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            _ => return Err(error),
        }
    }
    Ok(Some(frame))
}
pub struct IdleControl {
    rx: tokio::sync::mpsc::Receiver<Request>,
    #[cfg(windows)]
    reply: File,
}
impl IdleControl {
    pub(crate) async fn next(control: &mut Option<Self>) -> Request {
        if let Some(control) = control {
            if let Some(request) = control.rx.recv().await {
                return request;
            }
        }
        pending().await
    }
    pub(crate) fn poll(control: &mut Option<Self>) -> Option<Request> {
        control.as_mut()?.rx.try_recv().ok()
    }
    pub(crate) fn decide(&mut self, request: Request, busy: bool) -> bool {
        #[cfg(windows)]
        {
            // This check and single nonblocking reply are a safe point in
            // the WSS owner loop. No subsequent job can be admitted after
            // Accepted. A partial/error reply never authorizes an idle stop.
            let outcome = outcome_at(request, busy, tick());
            let frame = encode(outcome as u8, request.sequence, request.deadline);
            self.reply.write(&frame).is_ok_and(|n| n == frame.len()) && outcome == Outcome::Accepted
        }
        #[cfg(not(windows))]
        {
            let _ = (request, busy);
            false
        }
    }
    #[cfg(windows)]
    pub(crate) fn from_inherited() -> Result<(crate::agent_platform::LocalStop, Self)> {
        use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
        let raw = std::io::stdin().as_raw_handle();
        // An inherited connected duplex endpoint, not stdout or stderr.
        // Neither this handle nor our clone may be inherited by any tool.
        ensure!(
            unsafe { SetHandleInformation(raw, HANDLE_FLAG_INHERIT, 0) } != 0,
            "cannot isolate inherited tray control handle"
        );
        let reply = unsafe { File::from_raw_handle(raw) };
        isolate(&reply)?;
        ensure!(
            peer_pid(&reply, false)? == parent_pid()?,
            "control endpoint was not connected by the launching controller"
        );
        set_nonblocking(&reply)?;
        let mut input = clone_endpoint(&reply)?;
        let (force, stop) = tokio::sync::oneshot::channel();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        std::thread::Builder::new()
            .name("aic-tray-private-control".into())
            .spawn(move || {
                let mut highest = 0u64;
                loop {
                    let frame = match read_frame(&mut input, || false) {
                        Ok(Some(frame)) => frame,
                        Ok(None) => break,
                        // Non-EOF I/O failure is not a force command. Keep the
                        // receiver alive and retry only the local fixed channel.
                        Err(_) => {
                            std::thread::sleep(std::time::Duration::from_millis(100));
                            continue;
                        }
                    };
                    match decode(&frame) {
                        Some((
                            5,
                            Request {
                                sequence: 0,
                                deadline: 0,
                            },
                        )) => break,
                        Some((1, request))
                            if request.sequence > highest && request.deadline != 0 =>
                        {
                            highest = request.sequence;
                            // One in-flight request per owned tray child.
                            // Malformed, replayed, or excessive requests cannot
                            // create a deferred stop or unbounded memory.
                            let _ = tx.try_send(request);
                        }
                        _ => {}
                    }
                }
                // Exact explicit force request or controller disappearance (EOF)
                // preserves the old owner-controlled shutdown semantics. A
                // malformed fixed frame alone never sends the force signal.
                let _ = force.send(());
            })
            .context("start private tray control reader")?;
        Ok((
            crate::agent_platform::LocalStop::StdinPipe(stop),
            Self { rx, reply },
        ))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_and_monotonic_deadline_are_strict() {
        let r = Request {
            sequence: 17,
            deadline: 5_100,
        };
        assert_eq!(decode(&r.bytes()), Some((1, r)));
        assert_eq!(outcome_at(r, false, 100), Outcome::Accepted);
        assert_eq!(outcome_at(r, true, 100), Outcome::Busy);
        assert_eq!(outcome_at(r, false, 5100), Outcome::Expired);
        assert_eq!(outcome_at(r, false, 99), Outcome::Expired);
        assert_eq!(read_reply(&encode(3, 17, 5100)), Some((r, Outcome::Busy)));
        let mut bad = r.bytes();
        bad[15] = 1;
        assert!(decode(&bad).is_none());
        assert!(read_reply(&r.bytes()).is_none());
        assert!(read_reply(&encode(2, 0, 5100)).is_none());
    }
}
