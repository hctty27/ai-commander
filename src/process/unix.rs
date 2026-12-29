//! Unix-only process ownership, nonblocking pipe transport, and host listing.
//! Keep the shared session protocol, buffers and authorization in process.rs.
use super::{Output, decode_chunk};
use crate::wire::ok;
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::Path,
    process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio},
    sync::{Arc, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};


// Ephemeral scratch is never assigned a directory entry. O_EXCL with
// O_TMPFILE also prevents linking the inode into the filesystem.
#[cfg(target_os = "linux")]
pub(super) fn scrollback_file() -> Result<std::fs::File> {
    use std::os::{fd::FromRawFd, unix::fs::OpenOptionsExt};
    let parent = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(std::env::temp_dir())?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c".".as_ptr(),
            libc::O_TMPFILE | libc::O_EXCL | libc::O_RDWR | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}
#[cfg(not(target_os = "linux"))]
pub(super) fn scrollback_file() -> Result<std::fs::File> {
    bail!("anonymous terminal scratch unavailable")
}
pub(super) fn scrollback_space(file: &std::fs::File) -> Result<(u64, u64)> {
    let mut info: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatvfs(file.as_raw_fd(), &mut info) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let fragment = info.f_frsize as u64;
    ensure!(fragment != 0, "unknown scratch volume capacity");
    Ok((
        (info.f_bavail as u64).saturating_mul(fragment),
        (info.f_blocks as u64).saturating_mul(fragment),
    ))
}

pub(super) const SHELL: &str = "/bin/sh";
pub(super) const SHELL_ERROR: &str = "only /bin/sh supported in preview";
pub(super) const OS_USER_SHELL_ERROR: &str =
    "supported Unix shells are /bin/sh, bash, and zsh (must be installed)";
pub(super) const STOP_UNCONFIRMED: &str =
    "process termination not confirmed after SIGKILL; session retained for follow-up";
pub(super) fn shell_supported(shell: &str) -> bool {
    shell == SHELL || shell == "sh"
}

pub(super) fn os_user_available_shells() -> Vec<&'static str> {
    let mut shells = vec![SHELL];
    for candidates in [
        &["/bin/bash", "/usr/bin/bash"][..],
        &["/bin/zsh", "/usr/bin/zsh"][..],
    ] {
        if let Some(found) = candidates.iter().copied().find(|p| Path::new(p).is_file()) {
            shells.push(found);
        }
    }
    shells
}

pub(super) fn resolve_os_user_shell(shell: &str) -> Option<&'static str> {
    let candidates: &[&str] = match shell {
        "sh" | "/bin/sh" => &["/bin/sh"],
        "bash" | "/bin/bash" | "/usr/bin/bash" => &["/bin/bash", "/usr/bin/bash"],
        "zsh" | "/bin/zsh" | "/usr/bin/zsh" => &["/bin/zsh", "/usr/bin/zsh"],
        _ => return None,
    };
    candidates.iter().copied().find(|p| Path::new(p).is_file())
}

/// Each platform owns the original child identity until cleanup completes.
/// Unix retains the unreaped leader PID; a Windows implementation must
/// instead retain the owned process and Job handles, not signal by PID.
pub(super) struct OwnedChild {
    child: Child,
    pid: u32,
}
pub(super) struct Spawned {
    pub(super) child: OwnedChild,
    pub(super) id: u32,
    pub(super) stdout: ChildStdout,
    pub(super) stderr: ChildStderr,
}
fn finalize_spawn(mut child: Child) -> Result<Spawned> {
    let id = child.id();
    let setup = (|| -> Result<_> {
        let stdout = child.stdout.take().context("missing stdout")?;
        let stderr = child.stderr.take().context("missing stderr")?;
        let stdin = child.stdin.as_ref().context("missing stdin")?;
        nonblocking(stdout.as_raw_fd())?;
        nonblocking(stderr.as_raw_fd())?;
        nonblocking(stdin.as_raw_fd())?;
        Ok((stdout, stderr))
    })();
    let (stdout, stderr) = match setup {
        Ok(t) => t,
        Err(e) => {
            unsafe {
                libc::kill(-(id as i32), libc::SIGKILL);
            }
            let _ = child.wait();
            return Err(e);
        }
    };
    Ok(Spawned {
        child: OwnedChild { child, pid: id },
        id,
        stdout,
        stderr,
    })
}
pub(super) fn spawn(root: &Path, cmd: &str) -> Result<Spawned> {
    let child = Command::new(SHELL)
        .args(["-c", cmd])
        .current_dir(root)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", root)
        .env("LANG", "C.UTF-8")
        .env("TERM", "dumb")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;
    finalize_spawn(child)
}

/// OS-user mode shell spawn: honors requested installed shell (sh/bash/zsh) and
/// inherits the OS user's real toolchain environment (PATH, real HOME, locale),
/// while scrubbing internal AIC_* control/token variables.
pub(super) fn spawn_os_user(
    root: &Path,
    home: &Path,
    shell_bin: &str,
    cmd: &str,
) -> Result<Spawned> {
    let mut command = Command::new(shell_bin);
    command
        .args(["-c", cmd])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    for (k, _) in std::env::vars_os() {
        if let Some(name) = k.to_str() {
            if name.starts_with("AIC_") {
                command.env_remove(&k);
            }
        }
    }
    command.env("HOME", home);
    let existing_path = std::env::var_os("PATH")
        .map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_default();
    if existing_path.is_empty() {
        command.env("PATH", "/usr/local/bin:/usr/bin:/bin");
    } else if !existing_path
        .split(':')
        .any(|p| p == "/bin" || p == "/usr/bin")
    {
        command.env(
            "PATH",
            format!("{existing_path}:/usr/local/bin:/usr/bin:/bin"),
        );
    }
    if std::env::var_os("TERM").is_none() {
        command.env("TERM", "dumb");
    }
    if std::env::var_os("LANG").is_none() && std::env::var_os("LC_ALL").is_none() {
        command.env("LANG", "C.UTF-8");
    }
    finalize_spawn(command.spawn()?)
}
impl OwnedChild {
    /// Observe root exit without reaping until owned group cleanup.
    pub(super) fn poll_end(&mut self) -> Result<Option<ExitStatus>> {
        // WNOWAIT reserves the exited leader's PID until the owned group
        // is cleaned up. Never signal an arbitrary PID or an already-reaped group.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                self.pid,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if unsafe { info.si_pid() } == 0 {
            return Ok(None);
        }
        unsafe {
            libc::kill(-(self.pid as i32), libc::SIGKILL);
        }
        Ok(Some(self.child.wait()?))
    }
    /// Send only to the reserved group. The shared caller holds its session
    /// lock throughout grace and polls the actual owned exit afterwards.
    pub(super) fn request_stop(&mut self, grace: bool) -> Result<()> {
        if grace {
            let rc = unsafe { libc::kill(-(self.pid as i32), libc::SIGTERM) };
            if rc < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error.into());
                }
            }
            let deadline = Instant::now() + Duration::from_secs(1);
            let scan_available = procfs_scan_available();
            while Instant::now() < deadline {
                if scan_available && owned_group_live(self.pid) == Some(false) {
                    break;
                }
                thread::sleep(
                    Duration::from_millis(10)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
        }
        // Final signal while the original Child still reserves the
        // group identity, even if the root exited during grace. No new
        // individual PID or escaped-group termination authority.
        let rc = unsafe { libc::kill(-(self.pid as i32), libc::SIGKILL) };
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error.into());
            }
        }
        Ok(())
    }
    /// Bounded writes retain the same partial-input outcome as before.
    pub(super) fn send(&mut self, bytes: &[u8]) -> Result<()> {
        let stdin = self.child.stdin.as_mut().context("process stdin closed")?;
        let deadline = Instant::now() + Duration::from_millis(400);
        let mut sent = 0usize;
        while sent < bytes.len() {
            if Instant::now() >= deadline {
                bail!(
                    "process input write deadline reached after {sent}/{} bytes; outcome may be partial, do not retry automatically",
                    bytes.len()
                )
            }
            match stdin.write(&bytes[sent..]) {
                Ok(0) => bail!(
                    "process stdin closed after {sent}/{} bytes; do not retry automatically",
                    bytes.len()
                ),
                Ok(n) => sent += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => bail!(
                    "process input failed after {sent}/{} bytes: {e}; do not retry automatically",
                    bytes.len()
                ),
            }
        }
        Ok(())
    }
}
fn nonblocking(fd: i32) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
fn wait_readable(fd: i32) -> std::io::Result<bool> {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // Keep the existing 5ms closure check interval, but wake immediately
    // for output or hangup. Reads remain nonblocking; HUP is drained to EOF.
    let rc = unsafe { libc::poll(&mut p, 1, 5) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if p.revents & libc::POLLNVAL != 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EBADF));
    }
    if p.revents & libc::POLLERR != 0 && p.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EIO));
    }
    Ok(rc > 0)
}
pub(super) fn spawn_reader<R: Read + AsRawFd + Send + 'static>(
    mut r: R,
    output: Arc<Output>,
    stream: usize,
) {
    thread::spawn(move || {
        let mut bytes = [0u8; 4096];
        let mut pending = Vec::new();
        let mut closing_at = None;
        let mut error = false;
        loop {
            if output.closing.load(Ordering::Acquire) {
                let at = *closing_at.get_or_insert_with(Instant::now);
                if at.elapsed() >= Duration::from_millis(100) {
                    break;
                }
            }
            match r.read(&mut bytes) {
                Ok(0) => break,
                Ok(n) => {
                    let decoded = decode_chunk(&mut pending, &bytes[..n], false);
                    if !decoded.is_empty() {
                        output.buffer.lock().unwrap().append(stream, &decoded);
                        output.changed.notify_all()
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if closing_at.is_some() {
                        break;
                    }
                    match wait_readable(r.as_raw_fd()) {
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            error = true;
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    error = true;
                    break;
                }
            }
        }
        let last = decode_chunk(&mut pending, &[], true);
        let mut b = output.buffer.lock().unwrap();
        b.append(stream, &last);
        b.readers = b.readers.saturating_sub(1);
        b.read_error |= error;
        drop(b);
        output.changed.notify_all()
    });
}
// A read-only, bounded /proc optimization for the original one-second TERM
// grace. It never selects signal targets: the existing reserved group ID
// remains the only target. Unknown process metadata waits the full grace.
fn proc_group_state(stat: &[u8]) -> Option<(u32, bool)> {
    // comm may contain spaces, right parentheses or invalid UTF-8. Everything
    // after its last ')' is the ASCII stat fields (state, ppid, pgrp, ...).
    let end = stat.iter().rposition(|b| *b == b')')?;
    let tail = std::str::from_utf8(&stat[end + 1..]).ok()?;
    let mut fields = tail.split_ascii_whitespace();
    let state = fields.next()?;
    if state.len() != 1 {
        return None;
    }
    fields.next()?; // ppid
    let group = fields.next()?.parse::<u32>().ok()?;
    Some((group, !matches!(state, "Z" | "X" | "x")))
}
fn procfs_scan_available() -> bool {
    // hidepid=2 can omit other-owner entries without giving a read error.
    // On such a mount absence isn't evidence that the group is finished.
    const MOUNTINFO_LIMIT: u64 = 256 * 1024;
    let mut mountinfo = String::new();
    if std::fs::File::open("/proc/self/mountinfo")
        .and_then(|f| f.take(MOUNTINFO_LIMIT + 1).read_to_string(&mut mountinfo))
        .is_err()
        || mountinfo.len() as u64 > MOUNTINFO_LIMIT
    {
        return false;
    }
    procfs_mountinfo_visible(&mountinfo)
}
fn procfs_mountinfo_visible(mountinfo: &str) -> bool {
    let mut seen = false;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let columns: Vec<_> = left.split_ascii_whitespace().collect();
        if columns.get(4) != Some(&"/proc") {
            continue;
        }
        let mut after = right.split_ascii_whitespace();
        if after.next() != Some("proc") {
            return false;
        }
        seen = true;
        after.next(); // mount source
        let Some(super_options) = after.next() else {
            return false;
        };
        let Some(mount_options) = columns.get(5) else {
            return false;
        };
        if mount_options
            .split(',')
            .chain(super_options.split(','))
            .any(|v| {
                v.strip_prefix("hidepid=")
                    .is_some_and(|value| !matches!(value, "0" | "off"))
            })
        {
            return false;
        }
    }
    seen
}
fn owned_group_live(group: u32) -> Option<bool> {
    let entries = std::fs::read_dir("/proc").ok()?;
    // No unbounded procfs sweep on a busy device. A failed or incomplete
    // snapshot cannot justify shortening the grace period.
    let deadline = Instant::now() + Duration::from_millis(25);
    let mut saw_leader = false;
    let mut uncertain = false;
    for entry in entries {
        if Instant::now() >= deadline {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        // The kernel stat fields are small. No cmdline, environment, file
        // content or unrelated process details are retained or exposed.
        let mut data = Vec::new();
        match std::fs::File::open(entry.path().join("stat"))
            .and_then(|f| f.take(4097).read_to_end(&mut data))
        {
            Ok(_) if data.len() <= 4096 => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            _ => {
                uncertain = true;
                continue;
            }
        }
        let Some((pgrp, live)) = proc_group_state(&data) else {
            uncertain = true;
            continue;
        };
        if pgrp != group {
            continue;
        }
        if pid == group {
            saw_leader = true;
        }
        if live {
            return Some(true);
        }
    }
    // The root Child is held unreaped by the caller. Without observing that
    // leader in this procfs namespace, the group membership is not known.
    (!uncertain && saw_leader).then_some(false)
}
pub(super) fn system_list() -> Result<Value> {
    let uid = unsafe { libc::geteuid() }.to_string();
    let out = Command::new("/bin/ps")
        .args(["-u", &uid, "-o", "pid=,pcpu=,pmem=,comm="])
        .output()?;
    ensure!(out.status.success(), "ps could not list processes");
    Ok(ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .take(1000)
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let pid = f.next()?;
            let cpu = f.next()?;
            let mem = f.next()?;
            let name = f.collect::<Vec<_>>().join(" ");
            Some(format!(
                "PID: {pid}, Command: {name}, CPU: {cpu}, Memory: {mem}"
            ))
        })
        .collect::<Vec<_>>()
        .join("\n")))
}
pub(super) fn ending(status: ExitStatus) -> String {
    if let Some(code) = status.code() {
        format!("exit code {code}")
    } else {
        let sig = status.signal().unwrap_or(0);
        let name = match sig {
            libc::SIGTERM => "SIGTERM",
            libc::SIGKILL => "SIGKILL",
            libc::SIGINT => "SIGINT",
            libc::SIGHUP => "SIGHUP",
            libc::SIGPIPE => "SIGPIPE",
            libc::SIGSEGV => "SIGSEGV",
            _ => return format!("signal {sig}"),
        };
        format!("signal {name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn procfs_scan_requires_visible_process_mount() {
        let visible = "10 9 0:1 / /proc rw - proc proc rw,hidepid=0";
        let hidden = "11 10 0:2 / /proc rw - proc proc rw,hidepid=2";
        let not_proc = "10 9 0:1 / /proc rw - tmpfs tmpfs rw";
        assert!(procfs_mountinfo_visible(visible));
        assert!(!procfs_mountinfo_visible(hidden));
        assert!(!procfs_mountinfo_visible(&format!("{visible}\n{hidden}")));
        assert!(!procfs_mountinfo_visible(not_proc));
        assert!(!procfs_mountinfo_visible(""));
    }
    #[test]
    fn proc_stat_group_reader_handles_process_names_and_zombies() {
        assert_eq!(
            proc_group_state(b"12 (ordinary) S 1 12 12 0"),
            Some((12, true))
        );
        assert_eq!(
            proc_group_state(b"12 (has ) spaces \xff) Z 1 12 12 0"),
            Some((12, false))
        );
        assert_eq!(proc_group_state(b"12 (name) X 1 4 12 0"), Some((4, false)));
        assert_eq!(proc_group_state(b"12 (name) R 1"), None);
    }
    #[test]
    fn pipe_readiness_preserves_data_and_hangup() {
        use std::os::unix::net::UnixStream;
        let (mut r, mut w) = UnixStream::pair().unwrap();
        r.set_nonblocking(true).unwrap();
        assert!(!wait_readable(r.as_raw_fd()).unwrap());
        w.write_all("你".as_bytes()).unwrap();
        assert!(wait_readable(r.as_raw_fd()).unwrap());
        let mut buf = [0; 3];
        r.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, "你".as_bytes());
        drop(w);
        assert!(wait_readable(r.as_raw_fd()).unwrap());
        assert_eq!(r.read(&mut buf).unwrap(), 0);
    }
}
