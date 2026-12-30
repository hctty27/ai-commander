//! Linux same-account, exact-process, one-shot local stop-if-idle control.
//! The abstract Unix socket is never network-addressable and leaves no
//! stale pathname after exit. It is NOT a privilege boundary against the
//! installation owner: both peers must be that real UID/GID and mapped
//! exact installed executable. The runtime admits requests only at its
//! serialized idle boundary, not in a separate stopping thread.
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        linux::net::SocketAddrExt,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::{SocketAddr, UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const WINDOW_NS: u64 = 4_000_000_000;
const MARGIN_NS: u64 = 100_000_000;
const REQUEST_MAGIC: &[u8; 8] = b"AICIDL01";
const RESPONSE_MAGIC: &[u8; 8] = b"AICIDO01";
const REQUEST_LEN: usize = 40;
const RESPONSE_LEN: usize = 25;
const BUSY: u8 = 1;
const STOPPING: u8 = 2;
type Id = (u64, u64);

fn id(m: &fs::Metadata) -> Id {
    (m.dev(), m.ino())
}
fn now_ns() -> Result<u64> {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    ensure!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) } == 0,
        "local monotonic clock unavailable"
    );
    let seconds = u64::try_from(t.tv_sec)?;
    let nanos = u64::try_from(t.tv_nsec)?;
    ensure!(nanos < 1_000_000_000, "invalid monotonic clock");
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|v| v.checked_add(nanos))
        .context("local monotonic clock overflow")
}
fn fresh(deadline: u64) -> Result<bool> {
    let now = now_ns()?;
    Ok(deadline
        .checked_sub(now)
        .is_some_and(|v| v >= MARGIN_NS && v <= WINDOW_NS))
}
fn remaining(deadline: u64) -> Result<Duration> {
    deadline
        .checked_sub(now_ns()?)
        .filter(|v| *v > 0 && *v <= WINDOW_NS)
        .map(Duration::from_nanos)
        .context("local idle request expired")
}
fn start_ticks(pid: u32) -> Result<u64> {
    ensure!(
        pid > 0 && pid <= i32::MAX as u32,
        "invalid local process ID"
    );
    let raw = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // comm may contain spaces and closing parentheses. Field 3 begins
    // after the final ')'; starttime is field 22.
    raw.rsplit_once(')')
        .context("invalid local process stamp")?
        .1
        .split_ascii_whitespace()
        .nth(19)
        .context("missing local process stamp")?
        .parse()
        .context("invalid local process start time")
}
fn peer(fd: RawFd) -> Result<libc::ucred> {
    let mut value: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    ensure!(
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut value as *mut libc::ucred).cast(),
                &mut size,
            )
        } == 0
            && size as usize == std::mem::size_of::<libc::ucred>(),
        "local peer credential unavailable"
    );
    ensure!(value.pid > 0, "invalid local peer process");
    Ok(value)
}

pub(crate) struct Owner {
    prefix: PathBuf,
    pub(crate) dir: File,
    binary: File,
    pub(crate) uid: u32,
    gid: u32,
}
impl Owner {
    pub(crate) fn open(prefix: &Path) -> Result<Self> {
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        ensure!(
            unsafe { libc::getuid() == uid && libc::getgid() == gid } && (uid == 0) == (gid == 0),
            "idle control requires actual installing account"
        );
        crate::os_user_identity::actual_subject(uid == 0)?;
        ensure!(
            prefix.is_absolute() && prefix.canonicalize()? == prefix,
            "idle control requires canonical installed prefix"
        );
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(prefix)?;
        let binary = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(prefix.join("agent"))?;
        let owner = Self {
            prefix: prefix.to_owned(),
            dir,
            binary,
            uid,
            gid,
        };
        owner.revalidate()?;
        Ok(owner)
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        ensure!(
            unsafe {
                libc::geteuid() == self.uid
                    && libc::getuid() == self.uid
                    && libc::getegid() == self.gid
                    && libc::getgid() == self.gid
            },
            "idle control local account changed"
        );
        if self.uid == 0 {
            for path in self.prefix.ancestors() {
                let m = fs::symlink_metadata(path)?;
                ensure!(
                    m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
                    "unsafe root idle-control ancestor"
                );
            }
        }
        let named_dir = fs::symlink_metadata(&self.prefix)?;
        let dir = self.dir.metadata()?;
        let named_bin = fs::symlink_metadata(self.prefix.join("agent"))?;
        let binary = self.binary.metadata()?;
        let running = fs::metadata("/proc/self/exe")?;
        ensure!(
            self.prefix.canonicalize()? == self.prefix
                && named_dir.is_dir()
                && dir.is_dir()
                && id(&named_dir) == id(&dir)
                && named_dir.uid() == self.uid
                && dir.uid() == self.uid
                && named_dir.mode() & 0o777 == 0o700
                && dir.mode() & 0o777 == 0o700,
            "idle-control prefix identity changed"
        );
        ensure!(
            named_bin.is_file()
                && binary.is_file()
                && id(&named_bin) == id(&binary)
                && id(&running) == id(&binary)
                && named_bin.uid() == self.uid
                && binary.uid() == self.uid
                && named_bin.nlink() == 1
                && binary.nlink() == 1
                && named_bin.mode() & 0o777 == 0o700
                && binary.mode() & 0o777 == 0o700,
            "idle control requires exact current private installed executable"
        );
        Ok(())
    }
    fn address_name(&self, pid: u32, start: u64) -> Result<String> {
        let (dev, ino) = id(&self.dir.metadata()?);
        Ok(format!(
            "aic-idle-v1-{:x}-{dev:x}-{ino:x}-{pid:x}-{start:x}",
            self.uid
        ))
    }
    fn address(&self, pid: u32, start: u64) -> Result<SocketAddr> {
        Ok(SocketAddr::from_abstract_name(
            self.address_name(pid, start)?.as_bytes(),
        )?)
    }
    fn verify_peer(&self, fd: RawFd, expected_pid: Option<u32>, start: u64) -> Result<()> {
        self.revalidate()?;
        let value = peer(fd)?;
        let pid = value.pid as u32;
        ensure!(
            value.uid == self.uid && value.gid == self.gid && expected_pid.is_none_or(|p| p == pid),
            "local idle-control peer credential refused"
        );
        ensure!(
            start > 0 && start_ticks(pid)? == start,
            "local idle-control peer stamp changed"
        );
        let image = fs::metadata(format!("/proc/{pid}/exe"))?;
        ensure!(
            image.is_file()
                && id(&image) == id(&self.binary.metadata()?)
                && start_ticks(pid)? == start,
            "local idle-control peer executable changed"
        );
        Ok(())
    }
}

fn frame(deadline: u64, start: u64, nonce: Uuid) -> [u8; REQUEST_LEN] {
    let mut data = [0; REQUEST_LEN];
    data[..8].copy_from_slice(REQUEST_MAGIC);
    data[8..16].copy_from_slice(&deadline.to_be_bytes());
    data[16..24].copy_from_slice(&start.to_be_bytes());
    data[24..].copy_from_slice(nonce.as_bytes());
    data
}
fn parse(data: &[u8; REQUEST_LEN]) -> Result<(u64, u64, Uuid)> {
    ensure!(
        &data[..8] == REQUEST_MAGIC,
        "invalid idle-control operation"
    );
    let deadline = u64::from_be_bytes(data[8..16].try_into()?);
    let start = u64::from_be_bytes(data[16..24].try_into()?);
    let nonce = Uuid::from_bytes(data[24..].try_into()?);
    ensure!(
        fresh(deadline)? && start > 0 && !nonce.is_nil(),
        "expired or invalid idle-control request"
    );
    Ok((deadline, start, nonce))
}
fn response(nonce: Uuid, state: u8) -> [u8; RESPONSE_LEN] {
    let mut data = [0; RESPONSE_LEN];
    data[..8].copy_from_slice(RESPONSE_MAGIC);
    data[8..24].copy_from_slice(nonce.as_bytes());
    data[24] = state;
    data
}

pub(crate) struct IdleControl {
    owner: Owner,
    listener: tokio::net::UnixListener,
    // Only live request nonces. Busy decisions consume the request too.
    seen: Mutex<Vec<(Uuid, u64)>>,
}
pub(crate) struct IdleRequest {
    stream: tokio::net::UnixStream,
    deadline: u64,
    start: u64,
    nonce: Uuid,
}
impl IdleControl {
    /// Called only inside the actual validated OS-user runtime, while its
    /// native install-prefix flock is held. A collision disables this local
    /// convenience, never falls back to a signal or takes over a socket.
    pub(crate) fn bind(prefix: &Path) -> Result<Self> {
        let owner = Owner::open(prefix)?;
        let pid = std::process::id();
        let listener = UnixListener::bind_addr(&owner.address(pid, start_ticks(pid)?)?)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            owner,
            listener: tokio::net::UnixListener::from_std(listener)?,
            seen: Mutex::new(Vec::new()),
        })
    }
    /// This future may be cancelled by an arriving real runtime frame.
    /// Dropping a partial or late request cannot produce a deferred stop.
    pub(crate) async fn request(&self) -> IdleRequest {
        loop {
            let candidate = async {
                let (mut stream, _) = self.listener.accept().await?;
                let p = peer(stream.as_raw_fd())?;
                ensure!(
                    p.uid == self.owner.uid && p.gid == self.owner.gid,
                    "wrong local idle-control account"
                );
                let mut data = [0u8; REQUEST_LEN];
                tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut data))
                    .await??;
                let (deadline, start, nonce) = parse(&data)?;
                self.owner.verify_peer(stream.as_raw_fd(), None, start)?;
                // Exactly one fixed request followed by client's EOF.
                let mut tail = [0u8; 1];
                ensure!(
                    tokio::time::timeout(remaining(deadline)?, stream.read(&mut tail)).await?? == 0,
                    "unexpected local idle-control request data"
                );
                ensure!(fresh(deadline)?, "expired local idle-control request");
                {
                    let now = now_ns()?;
                    let mut seen = self
                        .seen
                        .lock()
                        .map_err(|_| anyhow::anyhow!("idle-control replay state unavailable"))?;
                    seen.retain(|(_, expiry)| *expiry > now);
                    ensure!(
                        seen.len() < 128 && !seen.iter().any(|(id, _)| *id == nonce),
                        "replayed or over-capacity local idle-control request"
                    );
                    seen.push((nonce, deadline));
                }
                Ok::<_, anyhow::Error>(IdleRequest {
                    stream,
                    deadline,
                    start,
                    nonce,
                })
            }
            .await;
            match candidate {
                Ok(request) => return request,
                Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        }
    }
    /// A true response grants stop ONLY to the current serialized admission
    /// loop. Caller must immediately exit that loop; no job may run next.
    pub(crate) async fn decide(&self, mut req: IdleRequest, busy: bool) -> bool {
        let result = async {
            self.owner
                .verify_peer(req.stream.as_raw_fd(), None, req.start)?;
            ensure!(fresh(req.deadline)?, "expired local idle-control request");
            let state = if busy { BUSY } else { STOPPING };
            tokio::time::timeout(
                remaining(req.deadline)?,
                req.stream.write_all(&response(req.nonce, state)),
            )
            .await??;
            Ok::<_, anyhow::Error>(!busy && fresh(req.deadline)?)
        }
        .await;
        result.unwrap_or(false)
    }
}

// Nonblocking abstract connect: an occupied backlog or unavailable peer
// is refused immediately, not a hidden unbounded wait in the CLI.
fn connect_now(name: &str) -> Result<UnixStream> {
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    ensure!(
        name.len() < addr.sun_path.len(),
        "local idle address too long"
    );
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in addr.sun_path[1..].iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len();
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    if unsafe {
        libc::connect(
            fd,
            (&addr as *const libc::sockaddr_un).cast(),
            len as libc::socklen_t,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

fn write_before(stream: &mut UnixStream, mut data: &[u8], deadline: u64) -> Result<()> {
    while !data.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        match stream.write(data) {
            Ok(0) => bail!("local idle-control request write ended"),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
fn read_before(stream: &mut UnixStream, mut data: &mut [u8], deadline: u64) -> Result<()> {
    while !data.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        match stream.read(data) {
            Ok(0) => bail!("local idle-control response ended"),
            Ok(n) => data = &mut data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Fixed local operation for the signed installer after its existing explicit
/// owner confirmation and service identity verification. Not a general IPC.
pub fn stop_if_idle(args: &[String]) -> Result<()> {
    let [prefix_flag, prefix, pid_flag, pid, start_flag, start] = args else {
        bail!("expected remote --stop-if-idle --prefix ABS --pid PID --start-ticks TICKS");
    };
    ensure!(
        prefix_flag == "--prefix" && pid_flag == "--pid" && start_flag == "--start-ticks",
        "invalid stop-if-idle arguments"
    );
    let pid: u32 = pid.parse()?;
    let start: u64 = start.parse()?;
    let owner = Owner::open(Path::new(prefix))?;
    ensure!(start_ticks(pid)? == start, "local runtime process changed");
    let deadline = now_ns()?
        .checked_add(WINDOW_NS)
        .context("idle-control deadline overflow")?;
    let nonce = Uuid::new_v4();
    let mut stream = connect_now(&owner.address_name(pid, start)?)
        .context("safe local idle control unavailable; explicitly stop the old service or retry")?;
    owner.verify_peer(stream.as_raw_fd(), Some(pid), start)?;
    write_before(
        &mut stream,
        &frame(deadline, start_ticks(std::process::id())?, nonce),
        deadline,
    )?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut data = [0u8; RESPONSE_LEN];
    read_before(&mut stream, &mut data, deadline)
        .context("runtime busy or idle decision unavailable; retry manually")?;
    ensure!(
        fresh(deadline)? && &data[..8] == RESPONSE_MAGIC && &data[8..24] == nonce.as_bytes(),
        "local idle-control decision expired or mismatched"
    );
    match data[24] {
        BUSY => bail!("AI Commander is busy; no stop requested. Retry when its tasks finish."),
        STOPPING => {
            // The installer still verifies the exact service is inactive and
            // native upgrade holds the exclusive prefix lock before mutation.
            println!("Verified local runtime idle stop accepted.");
            Ok(())
        }
        _ => bail!("invalid local idle-control decision"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_same_account_idle_socket_processes() -> Result<()> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        use std::process::{Child, Command};
        struct Fixture {
            path: PathBuf,
            child: Option<Child>,
        }
        impl Drop for Fixture {
            fn drop(&mut self) {
                if let Some(child) = self.child.as_mut() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                let _ = fs::remove_dir_all(&self.path);
            }
        }
        let root = unsafe { libc::geteuid() } == 0;
        let home = crate::os_user_identity::actual_home(root)?;
        let prefix = home.join(format!(".aic-idle-test-{}", Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&prefix)?;
        let mut fixture = Fixture {
            path: prefix.clone(),
            child: None,
        };
        let executable = prefix.join("agent");
        fs::copy(std::env::current_exe()?, &executable)?;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))?;
        let child_command = |mode: &str| {
            let mut cmd = Command::new(&executable);
            cmd.args([
                "--ignored",
                "--exact",
                "linux_idle_control::tests::idle_fixture_child",
                "--nocapture",
            ])
            .env("AIC_IDLE_FIXTURE_MODE", mode)
            .env("AIC_IDLE_FIXTURE_PREFIX", &prefix);
            cmd
        };
        let child = child_command("server").spawn()?;
        let pid = child.id();
        fixture.child = Some(child);
        let start = start_ticks(pid)?;
        let begun = std::time::Instant::now();
        while !prefix.join("ready").is_file() {
            ensure!(
                fixture.child.as_mut().unwrap().try_wait()?.is_none(),
                "idle fixture server exited"
            );
            ensure!(
                begun.elapsed() < Duration::from_secs(10),
                "idle fixture startup timed out"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        // Root/ordinary server holds the exact native prefix flock as the
        // product runtime does. The local updater may not acquire it yet.
        let competing = File::open(&prefix)?;
        assert_ne!(
            unsafe { libc::flock(competing.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let (dev, ino) = id(&competing.metadata()?);
        let uid = unsafe { libc::geteuid() };

        // Same UID but different mapped executable must not get a decision.
        let mut wrong = connect_now(&format!(
            "aic-idle-v1-{uid:x}-{dev:x}-{ino:x}-{pid:x}-{start:x}"
        ))?;
        let deadline = now_ns()?.checked_add(WINDOW_NS / 2).unwrap();
        wrong.set_read_timeout(Some(Duration::from_secs(2)))?;
        wrong.write_all(&frame(
            deadline,
            start_ticks(std::process::id())?,
            Uuid::new_v4(),
        ))?;
        wrong.shutdown(std::net::Shutdown::Write)?;
        let mut invalid_response = [0u8; RESPONSE_LEN];
        assert!(wrong.read_exact(&mut invalid_response).is_err());
        drop(wrong);

        for operation in ["stale", "busy", "idle"] {
            let status = child_command(operation)
                .env("AIC_IDLE_FIXTURE_PID", pid.to_string())
                .env("AIC_IDLE_FIXTURE_START", start.to_string())
                .status()?;
            ensure!(status.success(), "idle fixture client {operation} failed");
            if operation != "idle" {
                assert!(fixture.child.as_mut().unwrap().try_wait()?.is_none());
            }
        }
        let begun = std::time::Instant::now();
        loop {
            if let Some(status) = fixture.child.as_mut().unwrap().try_wait()? {
                ensure!(status.success(), "idle fixture server failed");
                fixture.child = None;
                break;
            }
            ensure!(
                begun.elapsed() < Duration::from_secs(10),
                "idle fixture did not stop"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            unsafe { libc::flock(competing.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        println!(
            "ACTUAL_SAME_UID_IDLE_CONTROL uid={uid} wrong_image=refused stale=refused busy=retained replay=refused idle=stopped prefix_lock=released"
        );
        Ok(())
    }

    // Executes only as an explicitly selected child of the isolated fixture.
    #[test]
    #[ignore]
    fn idle_fixture_child() -> Result<()> {
        let mode = std::env::var("AIC_IDLE_FIXTURE_MODE")?;
        let prefix = PathBuf::from(
            std::env::var_os("AIC_IDLE_FIXTURE_PREFIX").context("missing fixture prefix")?,
        );
        if mode == "server" {
            let lock = File::open(&prefix)?;
            ensure!(
                unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
                "synthetic prefix lock refused"
            );
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            return rt.block_on(async {
                let control = IdleControl::bind(&prefix)?;
                fs::write(prefix.join("ready"), b"ready")?;
                let req = tokio::time::timeout(Duration::from_secs(30), control.request()).await?;
                assert!(!control.decide(req, true).await);
                let req = tokio::time::timeout(Duration::from_secs(30), control.request()).await?;
                assert!(control.decide(req, false).await);
                Ok(())
            });
        }
        let pid: u32 = std::env::var("AIC_IDLE_FIXTURE_PID")?.parse()?;
        let start: u64 = std::env::var("AIC_IDLE_FIXTURE_START")?.parse()?;
        if mode == "stale" {
            let owner = Owner::open(&prefix)?;
            let mut stream = connect_now(&owner.address_name(pid, start)?)?;
            owner.verify_peer(stream.as_raw_fd(), Some(pid), start)?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            stream.write_all(&frame(
                now_ns()?,
                start_ticks(std::process::id())?,
                Uuid::new_v4(),
            ))?;
            stream.shutdown(std::net::Shutdown::Write)?;
            let mut data = [0u8; RESPONSE_LEN];
            assert!(stream.read_exact(&mut data).is_err());
            return Ok(());
        }
        let args = vec![
            "--prefix".to_owned(),
            prefix
                .to_str()
                .context("fixture prefix encoding")?
                .to_owned(),
            "--pid".to_owned(),
            pid.to_string(),
            "--start-ticks".to_owned(),
            start.to_string(),
        ];
        if mode == "busy" {
            let owner = Owner::open(&prefix)?;
            let deadline = now_ns()?.checked_add(WINDOW_NS).unwrap();
            let nonce = Uuid::new_v4();
            let raw = frame(deadline, start_ticks(std::process::id())?, nonce);
            let request = || -> Result<UnixStream> {
                let mut stream = connect_now(&owner.address_name(pid, start)?)?;
                owner.verify_peer(stream.as_raw_fd(), Some(pid), start)?;
                write_before(&mut stream, &raw, deadline)?;
                stream.shutdown(std::net::Shutdown::Write)?;
                Ok(stream)
            };
            let mut stream = request()?;
            let mut got = [0u8; RESPONSE_LEN];
            read_before(&mut stream, &mut got, deadline)?;
            assert_eq!(got, response(nonce, BUSY));
            drop(stream);
            // Replaying the now-consumed Busy request must not be able to
            // stop when the same runtime becomes idle, even before expiry.
            let mut replay = request()?;
            assert!(read_before(&mut replay, &mut got, deadline).is_err());
            return Ok(());
        }
        ensure!(mode == "idle", "unexpected fixture mode");
        stop_if_idle(&args)
    }

    #[test]
    fn fixed_idle_frame_deadline_and_monotonic_refusal() -> Result<()> {
        let now = now_ns()?;
        let nonce = Uuid::new_v4();
        let start = start_ticks(std::process::id())?;
        let deadline = now.checked_add(WINDOW_NS / 2).unwrap();
        assert_eq!(
            parse(&frame(deadline, start, nonce))?,
            (deadline, start, nonce)
        );
        assert!(parse(&frame(now, start, nonce)).is_err());
        assert!(
            parse(&frame(
                now.checked_add(WINDOW_NS * 2).unwrap(),
                start,
                nonce
            ))
            .is_err()
        );
        assert!(parse(&frame(deadline, start, Uuid::nil())).is_err());
        let mut changed = frame(deadline, start, nonce);
        changed[0] ^= 1;
        assert!(parse(&changed).is_err());
        assert_ne!(response(nonce, BUSY), response(nonce, STOPPING));
        Ok(())
    }
}
