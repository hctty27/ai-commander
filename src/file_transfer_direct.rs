//! A single authenticated direct transfer. Private LAN and separately
//! negotiated attested public route; no persistent listener or generic dial.
//! Destination commit remains solely in the native transfer kernel.
use crate::{
    file_transfer_kernel::TransferKernel,
    wire::{
        DirectEndpoint, DirectStatus, PublicDirectEndpoint, public_direct_addresses,
        public_direct_ip,
    },
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

const CHUNK: usize = 1024 * 1024;
const ACK_WINDOW: usize = 4;
const V1_MAX_BYTES: u64 = 1024 * 1024 * 1024;
const V2_MAX_BYTES: u64 = i64::MAX as u64;
fn max_bytes(extended: bool) -> u64 {
    if extended { V2_MAX_BYTES } else { V1_MAX_BYTES }
}
const CERT_MAX: usize = 4096;
const SECRET_BYTES: usize = 32;
const SERVER_NAME: &str = "aic-direct.invalid";
const MAGIC: &[u8; 8] = b"AICFTD1\0";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(12);
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const SESSION_TIMEOUT: Duration = Duration::from_secs(600);
const PENDING: u8 = 0;
const ACTIVE: u8 = 1;
const COMPLETE: u8 = 2;
const FAILED: u8 = 3;
const CANCELLED: u8 = 4;

#[derive(Clone)]
struct Metadata {
    size: u64,
    sha256: String,
    offset: u64,
}
trait TransferIo: Send + 'static {
    fn metadata(&self) -> Result<Metadata>;
    fn source(&self) -> bool;
    fn read(&mut self, offset: u64, limit: u32) -> Result<Vec<u8>>;
    fn write(&mut self, offset: u64, bytes: &[u8]) -> Result<u64>;
}
impl TransferIo for TransferKernel {
    fn metadata(&self) -> Result<Metadata> {
        ensure!(
            !self.is_finished() && !self.is_cancelled(),
            "direct transfer is not active"
        );
        let m = self.status().context("direct transfer is not open")?;
        Ok(Metadata {
            size: m.size,
            sha256: m.sha256.clone(),
            offset: m.offset,
        })
    }
    fn source(&self) -> bool {
        !self.is_destination()
    }
    fn read(&mut self, offset: u64, limit: u32) -> Result<Vec<u8>> {
        TransferKernel::read(self, offset, limit)
    }
    fn write(&mut self, offset: u64, bytes: &[u8]) -> Result<u64> {
        TransferKernel::write(self, offset, bytes)
    }
}

/// The worker owns its listener/connection; cancellation waits for worker exit,
/// so a subsequent relay cannot race its mutable file operations.
pub struct DirectTask {
    state: Arc<AtomicU8>,
    cancelled: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}
impl DirectTask {
    pub fn status(&self) -> DirectStatus {
        match self.state.load(Ordering::Acquire) {
            COMPLETE => DirectStatus::Complete,
            FAILED => DirectStatus::Failed,
            CANCELLED => DirectStatus::Cancelled,
            p if self.worker.as_ref().is_some_and(JoinHandle::is_finished) && p <= ACTIVE => {
                DirectStatus::Failed
            }
            ACTIVE => DirectStatus::Active,
            _ => DirectStatus::Pending,
        }
    }
    /// Must be called without holding the transfer-kernel mutex.
    pub fn cancel(&mut self) -> Result<()> {
        self.cancelled.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| anyhow!("direct transfer worker panicked"))?;
        }
        if self.state.load(Ordering::Acquire) <= ACTIVE {
            self.state.store(CANCELLED, Ordering::Release);
        }
        Ok(())
    }
}
impl Drop for DirectTask {
    fn drop(&mut self) {
        let _ = self.cancel();
    }
}

// The original capability has an absolute 600-second lifetime. The
// negotiated extended capability instead expires after 600 seconds without
// actual successfully transferred chunks, never because a large file takes
// longer than ten minutes. Handshake/accept/socket bounds remain independent.
#[derive(Clone)]
struct TransferClock {
    absolute: Option<Instant>,
    last_progress: Arc<Mutex<Instant>>,
}
impl TransferClock {
    fn new(extended: bool, now: Instant) -> Self {
        Self {
            absolute: (!extended).then_some(now + SESSION_TIMEOUT),
            last_progress: Arc::new(Mutex::new(now)),
        }
    }
    fn extended(&self) -> bool {
        self.absolute.is_none()
    }
    fn deadline(&self) -> io::Result<Instant> {
        if let Some(deadline) = self.absolute {
            return Ok(deadline);
        }
        let last = self.last_progress.lock().map_err(|_| {
            io::Error::new(io::ErrorKind::Other, "direct progress clock unavailable")
        })?;
        Ok(*last + SESSION_TIMEOUT)
    }
    fn mark_progress(&self) -> Result<()> {
        self.mark_progress_at(Instant::now())
    }
    fn mark_progress_at(&self, now: Instant) -> Result<()> {
        if self.extended() {
            let mut last = self
                .last_progress
                .lock()
                .map_err(|_| anyhow!("direct progress clock unavailable"))?;
            ensure!(now < *last + SESSION_TIMEOUT, "direct transfer timed out");
            *last = now;
        }
        Ok(())
    }
}
struct WorkerControl {
    state: Arc<AtomicU8>,
    cancel: Arc<AtomicBool>,
    clock: TransferClock,
}
impl WorkerControl {
    fn check(&self) -> Result<()> {
        ensure!(
            !self.cancel.load(Ordering::Acquire),
            "direct transfer cancelled"
        );
        ensure!(
            Instant::now() < self.clock.deadline()?,
            "direct transfer timed out"
        );
        Ok(())
    }
    fn mark_progress(&self) -> Result<()> {
        self.check()?;
        self.clock.mark_progress()
    }
    fn active(&self) {
        self.state.store(ACTIVE, Ordering::Release);
    }
}
fn spawn(
    extended: bool,
    work: impl FnOnce(&WorkerControl) -> Result<()> + Send + 'static,
) -> Result<DirectTask> {
    let state = Arc::new(AtomicU8::new(PENDING));
    let cancelled = Arc::new(AtomicBool::new(false));
    let control = WorkerControl {
        state: Arc::clone(&state),
        cancel: Arc::clone(&cancelled),
        clock: TransferClock::new(extended, Instant::now()),
    };
    let worker = thread::Builder::new()
        .name("aic-direct-transfer".into())
        .spawn(move || {
            // Production errors deliberately never log secret, path, certificate
            // or endpoint. Synthetic unit/benchmark harness can expose only the
            // safe IO error category for cross-platform diagnostics.
            let result = work(&control);
            #[cfg(test)]
            if let Err(error) = &result {
                let category = error.chain().find_map(|cause| {
                    cause
                        .downcast_ref::<io::Error>()
                        .map(|io| (io.kind(), io.raw_os_error()))
                });
                eprintln!("synthetic direct worker refused; io_category={category:?}");
            }
            let success = result.is_ok();
            let status = if control.cancel.load(Ordering::Acquire) {
                CANCELLED
            } else if success {
                COMPLETE
            } else {
                FAILED
            };
            control.state.store(status, Ordering::Release);
        })?;
    Ok(DirectTask {
        state,
        cancelled,
        worker: Some(worker),
    })
}

fn fixture_loopback() -> bool {
    // Only a synthetic local debug Agent with an explicitly configured TLS
    // CA (or a Rust unit test) may exercise the loopback transport. Release
    // builds never admit a loopback peer, even with a custom CA.
    cfg!(test) || (cfg!(debug_assertions) && crate::tls_client::explicit_ca())
}
fn usable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || (fixture_loopback() && ip.is_loopback()),
        IpAddr::V6(ip) => {
            (ip.segments()[0] & 0xfe00) == 0xfc00 || (fixture_loopback() && ip.is_loopback())
        }
    }
}
fn host_ipv4(ip: Ipv4Addr) -> bool {
    // /24 network and broadcast addresses are not dialled as device hosts.
    !matches!(ip.octets()[3], 0 | 255)
}
fn host_ipv6(ip: Ipv6Addr) -> bool {
    // no subnet-router anycast or IPv4-mapped address
    ip.segments()[4..].iter().any(|n| *n != 0)
}
fn same_lan(local: IpAddr, peer: IpAddr) -> bool {
    if !usable(local) || !usable(peer) {
        return false;
    }
    match (local, peer) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            host_ipv4(a) && host_ipv4(b) && a.octets()[..3] == b.octets()[..3]
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            host_ipv6(a) && host_ipv6(b) && a.segments()[..4] == b.segments()[..4]
        }
        _ => false,
    }
}
#[derive(Clone, Copy)]
enum Route {
    Lan(IpAddr),
    Public {
        local: IpAddr,
        expected_peer: IpAddr,
    },
}
impl Route {
    fn local(self) -> IpAddr {
        match self {
            Self::Lan(ip) | Self::Public { local: ip, .. } => ip,
        }
    }
    fn admits_peer(self, peer: IpAddr) -> bool {
        match self {
            Self::Lan(local) => same_lan(local, peer),
            Self::Public { expected_peer, .. } => peer == expected_peer,
        }
    }
    fn is_public(self) -> bool {
        matches!(self, Self::Public { .. })
    }
}
// Public source must actually own the exact independently attested global IP.
// Destination may bind the ordinary local outbound WSS interface behind NAT;
// exact attested public egress is enforced by the source, not guessed here.
fn public_route(local: IpAddr, source: &str, destination: &str, is_source: bool) -> Result<Route> {
    let (src, dst) = public_direct_addresses(source, destination)
        .context("public direct peer identity refused")?;
    if is_source {
        ensure!(
            local == src,
            "public listener must own attested source interface"
        );
        return Ok(Route::Public {
            local,
            expected_peer: dst,
        });
    }
    ensure!(
        local.is_ipv4() == src.is_ipv4(),
        "public direct local address family changed"
    );
    let private_outbound = match local {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            ip.is_private() || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(ip) => ip.is_unique_local(),
    };
    ensure!(
        local == dst || private_outbound,
        "public destination local interface not eligible"
    );
    ensure!(local != src, "public direct cannot dial own interface");
    Ok(Route::Public {
        local,
        expected_peer: src,
    })
}
fn decode_secret(secret: &str) -> Result<[u8; SECRET_BYTES]> {
    ensure!(secret.len() == 43, "invalid direct credential");
    let bytes = URL_SAFE_NO_PAD
        .decode(secret)
        .map_err(|_| anyhow!("invalid direct credential"))?;
    ensure!(
        URL_SAFE_NO_PAD.encode(&bytes) == secret,
        "invalid direct credential"
    );
    bytes
        .try_into()
        .map_err(|_| anyhow!("invalid direct credential"))
}
fn exact_ids(transfer_id: Uuid, source_id: Uuid, dest_id: Uuid) -> Result<[u8; 48]> {
    ensure!(
        !transfer_id.is_nil() && !source_id.is_nil() && !dest_id.is_nil() && source_id != dest_id,
        "invalid direct transfer identity"
    );
    let mut ids = [0u8; 48];
    ids[..16].copy_from_slice(transfer_id.as_bytes());
    ids[16..32].copy_from_slice(source_id.as_bytes());
    ids[32..].copy_from_slice(dest_id.as_bytes());
    Ok(ids)
}
fn valid_meta(meta: &Metadata, extended: bool) -> Result<()> {
    ensure!(
        meta.size <= max_bytes(extended)
            && meta.offset <= meta.size
            && meta.sha256.len() == 64
            && meta
                .sha256
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "invalid direct metadata"
    );
    Ok(())
}
fn lock_meta<T: TransferIo>(
    kernel: &Arc<Mutex<T>>,
    source: bool,
    extended: bool,
) -> Result<Metadata> {
    let k = kernel
        .lock()
        .map_err(|_| anyhow!("direct transfer kernel lock failed"))?;
    ensure!(k.source() == source, "incorrect direct transfer role");
    let meta = k.metadata()?;
    valid_meta(&meta, extended)?;
    Ok(meta)
}
fn encode_meta(meta: &Metadata) -> [u8; 80] {
    let mut value = [0u8; 80];
    value[..8].copy_from_slice(&meta.size.to_be_bytes());
    value[8..16].copy_from_slice(&meta.offset.to_be_bytes());
    value[16..].copy_from_slice(meta.sha256.as_bytes());
    value
}
fn decode_meta(bytes: [u8; 80], extended: bool) -> Result<Metadata> {
    let meta = Metadata {
        size: u64::from_be_bytes(bytes[..8].try_into()?),
        offset: u64::from_be_bytes(bytes[8..16].try_into()?),
        sha256: std::str::from_utf8(&bytes[16..])?.to_owned(),
    };
    valid_meta(&meta, extended)?;
    Ok(meta)
}
fn configure_socket(stream: &TcpStream) -> Result<()> {
    // Winsock accepted sockets can inherit nonblocking mode from the
    // nonblocking listener. rustls complete_io below uses bounded blocking
    // reads/writes; normalize both accepted and connected sockets first.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.set_nodelay(true)?;
    Ok(())
}
// Enforce the absolute handshake/session deadline at every actual socket
// read/write. A peer that trickles bytes cannot perpetually reset the timeout.
struct TimedSocket {
    stream: TcpStream,
    cancel: Arc<AtomicBool>,
    clock: TransferClock,
    handshake_deadline: Option<Instant>,
}
impl TimedSocket {
    fn handshake(stream: TcpStream, control: &WorkerControl) -> Self {
        Self {
            stream,
            cancel: Arc::clone(&control.cancel),
            clock: control.clock.clone(),
            handshake_deadline: Some(Instant::now() + Duration::from_secs(6)),
        }
    }
    fn timeout(&self) -> io::Result<Duration> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Other, "direct cancel"));
        }
        let deadline = self.clock.deadline()?;
        let deadline = self
            .handshake_deadline
            .map_or(deadline, |handshake| deadline.min(handshake));
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "direct deadline"))?;
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "direct deadline"));
        }
        Ok(IO_TIMEOUT.min(left))
    }
}
impl Read for TimedSocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.timeout()?))?;
        self.stream.read(bytes)
    }
}
impl Write for TimedSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.timeout()?))?;
        self.stream.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
fn server_tls() -> Result<(Arc<ServerConfig>, Vec<u8>)> {
    server_tls_for(false)
}
fn server_tls_for(public: bool) -> Result<(Arc<ServerConfig>, Vec<u8>)> {
    let (cert, key_pair) = if public {
        use chrono::{Datelike, Timelike};
        let now = chrono::Utc::now();
        let stamp = rcgen::date_time_ymd(now.year(), now.month() as u8, now.day() as u8)
            + Duration::from_secs(now.num_seconds_from_midnight() as u64);
        let mut params = rcgen::CertificateParams::new(vec![SERVER_NAME.to_owned()])?;
        // A short certificate validity window plus one-use retained private
        // key/listener. Bounded clock skew, no reuse between transfers.
        params.not_before = stamp - Duration::from_secs(600);
        params.not_after = stamp + Duration::from_secs(600);
        let key_pair = rcgen::KeyPair::generate()?;
        (params.self_signed(&key_pair)?, key_pair)
    } else {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])?;
        (cert, key_pair)
    };
    let der = cert.der().to_vec();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(der.clone())], key)?;
    Ok((Arc::new(config), der))
}
fn client_tls(cert: &[u8]) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(cert.to_vec()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}
fn write_packet(stream: &mut impl Write, bytes: &[u8]) -> Result<()> {
    stream.write_all(bytes)?;
    stream.flush()?;
    Ok(())
}
fn receive<const N: usize>(stream: &mut impl Read) -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}
fn accept_peer(listener: &TcpListener, route: Route, control: &WorkerControl) -> Result<TcpStream> {
    let deadline = Instant::now() + ACCEPT_TIMEOUT;
    let mut rejected = 0u8;
    loop {
        control.check()?;
        ensure!(Instant::now() < deadline, "direct connection unavailable");
        match listener.accept() {
            Ok((stream, addr)) => {
                if route.is_public() {
                    if !route.admits_peer(addr.ip()) || stream.local_addr()?.ip() != route.local() {
                        // An unrelated connect cannot consume the authenticated
                        // slot or get TLS/data. Bound even invalid accepts.
                        drop(stream);
                        rejected = rejected.saturating_add(1);
                        ensure!(rejected < 8, "public direct peer refused");
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                } else {
                    ensure!(
                        route.admits_peer(addr.ip()),
                        "direct peer outside local subnet"
                    );
                }
                configure_socket(&stream)?;
                return Ok(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(35))
            }
            Err(_) => bail!("direct connection unavailable"),
        }
    }
}
fn source_loop<T: TransferIo>(
    mut stream: impl Read + Write,
    ids: [u8; 48],
    secret: [u8; SECRET_BYTES],
    kernel: Arc<Mutex<T>>,
    control: &WorkerControl,
) -> Result<()> {
    control.check()?;
    ensure!(
        &receive::<8>(&mut stream)? == MAGIC,
        "invalid direct protocol"
    );
    ensure!(
        bool::from(receive::<48>(&mut stream)?.ct_eq(&ids)),
        "direct identity refused"
    );
    ensure!(
        bool::from(receive::<SECRET_BYTES>(&mut stream)?.ct_eq(&secret)),
        "direct credential refused"
    );
    let extended = control.clock.extended();
    let destination = decode_meta(receive::<80>(&mut stream)?, extended)?;
    let source = lock_meta(&kernel, true, extended)?;
    ensure!(
        source.size == destination.size
            && source.sha256 == destination.sha256
            && destination.offset <= source.offset,
        "direct metadata mismatch"
    );
    let mut offset = destination.offset;
    write_packet(
        &mut stream,
        &encode_meta(&Metadata {
            offset,
            ..source.clone()
        }),
    )?;
    control.active();
    let mut pending = 0;
    while offset < source.size {
        control.check()?;
        let limit = (source.size - offset).min(CHUNK as u64) as u32;
        let chunk = {
            let mut k = kernel
                .lock()
                .map_err(|_| anyhow!("direct kernel unavailable"))?;
            control.check()?;
            k.read(offset, limit)?
        };
        ensure!(
            !chunk.is_empty() && chunk.len() <= limit as usize,
            "invalid source direct chunk"
        );
        let mut header = [0u8; 12];
        header[..8].copy_from_slice(&offset.to_be_bytes());
        header[8..].copy_from_slice(&(chunk.len() as u32).to_be_bytes());
        stream.write_all(&header)?;
        write_packet(&mut stream, &chunk)?;
        offset = offset
            .checked_add(chunk.len() as u64)
            .context("direct source offset overflow")?;
        control.mark_progress()?;
        pending += 1;
        if pending == ACK_WINDOW || offset == source.size {
            ensure!(
                u64::from_be_bytes(receive::<8>(&mut stream)?) == offset,
                "direct acknowledgment refused"
            );
            pending = 0;
        }
    }
    control.check()?;
    // Final mutual completion handshake. Only the orchestrator commits either side.
    write_packet(&mut stream, b"DONE")?;
    ensure!(
        &receive::<4>(&mut stream)? == b"DONE",
        "direct completion not acknowledged"
    );
    Ok(())
}
fn destination_loop<T: TransferIo>(
    mut stream: impl Read + Write,
    ids: [u8; 48],
    secret: [u8; SECRET_BYTES],
    kernel: Arc<Mutex<T>>,
    control: &WorkerControl,
) -> Result<()> {
    let extended = control.clock.extended();
    let destination = lock_meta(&kernel, false, extended)?;
    control.check()?;
    stream.write_all(MAGIC)?;
    stream.write_all(&ids)?;
    stream.write_all(&secret)?;
    write_packet(&mut stream, &encode_meta(&destination))?;
    let source = decode_meta(receive::<80>(&mut stream)?, extended)?;
    ensure!(
        source.size == destination.size
            && source.sha256 == destination.sha256
            && source.offset == destination.offset,
        "direct metadata mismatch"
    );
    let mut offset = destination.offset;
    control.active();
    let mut buffer = vec![0u8; CHUNK];
    let mut pending = 0;
    while offset < source.size {
        control.check()?;
        let header = receive::<12>(&mut stream)?;
        let incoming = u64::from_be_bytes(header[..8].try_into()?);
        let len = u32::from_be_bytes(header[8..].try_into()?) as usize;
        ensure!(
            incoming == offset && len > 0 && len <= CHUNK && len as u64 <= source.size - offset,
            "invalid direct chunk bounds"
        );
        stream.read_exact(&mut buffer[..len])?;
        control.check()?;
        let ack = {
            let mut k = kernel
                .lock()
                .map_err(|_| anyhow!("direct kernel unavailable"))?;
            control.check()?;
            k.write(offset, &buffer[..len])?
        };
        offset = offset
            .checked_add(len as u64)
            .context("direct destination offset overflow")?;
        ensure!(ack == offset, "direct staged write not acknowledged");
        control.mark_progress()?;
        pending += 1;
        if pending == ACK_WINDOW || offset == source.size {
            write_packet(&mut stream, &offset.to_be_bytes())?;
            pending = 0;
        }
    }
    control.check()?;
    ensure!(
        &receive::<4>(&mut stream)? == b"DONE",
        "direct source did not complete"
    );
    write_packet(&mut stream, b"DONE")?;
    Ok(())
}

fn listen_with<T: TransferIo>(
    local_ip: IpAddr,
    transfer_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
    secret: &str,
    kernel: Arc<Mutex<T>>,
    extended: bool,
) -> Result<(DirectEndpoint, DirectTask)> {
    ensure!(
        same_lan(local_ip, local_ip),
        "direct transfer requires private local interface"
    );
    listen_route(
        Route::Lan(local_ip),
        transfer_id,
        source_id,
        dest_id,
        secret,
        kernel,
        extended,
    )
}
fn listen_route<T: TransferIo>(
    route: Route,
    transfer_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
    secret: &str,
    kernel: Arc<Mutex<T>>,
    extended: bool,
) -> Result<(DirectEndpoint, DirectTask)> {
    let local_ip = route.local();
    let ids = exact_ids(transfer_id, source_id, dest_id)?;
    let secret = decode_secret(secret)?;
    lock_meta(&kernel, true, extended)?;
    let listener = TcpListener::bind(SocketAddr::new(local_ip, 0))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    ensure!(
        addr.ip() == local_ip && addr.port() >= 32768,
        "direct ephemeral port unavailable"
    );
    let (config, der) = if route.is_public() {
        server_tls_for(true)?
    } else {
        server_tls()?
    };
    ensure!(der.len() <= CERT_MAX, "direct certificate too large");
    let offer = DirectEndpoint {
        address: addr.ip().to_string(),
        port: addr.port(),
        certificate_der_base64: STANDARD.encode(&der),
    };
    let task = spawn(extended, move |control| {
        let tcp = accept_peer(&listener, route, control)?;
        let mut tcp = TimedSocket::handshake(tcp, control);
        drop(listener); // exactly one connection, no further listening
        let mut tls = ServerConnection::new(config)?;
        while tls.is_handshaking() {
            control.check()?;
            tls.complete_io(&mut tcp)?;
        }
        tcp.handshake_deadline = None;
        source_loop(StreamOwned::new(tls, tcp), ids, secret, kernel, control)
    })?;
    Ok((offer, task))
}
fn connect_with<T: TransferIo>(
    local_ip: IpAddr,
    transfer_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
    endpoint: DirectEndpoint,
    secret: &str,
    kernel: Arc<Mutex<T>>,
    extended: bool,
) -> Result<DirectTask> {
    let peer_ip: IpAddr = endpoint
        .address
        .parse()
        .map_err(|_| anyhow!("invalid direct peer address"))?;
    ensure!(
        endpoint.address == peer_ip.to_string()
            && same_lan(local_ip, peer_ip)
            && endpoint.port >= 32768,
        "direct peer outside local subnet"
    );
    connect_route(
        Route::Lan(local_ip),
        transfer_id,
        source_id,
        dest_id,
        endpoint,
        secret,
        kernel,
        extended,
    )
}
fn connect_route<T: TransferIo>(
    route: Route,
    transfer_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
    endpoint: DirectEndpoint,
    secret: &str,
    kernel: Arc<Mutex<T>>,
    extended: bool,
) -> Result<DirectTask> {
    let local_ip = route.local();
    let peer_ip: IpAddr = endpoint.address.parse()?;
    ensure!(
        route.admits_peer(peer_ip)
            && endpoint.address == peer_ip.to_string()
            && endpoint.port >= 32768,
        "direct endpoint identity refused"
    );
    let ids = exact_ids(transfer_id, source_id, dest_id)?;
    let secret = decode_secret(secret)?;
    lock_meta(&kernel, false, extended)?;
    ensure!(
        endpoint.certificate_der_base64.len() <= ((CERT_MAX + 2) / 3) * 4,
        "invalid direct certificate size"
    );
    let cert = STANDARD
        .decode(&endpoint.certificate_der_base64)
        .map_err(|_| anyhow!("invalid direct certificate"))?;
    ensure!(
        !cert.is_empty()
            && cert.len() <= CERT_MAX
            && STANDARD.encode(&cert) == endpoint.certificate_der_base64,
        "invalid direct certificate"
    );
    let config = client_tls(&cert)?;
    let addr = SocketAddr::new(peer_ip, endpoint.port);
    spawn(extended, move |control| {
        control.check()?;
        let tcp = if route.is_public() {
            use socket2::{Domain, Protocol, Socket, Type};
            let domain = if addr.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            };
            let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
            // Bind the exact local address before emitting any packet; no
            // DNS, wildcard dial, route probing or alternative peer.
            socket.bind(&SocketAddr::new(local_ip, 0).into())?;
            socket.connect_timeout(&addr.into(), CONNECT_TIMEOUT)?;
            TcpStream::from(socket)
        } else {
            TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?
        };
        ensure!(
            tcp.peer_addr()? == addr && tcp.local_addr()?.ip() == local_ip,
            "direct peer interface changed"
        );
        configure_socket(&tcp)?;
        let mut tcp = TimedSocket::handshake(tcp, control);
        let mut tls = ClientConnection::new(config, ServerName::try_from(SERVER_NAME)?.to_owned())?;
        while tls.is_handshaking() {
            control.check()?;
            tls.complete_io(&mut tcp)?;
        }
        tcp.handshake_deadline = None;
        let peer = tls
            .peer_certificates()
            .and_then(|certs| certs.first())
            .context("direct peer certificate missing")?;
        // The only trusted anchor is the exact ephemeral certificate, and we
        // separately pin the leaf bytes before ever transmitting the secret.
        ensure!(
            peer.as_ref() == cert,
            "direct peer certificate pin mismatch"
        );
        destination_loop(StreamOwned::new(tls, tcp), ids, secret, kernel, control)
    })
}

pub fn listen(
    local_ip: IpAddr,
    transfer_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
    secret: &str,
    kernel: Arc<Mutex<TransferKernel>>,
) -> Result<(DirectEndpoint, DirectTask)> {
    listen_with_capacity(
        local_ip,
        transfer_id,
        source_id,
        dest_id,
        secret,
        kernel,
        false,
    )
}
pub fn listen_with_capacity(
    local_ip: IpAddr,
    transfer_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
    secret: &str,
    kernel: Arc<Mutex<TransferKernel>>,
    extended: bool,
) -> Result<(DirectEndpoint, DirectTask)> {
    listen_with(
        local_ip,
        transfer_id,
        source_id,
        dest_id,
        secret,
        kernel,
        extended,
    )
}
pub fn connect(
    local_ip: IpAddr,
    transfer_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
    endpoint: DirectEndpoint,
    secret: &str,
    kernel: Arc<Mutex<TransferKernel>>,
) -> Result<DirectTask> {
    connect_with_capacity(
        local_ip,
        transfer_id,
        source_id,
        dest_id,
        endpoint,
        secret,
        kernel,
        false,
    )
}
pub fn connect_with_capacity(
    local_ip: IpAddr,
    transfer_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
    endpoint: DirectEndpoint,
    secret: &str,
    kernel: Arc<Mutex<TransferKernel>>,
    extended: bool,
) -> Result<DirectTask> {
    connect_with(
        local_ip,
        transfer_id,
        source_id,
        dest_id,
        endpoint,
        secret,
        kernel,
        extended,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn listen_public_with_capacity(
    local_ip: IpAddr,
    transfer_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
    source_address: &str,
    destination_address: &str,
    secret: &str,
    kernel: Arc<Mutex<TransferKernel>>,
    extended: bool,
) -> Result<(PublicDirectEndpoint, DirectTask)> {
    let route = public_route(local_ip, source_address, destination_address, true)?;
    let (endpoint, task) = listen_route(
        route,
        transfer_id,
        source_id,
        dest_id,
        secret,
        kernel,
        extended,
    )?;
    let endpoint = PublicDirectEndpoint {
        address: endpoint.address,
        port: endpoint.port,
        certificate_der_base64: endpoint.certificate_der_base64,
    };
    ensure!(
        endpoint.valid() && public_direct_ip(&endpoint.address) == Some(local_ip),
        "public offered endpoint refused"
    );
    Ok((endpoint, task))
}
#[allow(clippy::too_many_arguments)]
pub fn connect_public_with_capacity(
    local_ip: IpAddr,
    transfer_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
    source_address: &str,
    destination_address: &str,
    endpoint: PublicDirectEndpoint,
    secret: &str,
    kernel: Arc<Mutex<TransferKernel>>,
    extended: bool,
) -> Result<DirectTask> {
    let route = public_route(local_ip, source_address, destination_address, false)?;
    ensure!(
        endpoint.valid() && endpoint.address == source_address,
        "public offered endpoint changed"
    );
    connect_route(
        route,
        transfer_id,
        source_id,
        dest_id,
        DirectEndpoint {
            address: endpoint.address,
            port: endpoint.port,
            certificate_der_base64: endpoint.certificate_der_base64,
        },
        secret,
        kernel,
        extended,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        full_runtime_client::ValidatedOsUserLaunch,
        local_policy::os_user::{LegacyScope, OsUserReceiptV3},
        os_user_identity::actual_subject,
    };
    use std::{
        fs::{self, File},
        path::PathBuf,
    };

    struct Lab {
        root: PathBuf,
        local: ValidatedOsUserLaunch,
    }
    impl Lab {
        fn new() -> Result<Self> {
            let subject = actual_subject(false)?;
            let root = std::env::temp_dir().join(format!("aic-direct-transfer-{}", Uuid::new_v4()));
            fs::create_dir(&root)?;
            let root = root.canonicalize()?;
            let protected = root.join("protected");
            fs::create_dir(&protected)?;
            let origin = "https://synthetic.invalid";
            let receipt = OsUserReceiptV3::from_confirmed_local_install(&subject, &root, origin)?;
            let local = ValidatedOsUserLaunch::from_installed(
                receipt.launch_version(),
                &receipt,
                &root,
                origin,
                LegacyScope::default(),
                &protected,
            )?;
            Ok(Self { root, local })
        }
        fn prepare(&self) -> Result<(Arc<Mutex<TransferKernel>>, Arc<Mutex<TransferKernel>>)> {
            let mut source = TransferKernel::new(&self.local)?;
            let m = source.open_read("source.bin")?;
            let mut sink = TransferKernel::new(&self.local)?;
            sink.open_write("sink.bin", m.size, &m.sha256, false)?;
            Ok((Arc::new(Mutex::new(source)), Arc::new(Mutex::new(sink))))
        }
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    fn identity() -> (Uuid, Uuid, Uuid, String) {
        (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            URL_SAFE_NO_PAD.encode([0x42; SECRET_BYTES]),
        )
    }
    fn loopback() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }
    fn wait(task: &DirectTask) -> Result<DirectStatus> {
        let start = Instant::now();
        loop {
            let s = task.status();
            if !matches!(s, DirectStatus::Pending | DirectStatus::Active) {
                return Ok(s);
            }
            ensure!(
                start.elapsed() < Duration::from_secs(180),
                "direct test did not terminate"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn public_direct_route_requires_exact_attested_interfaces() {
        let src = "11.11.1.2";
        let dst = "12.12.2.2";
        let source = public_route(src.parse().unwrap(), src, dst, true).unwrap();
        assert!(source.is_public());
        assert!(source.admits_peer(dst.parse().unwrap()));
        assert!(!source.admits_peer("12.12.2.3".parse().unwrap()));
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.169.254",
            "10.1.2.3",
            "172.16.1.2",
            "192.168.1.2",
            "100.64.1.2",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.1.2",
            "224.1.2.3",
            "255.255.255.255",
            "168.63.129.16",
            "12.12.2.0",
            "12.12.2.255",
            "::1",
            "fe80::1",
            "fd42::1",
            "::ffff:11.11.1.2",
            "2600:100::",
        ] {
            assert!(
                public_route(src.parse().unwrap(), src, bad, true).is_err(),
                "{bad}"
            );
            assert!(
                public_route(dst.parse().unwrap(), bad, dst, false).is_err(),
                "{bad}"
            );
        }
        assert!(public_route("11.11.1.3".parse().unwrap(), src, dst, true).is_err());
        assert!(public_route("10.1.2.3".parse().unwrap(), src, dst, true).is_err());
        assert!(public_route(dst.parse().unwrap(), src, src, false).is_err());
        assert!(public_route(dst.parse().unwrap(), "011.11.1.2", dst, false).is_err());
        for local in [
            dst,
            "10.2.1.2",
            "192.168.99.3",
            "172.16.2.3",
            "100.64.0.2",
            "100.127.255.254",
        ] {
            let route = public_route(local.parse().unwrap(), src, dst, false).unwrap();
            assert!(route.admits_peer(src.parse().unwrap()));
            assert!(!route.admits_peer("11.11.1.3".parse().unwrap()));
            assert_eq!(route.local(), local.parse::<IpAddr>().unwrap());
        }
        for local in [
            "12.12.2.3",
            "127.0.0.1",
            "169.254.2.3",
            "100.63.1.2",
            "100.128.1.2",
            "fd42::1",
        ] {
            assert!(
                public_route(local.parse().unwrap(), src, dst, false).is_err(),
                "{local}"
            );
        }
        let src6 = "2600:100::1";
        let dst6 = "2601:200::2";
        assert!(public_route(src6.parse().unwrap(), src6, dst6, true).is_ok());
        assert!(public_route("fd42::9".parse().unwrap(), src6, dst6, false).is_ok());
        assert!(public_route("10.1.2.3".parse().unwrap(), src6, dst6, false).is_err());
        assert!(public_route(dst6.parse().unwrap(), "2600:0100::1", dst6, false).is_err());
    }

    // The driver creates isolated namespaces with only host routes to each
    // other, then runs this same ignored test binary as a non-root runner
    // user in each namespace. No public address from this fixture is ever
    // configured on the runner's ordinary network interfaces.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "explicit GitHub runner netns fixture; run tests/public_direct_network.py"]
    fn public_direct_cross_namespace_actor() -> Result<()> {
        use sha2::{Digest, Sha256};
        use std::path::Path;
        const SRC: &str = "11.11.1.2";
        const DST: &str = "12.12.2.2";
        const BYTES: usize = CHUNK * 12 + 127;
        ensure!(
            std::env::var("GITHUB_ACTIONS")?.as_str() == "true",
            "isolated GitHub fixture required"
        );
        actual_subject(false).context("ordinary fixture account required")?;
        ensure!(
            unsafe { libc::geteuid() } != 0,
            "fixture must not run as root"
        );
        let namespace = fs::read_link("/proc/self/ns/net")?;
        ensure!(
            namespace == PathBuf::from(std::env::var("AIC_PUBLIC_DIRECT_NAMESPACE")?),
            "fixture network namespace mismatch"
        );
        ensure!(
            namespace != PathBuf::from(std::env::var("AIC_PUBLIC_DIRECT_HOST_NAMESPACE")?),
            "fixture must not run in host namespace"
        );
        let routes = fs::read_to_string("/proc/net/route")?;
        ensure!(
            !routes
                .lines()
                .skip(1)
                .any(|line| line.split_whitespace().nth(1) == Some("00000000")),
            "fixture network has a default route"
        );
        let role = std::env::var("AIC_PUBLIC_DIRECT_ROLE")?;
        let case = std::env::var("AIC_PUBLIC_DIRECT_CASE")?;
        ensure!(
            matches!(
                case.as_str(),
                "success"
                    | "resume"
                    | "wrong_cert"
                    | "wrong_secret"
                    | "wrong_identity"
                    | "wrong_peer"
                    | "cancel"
                    | "timeout"
                    | "no_clobber"
            ),
            "unknown fixture case"
        );
        let coord = PathBuf::from(std::env::var("AIC_PUBLIC_DIRECT_COORD")?).canonicalize()?;
        let offer_path = coord.join("offer.json");
        let cancel_path = coord.join("cancelled");
        let wait_for = |path: &Path| -> Result<()> {
            let until = Instant::now() + Duration::from_secs(10);
            while !path.exists() {
                ensure!(Instant::now() < until, "fixture coordination timeout");
                thread::sleep(Duration::from_millis(10));
            }
            Ok(())
        };
        let data: Vec<u8> = (0..BYTES)
            .map(|i| ((i * 37 + i / 127) % 256) as u8)
            .collect();
        let sha = format!("{:x}", Sha256::digest(&data));
        let lab = Lab::new()?;
        let positive = matches!(case.as_str(), "success" | "resume" | "no_clobber");
        if role == "source" {
            fs::write(lab.root.join("source.bin"), &data)?;
            let mut source = TransferKernel::new_with_capacity(&lab.local, true)?;
            let m = source.open_read("source.bin")?;
            assert_eq!(m.size, BYTES as u64);
            assert_eq!(m.sha256, sha);
            if case == "resume" {
                assert_eq!(source.read(0, CHUNK as u32)?, data[..CHUNK]);
            }
            let source = Arc::new(Mutex::new(source));
            let (transfer_id, source_id, dest_id, secret) = identity();
            // The wrong-peer case leaves the actual only available peer at
            // DST, but attests a different global-shaped address. Listener
            // must reject its TCP connection before any TLS/data.
            let expected_dest = if case == "wrong_peer" {
                "12.12.2.3"
            } else {
                DST
            };
            let (endpoint, mut task) = listen_public_with_capacity(
                SRC.parse()?,
                transfer_id,
                source_id,
                dest_id,
                SRC,
                expected_dest,
                &secret,
                Arc::clone(&source),
                true,
            )?;
            let temporary = coord.join("offer.tmp");
            fs::write(
                &temporary,
                serde_json::to_vec(&serde_json::json!({
                    "transfer":transfer_id,"source":source_id,"destination":dest_id,
                    "endpoint":endpoint,"secret":secret,"size":m.size,"sha256":m.sha256
                }))?,
            )?;
            fs::rename(temporary, &offer_path)?;
            if case == "cancel" {
                task.cancel()?;
                assert_eq!(task.status(), DirectStatus::Cancelled);
                fs::write(&cancel_path, b"cancelled")?;
                assert_eq!(source.lock().unwrap().status().unwrap().offset, 0);
                source.lock().unwrap().cancel()?;
                return Ok(());
            }
            let result = wait(&task)?;
            task.cancel()?;
            if positive {
                assert_eq!(result, DirectStatus::Complete);
                let m = source.lock().unwrap().finish()?;
                assert_eq!(m.sha256, sha);
                assert_eq!(m.size, BYTES as u64);
            } else {
                assert_eq!(result, DirectStatus::Failed);
                assert_eq!(source.lock().unwrap().status().unwrap().offset, 0);
                source.lock().unwrap().cancel()?;
            }
        } else if role == "destination" {
            ensure!(case != "timeout", "timeout case has no destination actor");
            wait_for(&offer_path)?;
            if case == "cancel" {
                wait_for(&cancel_path)?;
            }
            let offer: serde_json::Value = serde_json::from_slice(&fs::read(&offer_path)?)?;
            let transfer_id: Uuid = serde_json::from_value(offer["transfer"].clone())?;
            let source_id: Uuid = serde_json::from_value(offer["source"].clone())?;
            let mut dest_id: Uuid = serde_json::from_value(offer["destination"].clone())?;
            let mut endpoint: PublicDirectEndpoint =
                serde_json::from_value(offer["endpoint"].clone())?;
            let mut secret = offer["secret"]
                .as_str()
                .context("fixture offer credential missing")?
                .to_owned();
            assert_eq!(offer["size"], BYTES as u64);
            assert_eq!(offer["sha256"].as_str(), Some(sha.as_str()));
            let mut sink = TransferKernel::new_with_capacity(&lab.local, true)?;
            sink.open_write("sink.bin", BYTES as u64, &sha, false)?;
            if case == "resume" {
                assert_eq!(sink.write(0, &data[..CHUNK])?, CHUNK as u64);
            }
            let sink = Arc::new(Mutex::new(sink));
            if case == "wrong_cert" {
                endpoint.certificate_der_base64 = STANDARD.encode(server_tls()?.1);
            }
            if case == "wrong_secret" {
                secret = URL_SAFE_NO_PAD.encode([0x99; SECRET_BYTES]);
            }
            if case == "wrong_identity" {
                dest_id = Uuid::new_v4();
            }
            let start = Instant::now();
            let mut task = connect_public_with_capacity(
                DST.parse()?,
                transfer_id,
                source_id,
                dest_id,
                SRC,
                DST,
                endpoint,
                &secret,
                Arc::clone(&sink),
                true,
            )?;
            let result = wait(&task)?;
            let elapsed = start.elapsed();
            task.cancel()?;
            assert!(
                !lab.root.join("sink.bin").exists(),
                "direct worker must only stage"
            );
            if positive {
                assert_eq!(result, DirectStatus::Complete);
                assert_eq!(sink.lock().unwrap().status().unwrap().offset, BYTES as u64);
                let transferred = BYTES - if case == "resume" { CHUNK } else { 0 };
                eprintln!(
                    "PUBLIC_DIRECT_TRANSFER case={case} bytes={transferred} elapsed_ms={:.3} throughput_mib_s={:.3}",
                    elapsed.as_secs_f64() * 1000.0,
                    transferred as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64()
                );
                if case == "no_clobber" {
                    fs::write(lab.root.join("sink.bin"), b"existing destination")?;
                    assert!(sink.lock().unwrap().finish().is_err());
                    assert_eq!(
                        fs::read(lab.root.join("sink.bin"))?,
                        b"existing destination"
                    );
                    sink.lock().unwrap().cancel()?;
                } else {
                    let m = sink.lock().unwrap().finish()?;
                    assert_eq!(m.sha256, sha);
                    assert_eq!(m.size, BYTES as u64);
                    assert_eq!(fs::read(lab.root.join("sink.bin"))?, data);
                }
            } else {
                assert_eq!(result, DirectStatus::Failed);
                assert_eq!(sink.lock().unwrap().status().unwrap().offset, 0);
                if case == "wrong_secret" {
                    // Model the coordinator falling back to authenticated
                    // relay chunks on this same staged kernel after join.
                    let mut k = sink.lock().unwrap();
                    let mut offset = 0;
                    for chunk in data.chunks(CHUNK) {
                        offset = k.write(offset, chunk)?;
                    }
                    assert_eq!(offset, BYTES as u64);
                    assert_eq!(k.finish()?.sha256, sha);
                    assert_eq!(fs::read(lab.root.join("sink.bin"))?, data);
                } else {
                    sink.lock().unwrap().cancel()?;
                }
            }
        } else {
            bail!("invalid fixture actor");
        }
        Ok(())
    }

    #[test]
    fn direct_rejects_public_metadata_and_nonlocal_peers() {
        let local: IpAddr = "192.168.10.12".parse().unwrap();
        for bad in [
            "169.254.169.254",
            "198.51.100.20",
            "8.8.8.8",
            "192.168.11.14",
            "192.168.10.0",
            "192.168.10.255",
            "::ffff:192.168.10.14",
            "fe80::1",
        ] {
            assert!(!same_lan(local, bad.parse().unwrap()), "{bad}");
        }
        assert!(same_lan(local, "192.168.10.14".parse().unwrap()));
        assert!(same_lan(
            "fd42:1:2:3::1".parse().unwrap(),
            "fd42:1:2:3::2".parse().unwrap()
        ));
        assert!(!same_lan(
            "fd42:1:2:3::1".parse().unwrap(),
            "fd42:1:2:4::2".parse().unwrap()
        ));
    }
    #[test]
    fn direct_native_tls_ordinary_user_and_relay_resume() -> Result<()> {
        if actual_subject(false).is_err() {
            eprintln!("ordinary native fixture account required");
            return Ok(());
        }
        let lab = Lab::new()?;
        let data: Vec<u8> = (0..CHUNK * 5 + 127)
            .map(|n| ((n * 37 + n / 127) % 256) as u8)
            .collect();
        fs::write(lab.root.join("source.bin"), &data)?;
        let (source, sink) = lab.prepare()?;
        // A staged relay prefix may precede direct handoff; no cloning or
        // restart of the destination file is required.
        let first = source.lock().unwrap().read(0, CHUNK as u32)?;
        assert_eq!(sink.lock().unwrap().write(0, &first)?, CHUNK as u64);
        let (transfer_id, source_id, dest_id, secret) = identity();
        let (endpoint, mut source_task) = listen(
            loopback(),
            transfer_id,
            source_id,
            dest_id,
            &secret,
            Arc::clone(&source),
        )?;
        let mut dest_task = connect(
            loopback(),
            transfer_id,
            source_id,
            dest_id,
            endpoint,
            &secret,
            Arc::clone(&sink),
        )?;
        assert_eq!(wait(&dest_task)?, DirectStatus::Complete);
        assert_eq!(wait(&source_task)?, DirectStatus::Complete);
        source_task.cancel()?;
        dest_task.cancel()?;
        assert!(
            !lab.root.join("sink.bin").exists(),
            "direct channel must not publish sink"
        );
        assert_eq!(
            sink.lock().unwrap().status().unwrap().offset,
            data.len() as u64
        );
        source.lock().unwrap().finish()?;
        sink.lock().unwrap().finish()?;
        assert_eq!(fs::read(lab.root.join("sink.bin"))?, data);
        Ok(())
    }
    #[test]
    fn direct_rejects_wrong_cert_secret_and_identity() -> Result<()> {
        if actual_subject(false).is_err() {
            return Ok(());
        }
        let lab = Lab::new()?;
        fs::write(lab.root.join("source.bin"), b"test secret data")?;
        for kind in 0..3 {
            let (source, sink) = lab.prepare()?;
            let (transfer_id, source_id, dest_id, secret) = identity();
            let (mut endpoint, mut source_task) =
                listen(loopback(), transfer_id, source_id, dest_id, &secret, source)?;
            let client_secret = if kind == 1 {
                URL_SAFE_NO_PAD.encode([0x99; SECRET_BYTES])
            } else {
                secret
            };
            let client_id = if kind == 2 { Uuid::new_v4() } else { dest_id };
            if kind == 0 {
                endpoint.certificate_der_base64 = STANDARD.encode(server_tls()?.1);
            }
            let mut dest_task = connect(
                loopback(),
                transfer_id,
                source_id,
                client_id,
                endpoint,
                &client_secret,
                Arc::clone(&sink),
            )?;
            assert_eq!(wait(&dest_task)?, DirectStatus::Failed);
            assert_eq!(wait(&source_task)?, DirectStatus::Failed);
            dest_task.cancel()?;
            source_task.cancel()?;
            assert_eq!(sink.lock().unwrap().status().unwrap().offset, 0);
            assert!(!lab.root.join("sink.bin").exists());
            sink.lock().unwrap().cancel()?;
        }
        let (source, sink) = lab.prepare()?;
        let (transfer_id, source_id, dest_id, secret) = identity();
        let (endpoint, mut pending) =
            listen(loopback(), transfer_id, source_id, dest_id, &secret, source)?;
        pending.cancel()?;
        assert_eq!(pending.status(), DirectStatus::Cancelled);
        let mut dest_task = connect(
            loopback(),
            transfer_id,
            source_id,
            dest_id,
            endpoint,
            &secret,
            sink,
        )?;
        assert_eq!(wait(&dest_task)?, DirectStatus::Failed);
        dest_task.cancel()?;
        Ok(())
    }
    struct BrokenSink {
        inner: TransferKernel,
        fail_at: u64,
    }
    impl TransferIo for BrokenSink {
        fn metadata(&self) -> Result<Metadata> {
            TransferIo::metadata(&self.inner)
        }
        fn source(&self) -> bool {
            false
        }
        fn read(&mut self, _: u64, _: u32) -> Result<Vec<u8>> {
            bail!("wrong role")
        }
        fn write(&mut self, offset: u64, bytes: &[u8]) -> Result<u64> {
            ensure!(offset < self.fail_at, "synthetic partial direct failure");
            self.inner.write(offset, bytes)
        }
    }
    #[test]
    fn direct_failure_resumes_exact_staged_offset() -> Result<()> {
        if actual_subject(false).is_err() {
            return Ok(());
        }
        let lab = Lab::new()?;
        let data = vec![0x88; CHUNK * 5 + 31];
        fs::write(lab.root.join("source.bin"), &data)?;
        let (source, sink) = lab.prepare()?;
        let sink = Arc::new(Mutex::new(BrokenSink {
            inner: Arc::try_unwrap(sink)
                .ok()
                .context("unexpected sink share")?
                .into_inner()
                .map_err(|_| anyhow!("sink lock failed"))?,
            fail_at: (2 * CHUNK) as u64,
        }));
        let (transfer_id, source_id, dest_id, secret) = identity();
        let (endpoint, mut source_task) = listen(
            loopback(),
            transfer_id,
            source_id,
            dest_id,
            &secret,
            Arc::clone(&source),
        )?;
        let mut dest_task = connect_with(
            loopback(),
            transfer_id,
            source_id,
            dest_id,
            endpoint,
            &secret,
            Arc::clone(&sink),
            false,
        )?;
        assert_eq!(wait(&dest_task)?, DirectStatus::Failed);
        assert_eq!(wait(&source_task)?, DirectStatus::Failed);
        dest_task.cancel()?;
        source_task.cancel()?;
        let mut offset = sink.lock().unwrap().inner.status().unwrap().offset;
        assert_eq!(offset, (2 * CHUNK) as u64);
        while offset < data.len() as u64 {
            let chunk = source.lock().unwrap().read(offset, CHUNK as u32)?;
            offset = sink.lock().unwrap().inner.write(offset, &chunk)?;
        }
        source.lock().unwrap().finish()?;
        sink.lock().unwrap().inner.finish()?;
        assert_eq!(fs::read(lab.root.join("sink.bin"))?, data);
        Ok(())
    }
    #[test]
    fn direct_capacity_preserves_v1_absolute_and_v2_idle_clock() -> Result<()> {
        let now = Instant::now();
        let legacy = TransferClock::new(false, now);
        let absolute = legacy.deadline()?;
        assert_eq!(absolute, now + SESSION_TIMEOUT);
        legacy.mark_progress_at(now + Duration::from_secs(300))?;
        assert_eq!(legacy.deadline()?, absolute);

        let idle = TransferClock::new(true, now);
        assert!(
            idle.mark_progress_at(now + SESSION_TIMEOUT).is_err(),
            "expired transfer must not revive"
        );
        let active = TransferClock::new(true, now);
        let first = active.deadline()?;
        active.mark_progress_at(now + Duration::from_secs(300))?;
        assert!(active.deadline()? > first);
        active.mark_progress_at(now + Duration::from_secs(700))?;
        assert!(active.deadline()? > now + SESSION_TIMEOUT);
        assert!(active.absolute.is_none());

        let meta = Metadata {
            size: V1_MAX_BYTES + 1,
            offset: V1_MAX_BYTES,
            sha256: "a".repeat(64),
        };
        assert!(valid_meta(&meta, false).is_err());
        valid_meta(&meta, true)?;
        assert!(decode_meta(encode_meta(&meta), false).is_err());
        assert_eq!(decode_meta(encode_meta(&meta), true)?.size, meta.size);
        valid_meta(
            &Metadata {
                size: V2_MAX_BYTES,
                ..meta.clone()
            },
            true,
        )?;
        assert!(
            valid_meta(
                &Metadata {
                    size: V2_MAX_BYTES + 1,
                    ..meta
                },
                true
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    #[ignore = "explicit ordinary native >1GiB TLS staging and full digest proof"]
    fn direct_extended_native_over_one_gib() -> Result<()> {
        use std::io::{Seek, SeekFrom};
        let lab = Lab::new()?;
        let size = V1_MAX_BYTES + CHUNK as u64 + 31;
        let mut file = File::create(lab.root.join("source.bin"))?;
        file.set_len(size)?;
        file.write_all(b"direct-extended-start")?;
        let end_marker = b"direct-extended-finish";
        file.seek(SeekFrom::Start(size - end_marker.len() as u64))?;
        file.write_all(end_marker)?;
        file.sync_all()?;
        drop(file);

        let mut source = TransferKernel::new_with_capacity(&lab.local, true)?;
        let metadata = source.open_read("source.bin")?;
        assert_eq!(metadata.size, size);
        let mut sink = TransferKernel::new_with_capacity(&lab.local, true)?;
        sink.open_write("sink.bin", size, &metadata.sha256, false)?;
        let source = Arc::new(Mutex::new(source));
        let sink = Arc::new(Mutex::new(sink));

        let (transfer_id, source_id, dest_id, secret) = identity();
        assert!(
            listen(
                loopback(),
                transfer_id,
                source_id,
                dest_id,
                &secret,
                Arc::clone(&source),
            )
            .is_err(),
            "legacy direct must refuse an extended-size transfer"
        );
        let (endpoint, mut source_task) = listen_with_capacity(
            loopback(),
            transfer_id,
            source_id,
            dest_id,
            &secret,
            Arc::clone(&source),
            true,
        )?;
        let mut dest_task = connect_with_capacity(
            loopback(),
            transfer_id,
            source_id,
            dest_id,
            endpoint,
            &secret,
            Arc::clone(&sink),
            true,
        )?;
        // Actual >1GiB TLS transfer: no shortened data, no mock sink, no
        // memory-sized fixture allocation. A sparse source still transfers
        // every byte over the encrypted connection and into the real stage.
        assert_eq!(wait(&dest_task)?, DirectStatus::Complete);
        assert_eq!(wait(&source_task)?, DirectStatus::Complete);
        source_task.cancel()?;
        dest_task.cancel()?;
        assert!(
            !lab.root.join("sink.bin").exists(),
            "direct channel must not publish sink"
        );
        assert_eq!(sink.lock().unwrap().status().unwrap().offset, size);
        assert_eq!(source.lock().unwrap().finish()?.sha256, metadata.sha256);
        assert_eq!(sink.lock().unwrap().finish()?.sha256, metadata.sha256);
        let mut output = File::open(lab.root.join("sink.bin"))?;
        assert_eq!(output.metadata()?.len(), size);
        let start_marker = b"direct-extended-start";
        let mut start = vec![0u8; start_marker.len() + 1];
        output.read_exact(&mut start)?;
        assert_eq!(&start[..start_marker.len()], start_marker);
        assert_eq!(start[start_marker.len()], 0);
        output.seek(SeekFrom::Start(size - end_marker.len() as u64))?;
        let mut tail = vec![0u8; end_marker.len()];
        output.read_exact(&mut tail)?;
        assert_eq!(tail, end_marker);
        Ok(())
    }

    #[test]
    #[ignore = "explicit local 1GiB TLS and native staging benchmark"]
    fn benchmark_direct_10_100_1024_mib() -> Result<()> {
        let lab = Lab::new()?;
        for mib in [10u64, 100, 1024] {
            let size = mib * 1024 * 1024;
            // Same non-sparse deterministic binary fixture as kernel benchmark.
            {
                use rand::{RngCore, SeedableRng};
                let mut rng = rand::rngs::StdRng::seed_from_u64(mib);
                let mut file = File::create(lab.root.join("source.bin"))?;
                let mut buf = vec![0; CHUNK];
                let mut remaining = size;
                while remaining != 0 {
                    let n = remaining.min(buf.len() as u64) as usize;
                    rng.fill_bytes(&mut buf[..n]);
                    file.write_all(&buf[..n])?;
                    remaining -= n as u64;
                }
                file.sync_all()?;
            }
            let total = Instant::now();
            let (source, sink) = lab.prepare()?;
            let (transfer_id, source_id, dest_id, secret) = identity();
            let network = Instant::now();
            let (endpoint, mut source_task) = listen(
                loopback(),
                transfer_id,
                source_id,
                dest_id,
                &secret,
                Arc::clone(&source),
            )?;
            let mut dest_task = connect(
                loopback(),
                transfer_id,
                source_id,
                dest_id,
                endpoint,
                &secret,
                Arc::clone(&sink),
            )?;
            assert_eq!(wait(&dest_task)?, DirectStatus::Complete);
            assert_eq!(wait(&source_task)?, DirectStatus::Complete);
            let network_elapsed = network.elapsed().as_secs_f64();
            dest_task.cancel()?;
            source_task.cancel()?;
            source.lock().unwrap().finish()?;
            sink.lock().unwrap().finish()?;
            let total_elapsed = total.elapsed().as_secs_f64();
            #[cfg(target_os = "linux")]
            let peak_rss_kib = {
                let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
                if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } == 0 {
                    usage.ru_maxrss
                } else {
                    0
                }
            };
            #[cfg(not(target_os = "linux"))]
            let peak_rss_kib = 0;
            eprintln!(
                "DIRECT_TLS_NATIVE_BENCH mib={mib} io_secs={network_elapsed:.3} total_secs={total_elapsed:.3} io_mibps={:.2} total_mibps={:.2} peak_rss_kib={peak_rss_kib}",
                mib as f64 / network_elapsed,
                mib as f64 / total_elapsed
            );
            fs::remove_file(lab.root.join("sink.bin"))?;
            fs::remove_file(lab.root.join("source.bin"))?;
        }
        Ok(())
    }
}
