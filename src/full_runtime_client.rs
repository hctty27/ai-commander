//! Native full-account runtime transport. This staged foreground entry point
//! accepts only an explicitly locally consented, owner-paired grant and a
//! real native kernel. No legacy ready/Job fallback or review override.
#[path = "web_update.rs"]
mod web_update;
use crate::{
    agent_platform::LocalStop,
    agent_state::OsUserPairRecord,
    file_transfer_runtime::{TransferInput, TransferPacket, TransferRuntime},
    local_policy::os_user::{LegacyScope, OsUserReceiptV3, OsUserSubject},
    os_user_identity::{actual_home, actual_subject},
    tools::OsUserKernel,
    tray_idle_control::IdleControl,
    wire::{
        CLOSE_REVOKED, CLOSE_SHUTDOWN, DIRECT_FILE_TRANSFER_HEADER, DIRECT_FILE_TRANSFER_VERSION,
        FILE_TRANSFER_BINARY_HEADER, FILE_TRANSFER_BINARY_VERSION, FILE_TRANSFER_CAPACITY_HEADER,
        FILE_TRANSFER_CAPACITY_VERSION, FILE_TRANSFER_HEADER, FILE_TRANSFER_MAX_FRAME,
        FILE_TRANSFER_VERSION, FULL_GRANT_HANDSHAKE_HEADER, FULL_RUNTIME_CAPABILITIES_V1,
        FULL_RUNTIME_HANDSHAKE_MAX_FRAME, FULL_RUNTIME_HANDSHAKE_TIMEOUT_SECS,
        FULL_RUNTIME_HANDSHAKE_VERSION, FULL_RUNTIME_MAX_FRAME, FileTransferContext,
        FileTransferErrorCode, FileTransferOperation, FileTransferProgress, FileTransferRequest,
        FullRuntimeContract, FullRuntimeFrame, FullRuntimeJob, FullRuntimeReply, FullRuntimeStamp,
        FullRuntimeTranscript, FullRuntimeWireError, PUBLIC_DIRECT_FILE_TRANSFER_HEADER,
        PUBLIC_DIRECT_FILE_TRANSFER_VERSION, fail, file_transfer_sequence, secret,
    },
};
use ai_commander_protocol::idle_handoff::{
    HandoffFrame, HandoffOutcome, IDLE_HANDOFF_HEADER, IDLE_HANDOFF_VERSION,
    STANDBY_HANDOFF_HEADER, STANDBY_HANDOFF_VERSION, STANDBY_SOURCE_HEADER, StandbyFrame,
    is_handoff_frame, parse_handoff_frame, parse_standby_frame,
};
use ai_commander_protocol::local_tool_catalog::{
    RESOURCE_STREAMING_HEADER, RESOURCE_STREAMING_VERSION,
};
use ai_commander_protocol::official_update::{
    UPDATE_BUSY_HEADER, UPDATE_BUSY_VERSION, UPDATE_HEADER, UPDATE_VERSION, UpdateFrame,
    UpdateOutcome, parse_update_frame,
};
use ai_commander_protocol::runtime_family::{
    FAMILY_CONTROL_MAX_FRAME, FAMILY_DATA_MAX_FRAME, FAMILY_RESUME_BATCH, FamilyStamp,
    RUNTIME_FAMILY_LEASE_HEADER, RUNTIME_FAMILY_LEASE_VERSION, RuntimeFamilyFrame,
    parse_runtime_family_frame,
};
use anyhow::{Context, Result, ensure};
use family::RuntimeFamilies;
use futures_util::{SinkExt, StreamExt};
use reqwest::Url;
use serde_json::Value;
use std::{
    collections::VecDeque,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout, timeout_at},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{
        Message, client::IntoClientRequest, http::HeaderValue, protocol::WebSocketConfig,
    },
};
use uuid::Uuid;

#[path = "full_runtime_family.rs"]
mod family;
#[path = "shared_runtime_client.rs"]
mod shared_runtime_client;
use ai_commander_protocol::shared_file_transfer::{
    SHARED_FILE_TRANSFER_HEADER, SHARED_FILE_TRANSFER_VERSION, SHARED_TRANSFER_CONTROL_MAX_FRAME,
    SHARED_TRANSFER_MAX_FRAME, SharedTransferBinaryChunk, SharedTransferBinding,
    SharedTransferFrame, is_shared_transfer_binary, parse_shared_transfer_frame,
};
use ai_commander_protocol::shared_space::{
    OWNER_MANAGED_SHARING_HEADER, OWNER_MANAGED_SHARING_VERSION, SHARED_SPACE_HEADER,
    SHARED_SPACE_VERSION, SharedConsentFrame, SharedFamilyBinding, SharedRuntimeEnvelope,
    parse_owner_managed_sharing_echo, parse_shared_consent, parse_shared_runtime,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(25);
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
type QueuedRuntimeMessage = (Message, Instant);
// The response and actual preconnected socket are reused by run_session;
// there is no second TCP/TLS connection after release of the old owner.
type StandbySocket = (
    Socket,
    tokio_tungstenite::tungstenite::handshake::client::Response,
);

async fn open_standby(
    endpoint: &Url,
    application_headers: &tokio_tungstenite::tungstenite::http::HeaderMap,
    max_frame: usize,
    stamp: &FullRuntimeStamp,
    signals: &mut LocalStop,
) -> Result<Option<StandbySocket>> {
    let mut request = endpoint.as_str().into_client_request()?;
    request.headers_mut().extend(application_headers.clone());
    request.headers_mut().insert(
        STANDBY_SOURCE_HEADER,
        HeaderValue::from_str(&stamp.session_generation().to_string())?,
    );
    let config = WebSocketConfig::default()
        .max_message_size(Some(max_frame))
        .max_frame_size(Some(max_frame));
    let connector = crate::tls_client::websocket_connector()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let attempt = async {
        let (mut socket, response) =
            connect_async_tls_with_config(request, Some(config), false, connector)
                .await
                .ok()?;
        if !exact_capability(
            response.headers(),
            STANDBY_HANDOFF_HEADER,
            STANDBY_HANDOFF_VERSION,
        )
        .ok()?
        {
            return None;
        }
        let Message::Text(text) = socket.next().await?.ok()? else {
            return None;
        };
        let StandbyFrame::Ready {
            source_generation,
            target_node: _,
        } = parse_standby_frame(text.as_bytes()).ok()?;
        if source_generation != stamp.session_generation() {
            return None;
        }
        Some((socket, response))
    };
    tokio::select! {
        biased;
        _=signals.wait()=>Err(interrupted(RuntimeExit::LocalStop)),
        result=timeout_at(deadline,attempt)=>Ok(result.ok().flatten()),
    }
}

fn note_runtime_inbound(deadline: &mut Instant, received_at: Instant) {
    // A deferred frame retains its actual receive time, not the time the
    // native worker happened to yield and the main loop processed it.
    *deadline = (*deadline).max(received_at + HEARTBEAT_TIMEOUT);
}

fn synthetic_runtime_trace_enabled() -> bool {
    cfg!(debug_assertions)
        && crate::tls_client::explicit_ca()
        && std::env::var("AIC_TEST_SHARED_CLUSTER_TRACE")
            .ok()
            .as_deref()
            == Some("1")
}

fn trace_transfer_exit(context: &FileTransferContext, operation: &str, error: &anyhow::Error) {
    if !synthetic_runtime_trace_enabled() {
        return;
    }
    let tags = [
        "native transfer heartbeat deadline",
        "native transfer queue bound",
        "native transfer local validation",
        "native transfer ordinary control",
        "native transfer shared control",
        "native transfer progress send",
        "native transfer response send",
    ];
    let stage = tags
        .into_iter()
        .find(|tag| error.chain().any(|cause| cause.to_string() == *tag))
        .unwrap_or("other_transfer_error");
    let exit = error
        .downcast_ref::<RuntimeInterrupted>()
        .map(|value| value.0);
    eprintln!(
        "AIC_SYNTHETIC_NATIVE_TRANSFER stage={stage} operation={operation} transfer={} request={} generation={} exit={exit:?}",
        context.transfer_id, context.request_id, context.session_generation
    );
}

#[derive(Clone)]
pub struct ValidatedOsUserLaunch {
    subject: OsUserSubject,
    cwd: PathBuf,
    home: PathBuf,
    protected_paths: Vec<PathBuf>,
    receipt: OsUserReceiptV3,
}

impl ValidatedOsUserLaunch {
    /// The installed binary's native prefix/anchor/executable guard must
    /// already be held. This constructor additionally derives real account
    /// identity/home and validates the actual v3 local receipt; it is not a
    /// relay grant or kernel readiness constructor.
    pub fn from_installed(
        version: u32,
        receipt: &OsUserReceiptV3,
        cwd: &Path,
        relay_origin: &str,
        legacy: LegacyScope,
        private_prefix: &Path,
    ) -> Result<Self> {
        let subject = actual_subject(receipt.is_linux_root())?;
        receipt.validate_launch(version, &subject, cwd, relay_origin, legacy)?;
        ensure!(
            private_prefix.is_absolute(),
            "private installation prefix required"
        );
        let protected = private_prefix.canonicalize()?;
        ensure!(
            protected.is_dir() && protected.parent().is_some(),
            "invalid private installation prefix"
        );
        let home = actual_home(receipt.is_linux_root())?;
        let value = Self {
            subject,
            cwd: cwd.canonicalize()?,
            home,
            protected_paths: vec![protected],
            receipt: receipt.clone(),
        };
        value.validate_current()?;
        Ok(value)
    }

    pub(crate) fn validate_current(&self) -> Result<()> {
        let subject = actual_subject(self.receipt.is_linux_root())?;
        ensure!(
            subject == self.subject && actual_home(self.receipt.is_linux_root())? == self.home,
            "current local account or home changed"
        );
        self.receipt.validate_launch(
            self.receipt.launch_version(),
            &subject,
            &self.cwd,
            self.receipt.relay_origin(),
            LegacyScope::default(),
        )?;
        for path in &self.protected_paths {
            ensure!(
                path.canonicalize()? == *path && path.is_dir(),
                "private installation prefix changed"
            );
        }
        Ok(())
    }
    pub(crate) fn subject(&self) -> &OsUserSubject {
        &self.subject
    }
    pub(crate) fn cwd(&self) -> &Path {
        &self.cwd
    }
    pub(crate) fn home(&self) -> &Path {
        &self.home
    }
    pub(crate) fn protected_paths(&self) -> &[PathBuf] {
        &self.protected_paths
    }
    pub(crate) fn receipt(&self) -> &OsUserReceiptV3 {
        &self.receipt
    }
    pub(crate) fn relay_origin(&self) -> &str {
        self.receipt.relay_origin()
    }
}

// Neither token can be created from caller-supplied tool arguments. Only
// this actual authenticated TLS client constructs them.
pub(crate) struct VerifiedCurrentAccessGrant {
    stamp: FullRuntimeStamp,
}
impl VerifiedCurrentAccessGrant {
    pub(crate) fn stamp(&self) -> &FullRuntimeStamp {
        &self.stamp
    }
}

pub(crate) struct VerifiedFullJob {
    stamp: FullRuntimeStamp,
    job: FullRuntimeJob,
}
impl VerifiedFullJob {
    pub(crate) fn stamp(&self) -> &FullRuntimeStamp {
        &self.stamp
    }
    pub(crate) fn id(&self) -> Uuid {
        self.job.id
    }
    pub(crate) fn tool(&self) -> &str {
        &self.job.tool
    }
    pub(crate) fn arguments(&self) -> &Value {
        &self.job.args
    }
}

/// Foreground modes share the same actual native grant and kernel. Only
/// Resume reconnects after a classified transient transport failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeMode {
    Once,
    Resume,
    #[cfg(windows)]
    ResumeStdin,
    #[cfg(windows)]
    ResumeIdlePipe,
    Probe,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RuntimeExit {
    LocalStop,
    Revoked,
    Shutdown,
    UpdateStaged,
    Closed,
    CleanClosed,
    PlannedHandoff,
    Retry,
    Conflict,
}

#[derive(Debug)]
struct RuntimeInterrupted(RuntimeExit);
impl std::fmt::Display for RuntimeInterrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            RuntimeExit::LocalStop => "local runtime stop",
            RuntimeExit::Revoked => "runtime authorization revoked",
            RuntimeExit::Shutdown => "runtime stopped by owner",
            RuntimeExit::UpdateStaged => "staged official signed update; restarting",
            RuntimeExit::Closed => "runtime connection closed",
            RuntimeExit::CleanClosed => "runtime connection closed intentionally",
            RuntimeExit::PlannedHandoff => "idle Cloud node handoff; reconnecting",
            RuntimeExit::Retry => "transient runtime transport failure",
            RuntimeExit::Conflict => "runtime device already connected",
        })
    }
}
impl std::error::Error for RuntimeInterrupted {}
fn interrupted(exit: RuntimeExit) -> anyhow::Error {
    RuntimeInterrupted(exit).into()
}

fn close_error(code: Option<u16>) -> anyhow::Error {
    match code {
        Some(CLOSE_REVOKED) => interrupted(RuntimeExit::Revoked),
        Some(CLOSE_SHUTDOWN) => interrupted(RuntimeExit::Shutdown),
        None | Some(1000 | 1001) => interrupted(RuntimeExit::Closed),
        Some(1006 | 1011 | 1012 | 1013) => interrupted(RuntimeExit::Retry),
        _ => anyhow::anyhow!("runtime connection closed by policy"),
    }
}

fn session_close_error(code: Option<u16>, family_negotiated: bool) -> anyhow::Error {
    if family_negotiated && matches!(code, None | Some(1000 | 1001)) {
        interrupted(RuntimeExit::CleanClosed)
    } else {
        close_error(code)
    }
}

fn transport_error(error: tokio_tungstenite::tungstenite::Error) -> anyhow::Error {
    use std::io::ErrorKind;
    use tokio_tungstenite::tungstenite::{Error, error::ProtocolError};
    match error {
        Error::Http(response) => match response.status().as_u16() {
            409 => interrupted(RuntimeExit::Conflict),
            429 | 502 | 503 | 504 => interrupted(RuntimeExit::Retry),
            401 | 403 => anyhow::anyhow!("full runtime authorization refused"),
            _ => anyhow::anyhow!("full runtime connection refused"),
        },
        // WinSock getaddrinfo can report WSATRY_AGAIN (11002) before
        // login networking is ready. Rust preserves that native code;
        // permanent name failures and all other unclassified I/O stay fatal.
        #[cfg(windows)]
        Error::Io(e) if e.raw_os_error() == Some(11002) => interrupted(RuntimeExit::Retry),
        Error::Io(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::TimedOut
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::NotConnected
                    | ErrorKind::WouldBlock
                    | ErrorKind::Interrupted
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
            ) =>
        {
            interrupted(RuntimeExit::Retry)
        }
        Error::ConnectionClosed
        | Error::AlreadyClosed
        | Error::Protocol(ProtocolError::ResetWithoutClosingHandshake) => {
            interrupted(RuntimeExit::Closed)
        }
        // TLS/hostname/certificate and malformed protocol/size errors are
        // terminal, never interpreted as a retryable authorization failure.
        _ => anyhow::anyhow!("full runtime identity or protocol validation failed"),
    }
}

fn wire_error(_: FullRuntimeWireError) -> anyhow::Error {
    anyhow::anyhow!("full runtime transcript or job binding refused")
}

async fn send_phase(
    socket: &mut Socket,
    signals: &mut LocalStop,
    deadline: Instant,
    frame: &FullRuntimeFrame,
) -> Result<()> {
    let text = serde_json::to_string(frame)?;
    ensure!(
        text.len() <= FULL_RUNTIME_HANDSHAKE_MAX_FRAME,
        "runtime handshake frame exceeds bound"
    );
    tokio::select! {
        biased;
        _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
        res=timeout_at(deadline, socket.send(Message::Text(text.into())))=>{
            res.map_err(|_| interrupted(RuntimeExit::Retry))?.map_err(transport_error)?;
        }
    }
    Ok(())
}
async fn recv_phase(
    socket: &mut Socket,
    signals: &mut LocalStop,
    deadline: Instant,
) -> Result<FullRuntimeFrame> {
    let frame = tokio::select! {
        biased;
        _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
        res=timeout_at(deadline,socket.next())=>res.map_err(|_| interrupted(RuntimeExit::Retry))?,
    };
    let text = match frame {
        Some(Ok(Message::Text(text))) => text,
        Some(Ok(Message::Close(c))) => return Err(close_error(c.map(|f| u16::from(f.code)))),
        Some(Err(error)) => return Err(transport_error(error)),
        None => return Err(interrupted(RuntimeExit::Closed)),
        _ => anyhow::bail!("runtime handshake refused"),
    };
    ensure!(
        text.len() <= FULL_RUNTIME_HANDSHAKE_MAX_FRAME,
        "runtime handshake frame exceeds bound"
    );
    serde_json::from_str(&text).map_err(|_| anyhow::anyhow!("invalid runtime handshake frame"))
}

async fn reply(
    socket: &mut Socket,
    signals: &mut LocalStop,
    stamp: &FullRuntimeStamp,
    id: Uuid,
    result: Value,
) -> Result<()> {
    let frame = FullRuntimeReply {
        device_id: stamp.device_id(),
        access_grant: stamp.access_grant().clone(),
        session_generation: stamp.session_generation(),
        id,
        result,
    };
    let text = serde_json::to_string(&frame)?;
    ensure!(
        text.len() <= FULL_RUNTIME_MAX_FRAME,
        "runtime reply exceeds size bound"
    );
    tokio::select! {
        biased;
        _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
        res=timeout(CONNECT_TIMEOUT,socket.send(Message::Text(text.into())))=>{
            res.map_err(|_| interrupted(RuntimeExit::Retry))?.map_err(transport_error)?;
        }
    }
    Ok(())
}

// This is called only AFTER exact authenticated probe Pong and a successful
// local Close send. tokio-tungstenite 0.29 Stream::poll_next fuses only
// ConnectionClosed/AlreadyClosed into None. tungstenite 0.29 reports raw
// EOF without a close handshake as ResetWithoutClosingHandshake, not
// ConnectionClosed. Thus None here is completed websocket shutdown, not
// permission to treat arbitrary socket EOF as an acknowledgement.
fn probe_close_progress(
    message: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
) -> Result<bool> {
    use tokio_tungstenite::tungstenite::{Error, error::ProtocolError};
    match message {
        Some(Ok(Message::Close(c))) => {
            let code = c.map(|f| u16::from(f.code));
            ensure!(
                matches!(code, None | Some(1000 | 1001)),
                "runtime probe close rejected (code {})",
                code.unwrap_or_default()
            );
            Ok(true)
        }
        None | Some(Err(Error::ConnectionClosed | Error::AlreadyClosed)) => Ok(true),
        // A heartbeat or duplicate automatic Pong may already be in flight
        // when local Close is sent. Do not send further frames; wait within
        // the same original bounded deadline for protocol close completion.
        Some(Ok(Message::Ping(_) | Message::Pong(_))) => Ok(false),
        Some(Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake))) => {
            anyhow::bail!("runtime probe close missing protocol acknowledgement (reset)")
        }
        Some(Err(Error::Io(_))) => anyhow::bail!("runtime probe close transport I/O failed"),
        Some(Err(_)) => anyhow::bail!("runtime probe close protocol failed"),
        Some(Ok(Message::Text(_) | Message::Binary(_))) => {
            anyhow::bail!("runtime probe received unexpected data after close; no tool executed")
        }
        Some(Ok(_)) => anyhow::bail!("runtime probe received unexpected frame after close"),
    }
}

// Actual probe readiness: after ReadyAck, a control ping/pong traverses
// the published runtime connection. No tool is invoked in probe mode.
async fn probe_ready(
    socket: &mut Socket,
    signals: &mut LocalStop,
    stamp: &FullRuntimeStamp,
) -> Result<()> {
    let nonce = secret().into_bytes();
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    tokio::select! {
        biased;
        _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
        res=timeout_at(deadline,socket.send(Message::Ping(nonce.clone().into())))=>{
            res.map_err(|_| interrupted(RuntimeExit::Retry))?.map_err(transport_error)?;
        }
    }
    loop {
        let message = tokio::select! {
            biased;
            _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
            res=timeout_at(deadline,socket.next())=>res.map_err(|_| interrupted(RuntimeExit::Retry))?,
        };
        match message {
            Some(Ok(Message::Pong(p))) if p.as_ref() == nonce.as_slice() => break,
            Some(Ok(Message::Pong(_))) => anyhow::bail!("runtime probe pong mismatch"),
            Some(Ok(Message::Ping(p))) => {
                timeout_at(deadline, socket.send(Message::Pong(p)))
                    .await
                    .map_err(|_| interrupted(RuntimeExit::Retry))?
                    .map_err(transport_error)?;
            }
            Some(Ok(Message::Text(text))) => {
                let job: FullRuntimeJob = serde_json::from_str(&text)
                    .map_err(|_| anyhow::anyhow!("runtime probe received invalid job"))?;
                ensure!(stamp.matches_job(&job), "runtime probe job binding refused");
                reply(
                    socket,
                    signals,
                    stamp,
                    job.id,
                    fail("native readiness probe; no tool was executed"),
                )
                .await?;
                anyhow::bail!("runtime readiness probe interrupted by a tool request");
            }
            Some(Ok(Message::Close(c))) => return Err(close_error(c.map(|f| u16::from(f.code)))),
            Some(Err(error)) => return Err(transport_error(error)),
            None => return Err(interrupted(RuntimeExit::Closed)),
            _ => anyhow::bail!("runtime probe received unexpected frame"),
        }
    }
    // A probe is successful only after a real normal close handshake;
    // then run_session still confirms owned native kernel cleanup.
    let close_deadline = Instant::now() + CONNECT_TIMEOUT;
    timeout_at(close_deadline, socket.send(Message::Close(None)))
        .await
        .map_err(|_| interrupted(RuntimeExit::Retry))?
        .map_err(transport_error)?;
    loop {
        let message = tokio::select! {
            biased;
            _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
            res=timeout_at(close_deadline,socket.next())=>res.map_err(|_| interrupted(RuntimeExit::Retry))?,
        };
        if probe_close_progress(message)? {
            return Ok(());
        }
    }
}

// Each session rebuilds the actual native kernel and exact nonce/generation;
// no process or search ownership crosses a transport boundary.
// Optional capability is never authority. Direct endpoints come only from
// the actual TLS socket's local interface, not a caller-provided address.
fn exact_capability(
    headers: &tokio_tungstenite::tungstenite::http::HeaderMap,
    header: &str,
    version: &str,
) -> Result<bool> {
    let mut values = headers.get_all(header).iter();
    match values.next() {
        None => Ok(false),
        Some(value) => {
            ensure!(
                value.as_bytes() == version.as_bytes() && values.next().is_none(),
                "invalid file transfer capability echo"
            );
            Ok(true)
        }
    }
}
fn negotiated_sharing_owner(
    headers: &tokio_tungstenite::tungstenite::http::HeaderMap,
    shared_negotiated: bool,
) -> Result<Option<Uuid>> {
    let mut values = headers.get_all(OWNER_MANAGED_SHARING_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    ensure!(
        shared_negotiated && values.next().is_none(),
        "unsolicited or duplicate owner-managed sharing echo"
    );
    let owner = value
        .to_str()
        .ok()
        .and_then(parse_owner_managed_sharing_echo)
        .context("invalid owner-managed sharing echo")?;
    Ok(Some(owner))
}

fn transfer_local_ip(socket: &Socket) -> Option<IpAddr> {
    match socket.get_ref() {
        MaybeTlsStream::Plain(tcp) => tcp.local_addr().ok().map(|a| a.ip()),
        MaybeTlsStream::Rustls(tls) => tls.get_ref().0.local_addr().ok().map(|a| a.ip()),
        _ => None,
    }
}
async fn send_transfer_packet(
    socket: &mut Socket,
    signals: &mut LocalStop,
    packet: TransferPacket,
    shared: Option<&SharedTransferBinding>,
) -> Result<()> {
    let message = match (packet, shared) {
        (TransferPacket::Json(response), Some(binding)) => {
            let frame = SharedTransferFrame::Response {
                binding: binding.clone(),
                response,
            };
            ensure!(frame.valid(), "invalid delegated transfer response");
            let text = serde_json::to_string(&frame)?;
            ensure!(
                text.len() <= SHARED_TRANSFER_CONTROL_MAX_FRAME,
                "delegated transfer response exceeds bound"
            );
            Message::Text(text.into())
        }
        (TransferPacket::Binary(raw), Some(binding)) => {
            let chunk = SharedTransferBinaryChunk::decode(&raw).map_err(anyhow::Error::msg)?;
            ensure!(
                chunk.matches(binding),
                "delegated transfer output binding changed"
            );
            Message::Binary(raw.into())
        }
        (packet, None) => packet.message()?,
    };
    tokio::select! {biased;_=signals.wait()=>Err(interrupted(RuntimeExit::LocalStop)),result=timeout(Duration::from_secs(60),socket.send(message))=>{result.map_err(|_|interrupted(RuntimeExit::Retry))?.map_err(transport_error)}}
}
async fn send_family(
    socket: &mut Socket,
    signals: &mut LocalStop,
    frame: RuntimeFamilyFrame,
    deadline: Instant,
) -> Result<()> {
    ensure!(frame.valid(), "invalid native family response");
    let text = serde_json::to_string(&frame)?;
    if text.len() > FULL_RUNTIME_MAX_FRAME {
        if let RuntimeFamilyFrame::Reply { reply, .. } = &frame {
            ensure!(
                serde_json::to_vec(reply)?.len() <= FULL_RUNTIME_MAX_FRAME,
                "runtime family reply exceeds legacy size bound"
            );
        }
    }
    ensure!(
        text.len()
            <= if frame.is_control() {
                FAMILY_CONTROL_MAX_FRAME
            } else {
                FAMILY_DATA_MAX_FRAME
            },
        "runtime family frame exceeds bound"
    );
    tokio::select! {biased;
        _=signals.wait()=>Err(interrupted(RuntimeExit::LocalStop)),
        result=timeout_at(deadline,socket.send(Message::Text(text.into())))=>result.map_err(|_|interrupted(RuntimeExit::Retry))?.map_err(transport_error),
    }
}

async fn send_shared_envelope(
    socket: &mut Socket,
    signals: &mut LocalStop,
    envelope: SharedRuntimeEnvelope,
) -> Result<()> {
    ensure!(envelope.valid(), "invalid native delegated response");
    if let RuntimeFamilyFrame::Reply { reply, .. } = &envelope.frame {
        ensure!(
            serde_json::to_vec(reply)?.len() <= FULL_RUNTIME_MAX_FRAME,
            "shared reply exceeds logical bound"
        );
    }
    let raw = serde_json::to_string(&envelope)?;
    ensure!(
        raw.len()
            <= if envelope.frame.is_control() {
                FAMILY_CONTROL_MAX_FRAME
            } else {
                FAMILY_DATA_MAX_FRAME + 4096
            },
        "shared runtime frame exceeds bound"
    );
    tokio::select! {biased;
        _=signals.wait()=>Err(interrupted(RuntimeExit::LocalStop)),
        result=timeout(CONNECT_TIMEOUT,socket.send(Message::Text(raw.into())))=>result.map_err(|_|interrupted(RuntimeExit::Retry))?.map_err(transport_error),
    }
}

async fn recv_family_control(
    socket: &mut Socket,
    signals: &mut LocalStop,
    deadline: Instant,
) -> Result<RuntimeFamilyFrame> {
    loop {
        let next = tokio::select! {biased;
            _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
            result=timeout_at(deadline,socket.next())=>result.map_err(|_|interrupted(RuntimeExit::Retry))?,
        };
        match next {
            Some(Ok(Message::Text(text))) => {
                ensure!(
                    text.len() <= FAMILY_CONTROL_MAX_FRAME,
                    "runtime family readiness frame too large"
                );
                let frame =
                    parse_runtime_family_frame(text.as_bytes()).map_err(anyhow::Error::msg)?;
                ensure!(
                    frame.is_control(),
                    "unexpected family data before readiness"
                );
                return Ok(frame);
            }
            Some(Ok(Message::Ping(p))) => timeout_at(deadline, socket.send(Message::Pong(p)))
                .await
                .map_err(|_| interrupted(RuntimeExit::Retry))?
                .map_err(transport_error)?,
            Some(Ok(Message::Pong(_))) => {}
            Some(Ok(Message::Close(c))) => {
                return Err(session_close_error(c.map(|f| u16::from(f.code)), true));
            }
            Some(Err(e)) => return Err(transport_error(e)),
            None => return Err(interrupted(RuntimeExit::Closed)),
            _ => anyhow::bail!("unexpected runtime family readiness frame"),
        }
    }
}

async fn resume_families(
    socket: &mut Socket,
    signals: &mut LocalStop,
    families: &RuntimeFamilies,
    local: &ValidatedOsUserLaunch,
    local_recheck: &mut impl FnMut() -> Result<()>,
    binding: &VerifiedCurrentAccessGrant,
    resource_streaming: bool,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let stamp = FamilyStamp::from_stamp(binding.stamp());
    let ids = families.retained_ids(binding.stamp())?;
    let mut index = 0usize;
    let mut sequence = 0u64;
    loop {
        local.validate_current()?;
        local_recheck()?;
        ensure!(
            Instant::now() < deadline,
            "runtime family resume deadline exceeded"
        );
        let mut offers = Vec::new();
        while index < ids.len() && offers.len() < FAMILY_RESUME_BATCH {
            if let Some(offer) = families.offer(ids[index], &stamp)? {
                offers.push(offer);
            }
            index += 1;
        }
        let last = index == ids.len();
        sequence = sequence
            .checked_add(1)
            .context("runtime family batch sequence exhausted")?;
        send_family(
            socket,
            signals,
            RuntimeFamilyFrame::ResumeOffer {
                stamp: stamp.clone(),
                batch_sequence: sequence,
                last,
                offers: offers.clone(),
            },
            deadline,
        )
        .await?;
        let RuntimeFamilyFrame::ResumeDecision {
            stamp: received,
            batch_sequence,
            last: received_last,
            accepted,
        } = recv_family_control(socket, signals, deadline).await?
        else {
            anyhow::bail!("expected exact family resume decision");
        };
        ensure!(
            received == stamp && batch_sequence == sequence && received_last == last,
            "runtime family decision transcript mismatch"
        );
        local.validate_current()?;
        local_recheck()?;
        families.resume_batch(&offers, &accepted, binding, resource_streaming)?;
        if last {
            families.confirm_all_current(binding.stamp())?;
        }
        send_family(
            socket,
            signals,
            RuntimeFamilyFrame::ResumeReady {
                stamp: stamp.clone(),
                batch_sequence: sequence,
                last,
                accepted,
            },
            deadline,
        )
        .await?;
        if last {
            return Ok(());
        }
    }
}

fn family_existing_control(
    families: &RuntimeFamilies,
    frame: RuntimeFamilyFrame,
    stamp: &FullRuntimeStamp,
) -> Result<RuntimeFamilyFrame> {
    match frame {
        RuntimeFamilyFrame::Renew {
            lease,
            renewal_sequence,
        } => families.renew(lease, renewal_sequence, stamp),
        RuntimeFamilyFrame::Withdraw { lease } => families.withdraw(lease, stamp),
        _ => anyhow::bail!("unexpected existing runtime family control"),
    }
}

/// Only the serialized native admission loop may authorize an idle local
/// stop. Used by both private Windows tray and Linux same-owner controls.
fn local_idle_busy(
    local: &ValidatedOsUserLaunch,
    queued: &VecDeque<QueuedRuntimeMessage>,
    updates: &Option<web_update::Channel>,
    transfers: &Option<TransferRuntime>,
    kernel: &OsUserKernel,
    families: &RuntimeFamilies,
    family_negotiated: bool,
    pending_job: bool,
) -> bool {
    !queued.is_empty()
        || updates.as_ref().is_some_and(|u| u.pending())
        || local
            .protected_paths()
            .first()
            .is_some_and(|p| crate::auto_update::has_pending_update(p))
        || transfers.as_ref().is_some_and(|t| t.busy_for_update())
        || kernel.busy_for_update()
        || (family_negotiated && (families.busy() || pending_job))
}

fn transfer_revocation_matches(
    binding: &SharedTransferBinding,
    frame: &SharedConsentFrame,
) -> bool {
    match frame {
        SharedConsentFrame::RevokeMember {
            consent,
            stamp,
            account_id,
            member_epoch,
        } => {
            binding.consent == *consent
                && binding.stamp == *stamp
                && binding.actor.account_id == *account_id
                && binding.member_epoch == *member_epoch
        }
        SharedConsentFrame::Revoke { consent, stamp } => {
            binding.consent == *consent && binding.stamp == *stamp
        }
        SharedConsentFrame::Cancel { request } => {
            request.stamp == binding.stamp && request.matches_consent(&binding.consent)
        }
        _ => false,
    }
}

// Disk/hash operations run on the blocking pool. Preserve a small bounded
// queue for independently arriving runtime frames and immediately propagate
// close/local stop or an exact transfer cancellation to the kernel flag.
async fn dispatch_transfer(
    socket: &mut Socket,
    signals: &mut LocalStop,
    stamp: &FullRuntimeStamp,
    local: &ValidatedOsUserLaunch,
    local_recheck: &mut impl FnMut() -> Result<()>,
    transfers: &mut Option<TransferRuntime>,
    queued: &mut VecDeque<QueuedRuntimeMessage>,
    heartbeat_deadline: &mut Instant,
    families: Option<&RuntimeFamilies>,
    paired: &OsUserPairRecord,
    mut shared_client: Option<&mut shared_runtime_client::SharedNativeClient>,
    shared_binding: Option<SharedTransferBinding>,
    input: TransferInput,
) -> Result<()> {
    let extended = transfers
        .as_ref()
        .context("file transfer not negotiated")?
        .extended();
    let context = input.context(extended)?;
    let heartbeat_required = shared_client.is_some();
    let operation = match &input {
        TransferInput::Control(request) => match &request.operation {
            FileTransferOperation::OpenRead { .. } => "open_read",
            FileTransferOperation::OpenWrite { .. } => "open_write",
            FileTransferOperation::Read { .. } => "read",
            FileTransferOperation::Finish => "finish",
            FileTransferOperation::Cancel => "cancel",
            FileTransferOperation::Status => "status",
            _ => "other_control",
        },
        _ => "write_chunk",
    };
    ensure!(
        context.matches_stamp(stamp),
        "file transfer session binding refused"
    );
    local.validate_current()?;
    local_recheck()?;
    let cleanup = matches!(&input, TransferInput::Control(request) if request.operation == FileTransferOperation::Cancel);
    if let Some(binding) = &shared_binding {
        ensure!(
            binding.matches_context(&context),
            "delegated transfer session binding refused"
        );
        let shared = shared_client
            .as_deref_mut()
            .context("shared transfer not negotiated")?;
        let family = families.context("shared transfer family runtime unavailable")?;
        shared.refresh_local_withdrawals(paired, family)?;
        if !cleanup && !shared.permits_transfer(paired, binding) {
            if let Some(runtime) = transfers.as_mut() {
                runtime.cancel_shared_if(|active| !shared.permits_transfer(paired, active))?;
            }
            return send_transfer_packet(
                socket,
                signals,
                TransferPacket::error(context, FileTransferErrorCode::PermissionDenied),
                Some(binding),
            )
            .await;
        }
    }
    let mut runtime = transfers.take().context("file transfer not negotiated")?;
    if let Err(code) = runtime.prepare(&input, &context, shared_binding.as_ref()) {
        *transfers = Some(runtime);
        return send_transfer_packet(
            socket,
            signals,
            TransferPacket::error(context, code),
            shared_binding.as_ref(),
        )
        .await;
    }
    let active_shared = runtime.active_shared_binding().cloned();
    let flag = runtime.flag();
    let active_id = runtime.active_id();
    let progress = if active_id == Some(context.transfer_id) {
        runtime.progress()
    } else {
        None
    };
    if let Some(p) = &progress {
        p.reset();
    }
    let mut last_progress = 0u64;
    let mut progress_tick = tokio::time::interval_at(
        Instant::now() + Duration::from_secs(2),
        Duration::from_secs(2),
    );
    progress_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut queued_request = file_transfer_sequence(context.request_id).unwrap_or(0);
    let job_context = context.clone();
    let job_shared = shared_binding.clone();
    let mut worker = tokio::task::spawn_blocking(move || {
        let packet = runtime.execute(input, job_context, job_shared.as_ref());
        (runtime, packet)
    });
    let mut local_transfer_tick =
        tokio::time::interval_at(Instant::now(), Duration::from_millis(500));
    local_transfer_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut close = None;
    let mut cancelled = false;
    let mut authority_revoked = false;
    let (runtime, mut packet) = loop {
        let next = tokio::select! {biased;
            result=&mut worker=>break result.context("file transfer worker panicked")?,
            _=signals.wait()=>{close=Some(interrupted(RuntimeExit::LocalStop));None},
            _=local_transfer_tick.tick(), if shared_client.as_ref().is_some_and(|client|client.needs_local_poll()) || (active_shared.is_some() && !cancelled && !cleanup) => {
                let check=(||->Result<bool>{
                    local.validate_current()?;local_recheck()?;
                    let shared=shared_client.as_deref_mut().context("shared transfer client unavailable")?;
                    shared.refresh_local_withdrawals(paired,families.context("shared family runtime unavailable")?)?;
                    Ok(active_shared.as_ref().is_none_or(|binding|shared.permits_transfer(paired,binding)))
                })();
                match check {
                    Ok(true)=>{},
                    Ok(false)=>{authority_revoked=true;cancelled=true;if let Some(flag)=&flag{flag.store(true,Ordering::Release);}},
                    Err(error)=>{close=Some(error.context("native transfer local validation"));}
                }
                if close.is_some() {
                    if let Some(flag)=&flag{flag.store(true,Ordering::Release);}
                    break worker.await.context("file transfer worker panicked")?;
                }
                continue;
            },
            _=progress_tick.tick(), if extended && progress.is_some() && !cancelled && (!heartbeat_required || Instant::now() < *heartbeat_deadline)=>{
                if let Err(error)=local.validate_current().and_then(|()|local_recheck()) { close=Some(error.context("native transfer local validation")); }
                if close.is_none() && !cleanup && let Some(binding)=&shared_binding {
                    let check=(||->Result<bool>{
                        let shared=shared_client.as_deref_mut().context("shared transfer client unavailable")?;
                        shared.refresh_local_withdrawals(paired,families.context("shared family runtime unavailable")?)?;
                        Ok(shared.permits_transfer(paired,binding))
                    })();
                    match check {
                        Ok(true)=>{},
                        Ok(false)=>{authority_revoked=true;cancelled=true;if let Some(flag)=&flag{flag.store(true,Ordering::Release);}},
                        Err(error)=>close=Some(error.context("native transfer local validation")),
                    }
                }
                if close.is_none() && !cancelled && let Some((processed,total))=progress.as_ref().and_then(|p|p.snapshot())
                    && processed>last_progress && processed<=total {
                    let frame=FileTransferProgress::new(context.clone(),processed,total);
                    let encoded:Result<String>=if let Some(binding)=&shared_binding{
                        let wrapped=SharedTransferFrame::Progress{binding:binding.clone(),progress:frame};
                        if wrapped.valid(){serde_json::to_string(&wrapped).map_err(Into::into)}
                        else{Err(anyhow::anyhow!("invalid delegated transfer progress"))}
                    }else{serde_json::to_string(&frame).map_err(Into::into)};
                    match encoded {
                        Ok(text)=>match timeout_at(if heartbeat_required {(*heartbeat_deadline).min(Instant::now()+CONNECT_TIMEOUT)} else {Instant::now()+CONNECT_TIMEOUT},socket.send(Message::Text(text.into()))).await {
                            Ok(Ok(()))=>last_progress=processed,
                            Ok(Err(error))=>close=Some(transport_error(error).context("native transfer progress send")),
                            Err(_)=>close=Some(interrupted(RuntimeExit::Retry).context(if heartbeat_required && Instant::now() >= *heartbeat_deadline { "native transfer heartbeat deadline" } else { "native transfer progress send" })),
                        },
                        Err(error)=>close=Some(error.into()),
                    }
                }
                if close.is_some() {
                    if let Some(flag)=&flag {flag.store(true,Ordering::Release);}
                    break worker.await.context("file transfer worker panicked")?;
                }
                continue;
            },
            message=socket.next()=>message,
            // In a negotiated shared session, both its owner and delegated
            // operations must preserve the same heartbeat deadline while
            // real disk/hash work is active. A silent relay is not kept alive
            // by local progress or outbound responses.
            _=tokio::time::sleep_until(*heartbeat_deadline), if heartbeat_required => {
                close=Some(interrupted(RuntimeExit::Retry).context("native transfer heartbeat deadline"));None
            },
        };
        let received_at = Instant::now();
        match next {
            Some(Ok(Message::Ping(p))) => {
                note_runtime_inbound(heartbeat_deadline, received_at);
                if let Err(error) = timeout(CONNECT_TIMEOUT, socket.send(Message::Pong(p)))
                    .await
                    .map_err(|_| interrupted(RuntimeExit::Retry))
                    .and_then(|r| r.map_err(transport_error))
                {
                    close = Some(error);
                }
            }
            Some(Ok(Message::Pong(_))) => {
                note_runtime_inbound(heartbeat_deadline, received_at);
            }
            Some(Ok(Message::Close(frame))) => {
                close = Some(session_close_error(
                    frame.map(|f| u16::from(f.code)),
                    families.is_some(),
                ))
            }
            Some(Err(error)) => close = Some(transport_error(error)),
            None => {
                if close.is_none() {
                    close = Some(interrupted(RuntimeExit::Closed));
                }
            }
            Some(Ok(message)) => {
                if let (Some(families), Message::Text(text)) = (families, &message) {
                    if let Ok(
                        frame @ (RuntimeFamilyFrame::Renew { .. }
                        | RuntimeFamilyFrame::Withdraw { .. }),
                    ) = parse_runtime_family_frame(text.as_bytes())
                    {
                        let result = local
                            .validate_current()
                            .and_then(|()| local_recheck())
                            .and_then(|()| family_existing_control(families, frame, stamp));
                        match result {
                            Ok(response) => {
                                note_runtime_inbound(heartbeat_deadline, received_at);
                                if let Err(e) = send_family(
                                    socket,
                                    signals,
                                    response,
                                    Instant::now() + CONNECT_TIMEOUT,
                                )
                                .await
                                {
                                    close = Some(e.context("native transfer ordinary control"));
                                }
                            }
                            Err(e) => close = Some(e.context("native transfer ordinary control")),
                        }
                        if close.is_none() {
                            continue;
                        }
                        if let Some(flag) = &flag {
                            flag.store(true, Ordering::Release);
                        }
                        break worker.await.context("file transfer worker panicked")?;
                    }
                }
                // Shared renew/withdraw for unrelated delegated background
                // families may safely complete while the transfer worker hashes.
                if let (Some(family), Some(shared), Message::Text(text)) =
                    (families, shared_client.as_deref_mut(), &message)
                {
                    if let Ok(env) = parse_shared_runtime(text.as_bytes()) {
                        if matches!(
                            &env.frame,
                            RuntimeFamilyFrame::Renew { .. } | RuntimeFamilyFrame::Withdraw { .. }
                        ) {
                            let result = (|| -> Result<SharedRuntimeEnvelope> {
                                local.validate_current()?;
                                local_recheck()?;
                                shared.refresh_local_withdrawals(paired, family)?;
                                if active_shared.as_ref().is_some_and(|binding| {
                                    !shared.permits_transfer(paired, binding)
                                }) {
                                    authority_revoked = true;
                                    cancelled = true;
                                    if let Some(flag) = &flag {
                                        flag.store(true, Ordering::Release);
                                    }
                                }
                                shared.existing_control(env, stamp, family)
                            })();
                            match result {
                                Ok(response) => {
                                    note_runtime_inbound(heartbeat_deadline, received_at);
                                    if let Err(error) =
                                        send_shared_envelope(socket, signals, response).await
                                    {
                                        close =
                                            Some(error.context("native transfer shared control"));
                                    }
                                }
                                Err(error) => {
                                    close = Some(error.context("native transfer shared control"))
                                }
                            }
                            if close.is_none() {
                                continue;
                            }
                            if let Some(flag) = &flag {
                                flag.store(true, Ordering::Release);
                            }
                            break worker.await.context("file transfer worker panicked")?;
                        }
                    }
                }
                // Immediate delegated revocation closes only the exact active
                // stage. Queue the control itself; its acknowledgement comes
                // after this worker yields and native cleanup is confirmed.
                if let (Some(binding), Message::Text(text)) = (&active_shared, &message) {
                    if parse_shared_consent(text.as_bytes())
                        .is_ok_and(|frame| transfer_revocation_matches(binding, &frame))
                    {
                        authority_revoked = true;
                        cancelled = true;
                        if let Some(flag) = &flag {
                            flag.store(true, Ordering::Release);
                        }
                    }
                }
                // Exact cancellation cannot replay a prior v2 request ID. A
                // naked owner cancellation cannot address a delegated stage.
                let observed = match &message {
                    Message::Text(text) => match parse_shared_transfer_frame(text.as_bytes()) {
                        Ok(SharedTransferFrame::Request { binding, request }) => Some((
                            request.context,
                            matches!(request.operation, FileTransferOperation::Cancel),
                            Some(binding),
                        )),
                        _ => serde_json::from_str::<FileTransferRequest>(text)
                            .ok()
                            .map(|r| {
                                (
                                    r.context,
                                    matches!(r.operation, FileTransferOperation::Cancel),
                                    None,
                                )
                            }),
                    },
                    Message::Binary(raw) if extended && is_shared_transfer_binary(raw) => {
                        SharedTransferBinaryChunk::decode(raw).ok().and_then(|r| {
                            let binding = active_shared
                                .as_ref()
                                .filter(|binding| r.matches(binding))?
                                .clone();
                            Some((r.chunk.context, false, Some(binding)))
                        })
                    }
                    Message::Binary(raw) if extended => {
                        crate::wire::FileTransferBinaryChunk::decode_with_capacity(raw, true)
                            .ok()
                            .map(|r| (r.context, false, None))
                    }
                    _ => None,
                };
                if let Some((request, cancel, offered)) = observed
                    && request.matches_stamp(stamp)
                    && offered == active_shared
                {
                    let fresh = !extended
                        || (request.capacity_sequence_ids()
                            && file_transfer_sequence(request.request_id)
                                .is_some_and(|n| n > queued_request));
                    if extended && fresh {
                        queued_request =
                            file_transfer_sequence(request.request_id).expect("validated sequence");
                    }
                    if fresh && cancel && Some(request.transfer_id) == active_id {
                        cancelled = true;
                        if let Some(flag) = &flag {
                            flag.store(true, Ordering::Release);
                        }
                    }
                }
                // Never consume an unbounded number of queued frames while a
                // hash is active. Existing tool/update messages retain order.
                if queued.len() >= 4 {
                    close = Some(
                        interrupted(RuntimeExit::Retry).context("native transfer queue bound"),
                    );
                } else {
                    queued.push_back((message, received_at));
                }
            }
        }
        if close.is_some() {
            if let Some(flag) = &flag {
                flag.store(true, Ordering::Release);
            }
            break worker.await.context("file transfer worker panicked")?;
        }
    };
    *transfers = Some(runtime);
    if let Some(error) = close {
        trace_transfer_exit(&context, operation, &error);
        return Err(error);
    }
    local.validate_current()?;
    local_recheck()?;
    let mut output_revoked = false;
    if let (Some(shared), Some(family)) = (shared_client.as_deref_mut(), families) {
        shared.refresh_local_withdrawals(paired, family)?;
        output_revoked = !cleanup
            && shared_binding
                .as_ref()
                .is_some_and(|binding| !shared.permits_transfer(paired, binding));
        if let Some(runtime) = transfers.as_mut() {
            runtime.cancel_shared_if(|binding| !shared.permits_transfer(paired, binding))?;
        }
    }
    if cancelled {
        if let Some(runtime) = transfers.as_mut() {
            runtime.cancel_shared_if(|binding| active_shared.as_ref() == Some(binding))?;
        }
    }
    let matching_active = active_id == Some(context.transfer_id) && active_shared == shared_binding;
    if !cleanup
        && (output_revoked
            || (authority_revoked && matching_active)
            || (cancelled && matching_active && !packet.committed()))
    {
        packet = TransferPacket::error(context.clone(), FileTransferErrorCode::Stale);
    }
    let result = send_transfer_packet(socket, signals, packet, shared_binding.as_ref())
        .await
        .context("native transfer response send");
    if let Err(error) = &result {
        trace_transfer_exit(&context, operation, error);
    }
    result
}

async fn run_session(
    base: &Url,
    local: &ValidatedOsUserLaunch,
    paired: &OsUserPairRecord,
    local_recheck: &mut impl FnMut() -> Result<()>,
    signals: &mut LocalStop,
    idle: &mut Option<IdleControl>,
    mode: RuntimeMode,
    reached_ready: &mut bool,
    families: &mut RuntimeFamilies,
    standby: &mut Option<StandbySocket>,
) -> Result<()> {
    local.validate_current()?;
    local_recheck()?;
    paired.validate_local_binding(local.receipt())?;
    ensure!(
        base.origin().ascii_serialization() == local.relay_origin(),
        "local relay origin changed"
    );
    ensure!(
        base.scheme() == "https" || !crate::tls_client::explicit_ca(),
        "explicit TLS CA requires HTTPS"
    );
    let mut endpoint = base.join("/agent")?;
    endpoint
        .set_scheme(if base.scheme() == "https" {
            "wss"
        } else {
            "ws"
        })
        .map_err(|_| anyhow::anyhow!("invalid relay scheme"))?;
    let mut request = endpoint.as_str().into_client_request()?;
    let mut auth = HeaderValue::from_str(&format!("Bearer {}", paired.device_token()))?;
    auth.set_sensitive(true);
    request.headers_mut().insert("authorization", auth);
    request.headers_mut().insert(
        FULL_GRANT_HANDSHAKE_HEADER,
        HeaderValue::from_static(FULL_RUNTIME_HANDSHAKE_VERSION),
    );
    let transfer_advertised = mode != RuntimeMode::Probe && base.scheme() == "https";
    let family_advertised = transfer_advertised;
    let handoff_advertised = family_advertised && mode == RuntimeMode::Resume;
    if handoff_advertised {
        request.headers_mut().insert(
            IDLE_HANDOFF_HEADER,
            HeaderValue::from_static(IDLE_HANDOFF_VERSION),
        );
        request.headers_mut().insert(
            STANDBY_HANDOFF_HEADER,
            HeaderValue::from_static(STANDBY_HANDOFF_VERSION),
        );
    }
    // Sharing is additive to the authenticated HTTPS runtime. Validate the
    // real owner-private receipt/tombstone store before advertising; a bad
    // local store disables only delegated capability, not ordinary owner use.
    // The normal TLS verifier (including an explicitly configured private CA)
    // and the peer's exact capability echo still apply. Neither an existing
    // pairing nor advertising the header is itself a shared-space consent.
    let mut shared_client = if family_advertised {
        shared_runtime_client::SharedNativeClient::open(local, paired).ok()
    } else {
        None
    };
    if shared_client.is_some() {
        request.headers_mut().insert(
            SHARED_SPACE_HEADER,
            HeaderValue::from_static(SHARED_SPACE_VERSION),
        );
        request.headers_mut().insert(
            OWNER_MANAGED_SHARING_HEADER,
            HeaderValue::from_static(OWNER_MANAGED_SHARING_VERSION),
        );
        request.headers_mut().insert(
            SHARED_FILE_TRANSFER_HEADER,
            HeaderValue::from_static(SHARED_FILE_TRANSFER_VERSION),
        );
    }
    if family_advertised {
        request.headers_mut().insert(
            "x-aic-memory-metadata",
            HeaderValue::from_static("memory_metadata_v1"),
        );
        request.headers_mut().insert(
            RUNTIME_FAMILY_LEASE_HEADER,
            HeaderValue::from_static(RUNTIME_FAMILY_LEASE_VERSION),
        );
    }
    if transfer_advertised {
        request.headers_mut().insert(
            RESOURCE_STREAMING_HEADER,
            HeaderValue::from_static(RESOURCE_STREAMING_VERSION),
        );
    }
    // Synthetic debug fixture only; release binaries ignore this environment variable.
    let direct_advertised = transfer_advertised
        && !(cfg!(debug_assertions)
            && crate::tls_client::explicit_ca()
            && std::env::var("AIC_TEST_FILE_TRANSFER_RELAY_ONLY")
                .ok()
                .as_deref()
                == Some("1"));
    if transfer_advertised {
        request.headers_mut().insert(
            FILE_TRANSFER_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_VERSION),
        );
        request.headers_mut().insert(
            FILE_TRANSFER_BINARY_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_BINARY_VERSION),
        );
        request.headers_mut().insert(
            FILE_TRANSFER_CAPACITY_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_CAPACITY_VERSION),
        );
        if direct_advertised {
            request.headers_mut().insert(
                DIRECT_FILE_TRANSFER_HEADER,
                HeaderValue::from_static(DIRECT_FILE_TRANSFER_VERSION),
            );
            request.headers_mut().insert(
                PUBLIC_DIRECT_FILE_TRANSFER_HEADER,
                HeaderValue::from_static(PUBLIC_DIRECT_FILE_TRANSFER_VERSION),
            );
        }
    }
    if matches!(std::env::consts::OS, "linux" | "windows") {
        request.headers_mut().insert(
            "x-aic-platform",
            HeaderValue::from_static(std::env::consts::OS),
        );
    }
    // Same read-only release dashboard label as the legacy agent.
    // Never infer a published tag from Cargo metadata or local configuration.
    if let Some(version) = option_env!("AIC_RELEASE_VERSION")
        .filter(|version| crate::wire::valid_release_version(version))
    {
        request
            .headers_mut()
            .insert("x-aic-release-version", HeaderValue::from_static(version));
    }
    let mut updates = if mode == RuntimeMode::Probe {
        None
    } else {
        web_update::Channel::authorized(local, paired)
    };
    if updates.is_some() {
        request
            .headers_mut()
            .insert(UPDATE_HEADER, HeaderValue::from_static(UPDATE_VERSION));
        request.headers_mut().insert(
            UPDATE_BUSY_HEADER,
            HeaderValue::from_static(UPDATE_BUSY_VERSION),
        );
    }
    // Overall WebSocket allocation bound matches legacy tools. During
    // negotiation every text message has the stricter 8KiB logical bound.
    let max_frame = if shared_client.is_some() {
        FAMILY_DATA_MAX_FRAME + 4096
    } else if family_advertised {
        FAMILY_DATA_MAX_FRAME
    } else {
        FULL_RUNTIME_MAX_FRAME
    };
    let config = WebSocketConfig::default()
        .max_message_size(Some(max_frame))
        .max_frame_size(Some(max_frame));
    let application_headers = request
        .headers()
        .iter()
        .filter(|(name, _)| name.as_str() == "authorization" || name.as_str().starts_with("x-aic-"))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect::<tokio_tungstenite::tungstenite::http::HeaderMap>();
    let (mut socket, response) = if let Some(prepared) = standby.take() {
        prepared
    } else {
        let connector = crate::tls_client::websocket_connector()?;
        let connected = tokio::select! {
            biased;
            _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
            result=timeout(CONNECT_TIMEOUT,connect_async_tls_with_config(request,Some(config),false,connector))=>result,
        };
        connected
            .map_err(|_| interrupted(RuntimeExit::Retry))?
            .map_err(transport_error)?
    };
    let family_negotiated = exact_capability(
        response.headers(),
        RUNTIME_FAMILY_LEASE_HEADER,
        RUNTIME_FAMILY_LEASE_VERSION,
    )?;
    ensure!(
        !family_negotiated || family_advertised,
        "unsolicited runtime family capability"
    );
    let handoff_negotiated = exact_capability(
        response.headers(),
        IDLE_HANDOFF_HEADER,
        IDLE_HANDOFF_VERSION,
    )?;
    ensure!(
        !handoff_negotiated || (handoff_advertised && family_negotiated),
        "unsolicited idle handoff capability"
    );
    let standby_negotiated = exact_capability(
        response.headers(),
        STANDBY_HANDOFF_HEADER,
        STANDBY_HANDOFF_VERSION,
    )?;
    ensure!(
        !standby_negotiated || handoff_negotiated,
        "unsolicited standby handoff capability"
    );

    let shared_negotiated = exact_capability(
        response.headers(),
        SHARED_SPACE_HEADER,
        SHARED_SPACE_VERSION,
    )?;
    ensure!(
        !shared_negotiated || (family_negotiated && shared_client.is_some()),
        "unsolicited shared runtime capability"
    );
    let owner_managed = negotiated_sharing_owner(response.headers(), shared_negotiated)?;
    if !shared_negotiated {
        shared_client = None;
    } else if let Some(owner) = owner_managed {
        // The ensuing full-runtime handshake independently verifies the
        // exact device id and access grant before processing any Probe.
        shared_client.as_mut().unwrap().negotiate_owner(owner)?;
    }
    if family_negotiated {
        families.start_supervisor()?;
    } else {
        families.clear()?;
    }
    let update_busy_echo =
        exact_capability(response.headers(), UPDATE_BUSY_HEADER, UPDATE_BUSY_VERSION)?;
    ensure!(
        !update_busy_echo || updates.is_some(),
        "unsolicited signed update busy capability"
    );
    let resource_echo = exact_capability(
        response.headers(),
        RESOURCE_STREAMING_HEADER,
        RESOURCE_STREAMING_VERSION,
    )?;
    ensure!(
        transfer_advertised || !resource_echo,
        "unsolicited resource streaming capability"
    );
    let core_echo = exact_capability(
        response.headers(),
        FILE_TRANSFER_HEADER,
        FILE_TRANSFER_VERSION,
    )?;
    let binary_echo = exact_capability(
        response.headers(),
        FILE_TRANSFER_BINARY_HEADER,
        FILE_TRANSFER_BINARY_VERSION,
    )?;
    let direct_echo = exact_capability(
        response.headers(),
        DIRECT_FILE_TRANSFER_HEADER,
        DIRECT_FILE_TRANSFER_VERSION,
    )?;
    let public_direct_echo = exact_capability(
        response.headers(),
        PUBLIC_DIRECT_FILE_TRANSFER_HEADER,
        PUBLIC_DIRECT_FILE_TRANSFER_VERSION,
    )?;
    let capacity_echo = exact_capability(
        response.headers(),
        FILE_TRANSFER_CAPACITY_HEADER,
        FILE_TRANSFER_CAPACITY_VERSION,
    )?;
    ensure!(
        transfer_advertised
            || !(core_echo || binary_echo || direct_echo || capacity_echo || public_direct_echo),
        "unsolicited file transfer capability"
    );
    // Both exact headers are mandatory for transfer: never silently fall back to a text/base64 data plane.
    ensure!(
        direct_advertised || !direct_echo,
        "unsolicited direct transfer capability"
    );
    let transfer_negotiated = transfer_advertised && core_echo && binary_echo;
    ensure!(
        !public_direct_echo || (direct_advertised && direct_echo && transfer_negotiated),
        "unsolicited public direct transfer capability"
    );
    ensure!(
        !capacity_echo || transfer_negotiated,
        "unsolicited transfer capacity capability"
    );
    let shared_transfer_negotiated = exact_capability(
        response.headers(),
        SHARED_FILE_TRANSFER_HEADER,
        SHARED_FILE_TRANSFER_VERSION,
    )?;
    ensure!(
        !shared_transfer_negotiated || (shared_negotiated && transfer_negotiated && capacity_echo),
        "unsolicited delegated transfer capability"
    );
    let mut transfers = transfer_negotiated.then(|| {
        TransferRuntime::new(
            local,
            transfer_local_ip(&socket),
            direct_echo,
            public_direct_echo,
            capacity_echo,
        )
    });
    let mut queued = VecDeque::new();
    let deadline = Instant::now() + Duration::from_secs(FULL_RUNTIME_HANDSHAKE_TIMEOUT_SECS);
    let device_id = paired.device_id();
    let access_grant = paired.access_grant().clone();
    let client_nonce = secret();
    let execution_contract =
        FullRuntimeContract::for_access_mode(local.receipt().wire_access_mode());
    let hello = FullRuntimeFrame::Hello {
        device_id,
        access_grant: access_grant.clone(),
        client_nonce: client_nonce.clone(),
        execution_contract,
    };
    let mut transcript = FullRuntimeTranscript::begin(&hello).map_err(wire_error)?;
    send_phase(&mut socket, signals, deadline, &hello).await?;
    let challenge = recv_phase(&mut socket, signals, deadline).await?;
    transcript.observe(&challenge).map_err(wire_error)?;
    let FullRuntimeFrame::Challenge {
        server_nonce,
        session_generation,
        ..
    } = challenge
    else {
        anyhow::bail!("runtime challenge required")
    };
    let binding = VerifiedCurrentAccessGrant {
        stamp: transcript
            .challenge_stamp()
            .context("runtime challenge binding missing")?,
    };
    local.validate_current()?;
    local_recheck()?;
    let kernel = OsUserKernel::initialize(local, &binding, resource_echo)?;
    // After construction every exit (including malformed/mismatched frames)
    // performs the exact owned process/search cleanup.
    let mut handoff_cleaned = false;
    let outcome: Result<()> = async {
        ensure!(
            kernel.capabilities().len() == FULL_RUNTIME_CAPABILITIES_V1.len()
                && FULL_RUNTIME_CAPABILITIES_V1.iter().all(|tool| kernel.capabilities().contains(tool)),
            "native runtime kernel capability contract is incomplete"
        );
        local.validate_current()?;
        local_recheck()?;
        ensure!(Instant::now()<deadline,"runtime readiness deadline exceeded");
        let ready=FullRuntimeFrame::Ready {device_id,access_grant:access_grant.clone(),client_nonce:client_nonce.clone(),execution_contract,server_nonce:server_nonce.clone(),session_generation};
        transcript.observe(&ready).map_err(wire_error)?;
        send_phase(&mut socket,signals,deadline,&ready).await?;
        let activated=recv_phase(&mut socket,signals,deadline).await?;
        transcript.observe(&activated).map_err(wire_error)?;
        let confirm=FullRuntimeFrame::ConfirmActive {device_id,access_grant,client_nonce,execution_contract,server_nonce,session_generation};
        transcript.observe(&confirm).map_err(wire_error)?;
        send_phase(&mut socket,signals,deadline,&confirm).await?;
        let ack=recv_phase(&mut socket,signals,deadline).await?;
        transcript.observe(&ack).map_err(wire_error)?;
        let stamp=transcript.completed_stamp().context("runtime final acknowledgement missing")?;
        ensure!(stamp==binding.stamp,"runtime final binding changed");
        local.validate_current()?;
        local_recheck()?;
        if family_negotiated {resume_families(&mut socket,signals,families,local,local_recheck,&binding,resource_echo).await?;}
        if let Some(shared)=shared_client.as_mut(){shared.start(&stamp,families)?;}
        *reached_ready = true;
        if mode == RuntimeMode::Probe {
            return probe_ready(&mut socket, signals, &stamp).await;
        }
        #[cfg(target_os = "linux")]
        let linux_idle_control=local.protected_paths().first().and_then(|prefix|{
            match crate::linux_idle_control::IdleControl::bind(prefix){
                Ok(control)=>Some(control),
                Err(_)=>{eprintln!("Safe local idle control unavailable; use explicit local stop when needed.");None}
            }
        });
        println!("Verified native OS-user runtime ready (foreground session).");
        let mut pending_job:Option<tokio::sync::oneshot::Receiver<Result<RuntimeFamilyFrame>>>=None;
        let mut handoff_sequence = 0u64;
        let mut pending_shared:Option<SharedFamilyBinding>=None;
        let mut local_share_tick=tokio::time::interval_at(Instant::now(),Duration::from_millis(500));
        local_share_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut heartbeat_deadline=Instant::now()+HEARTBEAT_TIMEOUT;
        loop {
            if family_negotiated{families.check()?;}
            if let Some(t)=transfers.as_mut(){
                t.expire()?;
                if let Some(shared)=shared_client.as_ref(){
                    t.cancel_shared_if(|binding|!shared.permits_transfer(paired,binding))?;
                }
                if t.has_active(){local.validate_current()?;local_recheck()?;}
            }
            // Private local idle stop is an atomic decision at this only
            // native admission point. Include independent family cores,
            // pending async invocation, and queued transfer frames.
            if let Some(request)=IdleControl::poll(idle) {
                local.validate_current()?;local_recheck()?;
                let busy=local_idle_busy(local,&queued,&updates,&transfers,&kernel,families,family_negotiated,pending_job.is_some() || pending_shared.is_some()) || shared_client.as_ref().is_some_and(|s|s.busy_for_handoff());
                if idle.as_mut().unwrap().decide(request,busy){return Err(interrupted(RuntimeExit::LocalStop));}
            }
            #[cfg(target_os="linux")]
            let next=tokio::select!{
                biased;
                _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
                request=async {
                    if let Some(control)=&linux_idle_control{control.request().await}
                    else{std::future::pending().await}
                }=>{
                    local.validate_current()?;local_recheck()?;
                    let busy=local_idle_busy(local,&queued,&updates,&transfers,&kernel,families,family_negotiated,pending_job.is_some() || pending_shared.is_some()) || shared_client.as_ref().is_some_and(|s|s.busy_for_handoff());
                    if linux_idle_control.as_ref().context("idle control unavailable")?.decide(request,busy).await{
                        return Err(interrupted(RuntimeExit::LocalStop));
                    }
                    continue;
                },
                _=local_share_tick.tick(),if shared_client.as_ref().is_some_and(|client|client.needs_local_poll())=>{
                    local.validate_current()?;local_recheck()?;
                    let shared=shared_client.as_mut().context("shared native client unavailable")?;
                    shared.refresh_local_withdrawals(paired,families)?;
                    if let Some(runtime)=transfers.as_mut(){
                        runtime.cancel_shared_if(|binding|!shared.permits_transfer(paired,binding))?;
                    }
                    continue;
                },
                result=async{pending_job.as_mut().expect("pending family job").await},if pending_job.is_some()=>{
                    pending_job.take();
                    local.validate_current()?;local_recheck()?;
                    if pending_shared.is_some(){
                        if let Some(shared)=shared_client.as_mut(){
                            shared.refresh_local_withdrawals(paired,families)?;
                        }
                    }
                    let frame=families.live_reply(result.context("native family job worker stopped")??)?;
                    if let Some(shared)=pending_shared.take(){
                        send_shared_envelope(&mut socket,signals,SharedRuntimeEnvelope{shared,frame}).await?;
                    }else{
                        send_family(&mut socket,signals,frame,Instant::now()+CONNECT_TIMEOUT).await?;
                    }
                    continue;
                },
                result=async{
                    if let Some((message,received_at))=queued.pop_front(){Ok((Some(Ok(message)),received_at))}
                    else {
                        let result=if shared_client.is_some(){timeout_at(heartbeat_deadline,socket.next()).await}
                            else{timeout(HEARTBEAT_TIMEOUT,socket.next()).await};
                        result.map(|frame|(frame,Instant::now()))
                    }
                }=>result.map_err(|_|interrupted(RuntimeExit::Retry).context("native runtime heartbeat deadline"))?,
            };
            #[cfg(not(target_os="linux"))]
            let next=if let Some((message,received_at))=queued.pop_front(){(Some(Ok(message)),received_at)}else{tokio::select! {
                biased;
                _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
                request=IdleControl::next(idle)=>{
                    local.validate_current()?;local_recheck()?;
                    let busy=local_idle_busy(local,&queued,&updates,&transfers,&kernel,families,family_negotiated,pending_job.is_some() || pending_shared.is_some()) || shared_client.as_ref().is_some_and(|s|s.busy_for_handoff());
                    if idle.as_mut().unwrap().decide(request,busy){return Err(interrupted(RuntimeExit::LocalStop));}
                    continue;
                },
                _=local_share_tick.tick(),if shared_client.as_ref().is_some_and(|client|client.needs_local_poll())=>{
                    local.validate_current()?;local_recheck()?;
                    let shared=shared_client.as_mut().context("shared native client unavailable")?;
                    shared.refresh_local_withdrawals(paired,families)?;
                    if let Some(runtime)=transfers.as_mut(){
                        runtime.cancel_shared_if(|binding|!shared.permits_transfer(paired,binding))?;
                    }
                    continue;
                },
                result=async{pending_job.as_mut().expect("pending family job").await},if pending_job.is_some()=>{
                    pending_job.take();
                    local.validate_current()?;local_recheck()?;
                    if pending_shared.is_some(){
                        if let Some(shared)=shared_client.as_mut(){
                            shared.refresh_local_withdrawals(paired,families)?;
                        }
                    }
                    let frame=families.live_reply(result.context("native family job worker stopped")??)?;
                    if let Some(shared)=pending_shared.take(){
                        send_shared_envelope(&mut socket,signals,SharedRuntimeEnvelope{shared,frame}).await?;
                    }else{
                        send_family(&mut socket,signals,frame,Instant::now()+CONNECT_TIMEOUT).await?;
                    }
                    continue;
                },
                result=async{
                    let result=if shared_client.is_some(){timeout_at(heartbeat_deadline,socket.next()).await}
                        else{timeout(HEARTBEAT_TIMEOUT,socket.next()).await};
                    result.map(|frame|(frame,Instant::now()))
                }=>result.map_err(|_| interrupted(RuntimeExit::Retry).context("native runtime heartbeat deadline"))?,
            }};
            let (next, received_at) = next;
            if matches!(&next, Some(Ok(_))) {
                note_runtime_inbound(&mut heartbeat_deadline, received_at);
            }
            match next {
                None=>return Err(interrupted(RuntimeExit::Closed)),
                Some(Ok(Message::Close(frame)))=>return Err(session_close_error(frame.map(|f|u16::from(f.code)),family_negotiated)),
                Some(Err(error))=>return Err(transport_error(error)),
                Some(Ok(Message::Ping(p)))=>{
                    timeout(CONNECT_TIMEOUT,socket.send(Message::Pong(p))).await
                        .map_err(|_| interrupted(RuntimeExit::Retry))?
                        .map_err(transport_error)?;
                }
                Some(Ok(Message::Pong(_)))=>{}
                Some(Ok(Message::Text(text)))=>{
                    if handoff_negotiated && is_handoff_frame(text.as_bytes()) {
                            let frame = parse_handoff_frame(text.as_bytes()).map_err(anyhow::Error::msg)?;
                            let HandoffFrame::Request { binding } = frame else {
                                anyhow::bail!("unexpected idle handoff response");
                            };
                            let next = handoff_sequence.checked_add(1).context("idle handoff sequence exhausted")?;
                            ensure!(binding.matches(&stamp, next), "invalid idle handoff generation or sequence");
                            handoff_sequence = next;
                            local.validate_current()?;
                            local_recheck()?;
                            if let Some(shared)=shared_client.as_mut(){
                                shared.refresh_local_withdrawals(paired,families)?;
                                if let Some(runtime)=transfers.as_mut(){runtime.cancel_shared_if(|binding|!shared.permits_transfer(paired,binding))?;}
                            }
                            let mut busy = local_idle_busy(local, &queued, &updates, &transfers, &kernel, families, family_negotiated, pending_job.is_some() || pending_shared.is_some()) || shared_client.as_ref().is_some_and(|s|s.busy_for_handoff());
                            if standby_negotiated && !busy {
                                // Do not clear even completed-but-readable handles.
                                busy=kernel.retains_for_handoff() || families.retains_for_handoff();
                                if !busy {
                                    *standby=open_standby(&endpoint,&application_headers,max_frame,&stamp,signals).await?;
                                    busy=standby.is_none();
                                    local.validate_current()?;
                                    local_recheck()?;
                                }
                            }
                            if !busy {
                                // This is the serialized admission point. No more
                                // jobs can enter this generation after cleanup.
                                // A positive reply attests actual cleanup, not
                                // merely the absence of a Cloud call in flight.
                                let transfer = transfers.as_mut().map(|t| t.shutdown()).unwrap_or(Ok(()));
                                let family = families.clear();
                                let core = kernel.disconnect();
                                transfer.and(family).and(core)?;
                                handoff_cleaned = true;
                                local.validate_current()?;
                                local_recheck()?;
                            }
                            let reply = HandoffFrame::Reply { binding, outcome: if busy { HandoffOutcome::Busy } else { HandoffOutcome::IdleClosed } };
                            let encoded = serde_json::to_string(&reply)?;
                            let sent = tokio::select! {
                                biased;
                                _ = signals.wait() => return Err(interrupted(RuntimeExit::LocalStop)),
                                result = timeout(CONNECT_TIMEOUT, socket.send(Message::Text(encoded.into()))) => result,
                            };
                            // If the final ACK was lost, the old node has no
                            // proof and must retain its drain blockers. Native
                            // cleanup was still definitive; never resume jobs.
                            if handoff_cleaned {
                                return Err(interrupted(RuntimeExit::PlannedHandoff));
                            }
                            sent.map_err(|_| interrupted(RuntimeExit::Retry))?.map_err(transport_error)?;
                            continue;
                    }
                    if let Ok(frame)=parse_shared_transfer_frame(text.as_bytes()){
                        ensure!(shared_transfer_negotiated,"delegated transfer not negotiated");
                        let SharedTransferFrame::Request{binding:shared_binding,request}=frame else{anyhow::bail!("unexpected delegated transfer direction")};
                        ensure!(pending_job.is_none(),"delegated transfer while family invocation pending");
                        ensure!(!updates.as_ref().is_some_and(|channel|channel.pending()) || request.operation==FileTransferOperation::Cancel,"expected update commit");
                        dispatch_transfer(&mut socket,signals,&stamp,local,local_recheck,&mut transfers,&mut queued,&mut heartbeat_deadline,
                            family_negotiated.then_some(&*families),paired,shared_client.as_mut(),Some(shared_binding),TransferInput::Control(request)).await?;
                        continue;
                    }
                    if let Some(shared)=shared_client.as_mut(){
                        if let Ok(frame)=parse_shared_consent(text.as_bytes()){
                            local.validate_current()?;local_recheck()?;
                            shared.refresh_local_withdrawals(paired,families)?;
                            if let SharedConsentFrame::LocalRevokeAck{consent,stamp:offered}=&frame{
                                shared.local_revoke_ack(consent,offered,paired,&stamp)?;
                                continue;
                            }
                            let response=shared.control(frame,paired,&stamp,families)?;
                            if let Some(runtime)=transfers.as_mut(){
                                runtime.cancel_shared_if(|binding|!shared.permits_transfer(paired,binding))?;
                            }
                            ensure!(response.valid(),"invalid native consent response");
                            let raw=serde_json::to_string(&response)?;
                            ensure!(raw.len()<=FAMILY_CONTROL_MAX_FRAME,"consent response exceeds bound");
                            timeout(CONNECT_TIMEOUT,socket.send(Message::Text(raw.into()))).await.map_err(|_|interrupted(RuntimeExit::Retry))?.map_err(transport_error)?;
                            continue;
                        }
                        if let Ok(env)=parse_shared_runtime(text.as_bytes()){
                            local.validate_current()?;local_recheck()?;
                            shared.refresh_local_withdrawals(paired,families)?;
                            let prepared=updates.as_ref().is_some_and(|channel|channel.pending());
                            let shared_binding=env.shared.clone();
                            match env.frame{
                                frame @ (RuntimeFamilyFrame::Renew{..}|RuntimeFamilyFrame::Withdraw{..})=>{
                                    let reply=shared.existing_control(SharedRuntimeEnvelope{shared:shared_binding,frame},&stamp,families)?;
                                    send_shared_envelope(&mut socket,signals,reply).await?;
                                }
                                RuntimeFamilyFrame::Open{open_sequence,..}=>{
                                    ensure!(!prepared,"shared family open not allowed during prepared update");
                                    let frame=shared.open_family(shared_binding.clone(),open_sequence,paired,&binding,local,resource_echo,families)?;
                                    send_shared_envelope(&mut socket,signals,SharedRuntimeEnvelope{shared:shared_binding,frame}).await?;
                                }
                                RuntimeFamilyFrame::Job{lease,job_sequence,job}=>{
                                    ensure!(serde_json::to_vec(&job)?.len()<=FULL_RUNTIME_MAX_FRAME,"shared logical job exceeds bound");
                                    if !shared.authorized_job(&shared_binding,&job){
                                        let frame=RuntimeFamilyFrame::Unavailable{lease,operation:ai_commander_protocol::runtime_family::FamilyOperation::Job,sequence:Some(job_sequence)};
                                        send_shared_envelope(&mut socket,signals,SharedRuntimeEnvelope{shared:shared_binding,frame}).await?;
                                        continue;
                                    }
                                    let refusal=match transcript.check_job(&job){
                                        Ok(())=>if prepared{Some("signed update prepared; job was not executed")}else if pending_job.is_some(){Some("previous native invocation pending; job was not executed")}else{None},
                                        Err(FullRuntimeWireError::DuplicateJob)=>Some("duplicate job ID; not executed again"),
                                        Err(e)=>return Err(wire_error(e)),
                                    };
                                    let task=families.job_shared(lease,job_sequence,VerifiedFullJob{stamp:stamp.clone(),job},refusal,&shared_binding)?;
                                    if pending_job.is_some()||refusal.is_some(){
                                        let frame=families.live_reply(task.await.context("shared refusal lost")??)?;
                                        send_shared_envelope(&mut socket,signals,SharedRuntimeEnvelope{shared:shared_binding,frame}).await?;
                                    }else{pending_job=Some(task);pending_shared=Some(shared_binding);}
                                }
                                _=>anyhow::bail!("unexpected shared runtime frame direction")
                            }
                            continue;
                        }
                    }
                    if family_negotiated {
                        if let Ok(frame)=parse_runtime_family_frame(text.as_bytes()){
                            local.validate_current()?;local_recheck()?;
                            let prepared=updates.as_ref().is_some_and(|channel|channel.pending());
                            match frame{
                                RuntimeFamilyFrame::Renew{..}|RuntimeFamilyFrame::Withdraw{..}=>{
                                    let response=family_existing_control(families,frame,&stamp)?;
                                    send_family(&mut socket,signals,response,Instant::now()+CONNECT_TIMEOUT).await?;
                                }
                                RuntimeFamilyFrame::Open{stamp:offered,authority,lease_id,open_sequence}=>{
                                    ensure!(!prepared,"family open not allowed during prepared update");
                                    let response=families.open(offered,authority,lease_id,open_sequence,&binding,local,resource_echo)?;
                                    send_family(&mut socket,signals,response,Instant::now()+CONNECT_TIMEOUT).await?;
                                }
                                RuntimeFamilyFrame::Job{lease,job_sequence,job}=>{
                                    ensure!(text.len()<=FULL_RUNTIME_MAX_FRAME||serde_json::to_vec(&job)?.len()<=FULL_RUNTIME_MAX_FRAME,"runtime family job exceeds legacy bound");
                                    let refusal=match transcript.check_job(&job){
                                        Ok(())=>if prepared{Some("signed update prepared; job was not executed")}else if pending_job.is_some(){Some("previous native invocation pending; job was not executed")}else{None},
                                        Err(FullRuntimeWireError::DuplicateJob)=>Some("duplicate job ID; not executed again"),
                                        Err(e)=>return Err(wire_error(e)),
                                    };
                                    let task=families.job(lease,job_sequence,VerifiedFullJob{stamp:stamp.clone(),job},refusal)?;
                                    if pending_job.is_some()||refusal.is_some(){
                                        // This path returns an immediate explicit refusal; never replace the existing task.
                                        let frame=families.live_reply(task.await.context("family refusal lost")??)?;
                                        send_family(&mut socket,signals,frame,Instant::now()+CONNECT_TIMEOUT).await?;
                                    }else{pending_job=Some(task);}
                                }
                                _=>anyhow::bail!("unexpected runtime family frame direction"),
                            }
                            continue;
                        }
                    }
                    ensure!(text.len()<=FULL_RUNTIME_MAX_FRAME,"runtime job exceeds size bound");
                    if let Some(channel) = updates.as_mut() {
                        if let Ok(frame) = parse_update_frame(text.as_bytes()) {
                            local_recheck()?;
                            match &frame {
                                UpdateFrame::Prepare { intent } => {
                                    ensure!(!channel.pending(), "unexpected second update request");
                                    if transfers.as_ref().is_some_and(|t|t.busy_for_update()) || kernel.busy_for_update() || (family_negotiated&&(families.busy()||pending_job.is_some())) {
                                        let outcome=if update_busy_echo && channel.validate_busy_prepare(local,paired,&stamp,&frame).is_ok(){
                                            UpdateOutcome::Busy
                                        }else{UpdateOutcome::Rejected};
                                        let rejected=UpdateFrame::Final{intent:intent.clone(),outcome};
                                        timeout(CONNECT_TIMEOUT,socket.send(Message::Text(serde_json::to_string(&rejected)?.into()))).await.map_err(|_|interrupted(RuntimeExit::Retry))?.map_err(transport_error)?;
                                        continue;
                                    }
                                    let stage = async {
                                        channel.check(local, paired)?;
                                        let prepared = channel.prepare(&stamp, &frame).await?;
                                        channel.check(local, paired)?;
                                        Ok::<_, anyhow::Error>(prepared)
                                    };
                                    let result = tokio::select! {
                                        biased;
                                        _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
                                        result=timeout(Duration::from_secs(70),stage)=>result,
                                    };
                                    local_recheck()?;
                                    let prepared = match result {
                                        Ok(Ok(prepared)) => prepared,
                                        _ => {
                                            // Consent may have been withdrawn locally. Reject
                                            // once, drop all staged bytes, keep tools available.
                                            updates.take();
                                            UpdateFrame::Final {
                                                intent: intent.clone(),
                                                outcome: ai_commander_protocol::official_update::UpdateOutcome::Rejected,
                                            }
                                        }
                                    };
                                    let packet = Message::Text(serde_json::to_string(&prepared)?.into());
                                    timeout(CONNECT_TIMEOUT,socket.send(packet)).await
                                        .map_err(|_| interrupted(RuntimeExit::Retry))?
                                        .map_err(transport_error)?;
                                }
                                UpdateFrame::Commit { intent,.. } => {
                                    if transfers.as_ref().is_some_and(|t|t.busy_for_update()) || kernel.busy_for_update() || (family_negotiated&&(families.busy()||pending_job.is_some())) {
                                        updates.as_mut().context("update already consumed")?.decline_busy_commit(local,paired,&frame)?;
                                        let outcome=if update_busy_echo{UpdateOutcome::Busy}else{UpdateOutcome::Rejected};
                                        let rejected=UpdateFrame::Final{intent:intent.clone(),outcome};
                                        timeout(CONNECT_TIMEOUT,socket.send(Message::Text(serde_json::to_string(&rejected)?.into()))).await.map_err(|_|interrupted(RuntimeExit::Retry))?.map_err(transport_error)?;
                                        continue;
                                    }
                                    let result = updates.take().context("update already consumed")?.commit(local, paired, &frame);
                                    if let Err(error) = result {
                                        if error.downcast_ref::<web_update::StagingFailed>().is_some()
                                            && let Some(prefix) = local.protected_paths().first()
                                            && !crate::auto_update::has_pending_update(prefix)
                                        {
                                            // Staging publishes backups only. Revalidate the
                                            // live installed runtime; never proceed if its
                                            // authorization or pair is no longer valid.
                                            local.validate_current()?;
                                            paired.validate_local_binding(local.receipt())?;
                                            local_recheck()?;
                                            let _ = crate::auto_update::record_staging_failure(prefix);
                                            // The relay considers a sent commit requested, not
                                            // installed. End this generation and reconnect;
                                            // never replay the update or an interrupted job.
                                            return Err(interrupted(RuntimeExit::Retry));
                                        }
                                        return Err(error);
                                    }
                                    if local
                                        .protected_paths()
                                        .first()
                                        .is_some_and(|prefix| crate::auto_update::has_pending_update(prefix))
                                    {
                                        return Err(interrupted(RuntimeExit::UpdateStaged));
                                    }
                                }
                                _ => anyhow::bail!("unexpected update response"),
                            }
                            continue;
                        }
                        if channel.pending(){
                            ensure!(!family_negotiated,"familyless job during negotiated runtime");
                            let job:FullRuntimeJob=serde_json::from_str(&text)
                                .map_err(|_|anyhow::anyhow!("expected update commit"))?;
                            local.validate_current()?;
                            local_recheck()?;
                            let reason=match transcript.check_job(&job){
                                Ok(())=>"signed update prepared; job was not executed",
                                Err(FullRuntimeWireError::DuplicateJob)=>"duplicate job ID; not executed again",
                                Err(error)=>return Err(wire_error(error)),
                            };
                            reply(&mut socket,signals,&stamp,job.id,fail(reason)).await?;
                            continue;
                        }
                    }
                    if let Ok(request)=serde_json::from_str::<FileTransferRequest>(&text) {
                        ensure!(transfer_negotiated&&text.len()<=16*1024,"file transfer control not negotiated or too large");
                        ensure!(pending_job.is_none(),"file transfer while family invocation pending");
                        dispatch_transfer(&mut socket,signals,&stamp,local,local_recheck,&mut transfers,&mut queued,&mut heartbeat_deadline,family_negotiated.then_some(&*families),paired,shared_client.as_mut(),None,TransferInput::Control(request)).await?;
                        continue;
                    }
                    ensure!(!family_negotiated,"familyless job during negotiated runtime");
                    let job: FullRuntimeJob=serde_json::from_str(&text)
                        .map_err(|_|anyhow::anyhow!("invalid full runtime job"))?;
                    local.validate_current()?;
                    local_recheck()?;
                    match transcript.check_job(&job) {
                        Ok(())=>{}
                        Err(FullRuntimeWireError::DuplicateJob)=>{
                            reply(&mut socket,signals,&stamp,job.id,fail("duplicate job ID; not executed again")).await?;
                            continue;
                        }
                        Err(error)=>return Err(wire_error(error)),
                    }
                    let verified=VerifiedFullJob{stamp:stamp.clone(),job};
                    let result=kernel.invoke(&verified);
                    reply(&mut socket,signals,&stamp,verified.id(),result).await?;
                }
                Some(Ok(Message::Binary(raw)))=>{
                    if is_shared_transfer_binary(&raw) {
                        ensure!(shared_transfer_negotiated&&raw.len()<=SHARED_TRANSFER_MAX_FRAME,"delegated transfer binary not negotiated or too large");
                        ensure!(!updates.as_ref().is_some_and(|channel|channel.pending()) && pending_job.is_none(),"delegated transfer while runtime busy");
                        let shared_binding=transfers.as_ref().context("delegated transfer not negotiated")?.binding_for_binary(&raw)?;
                        dispatch_transfer(&mut socket,signals,&stamp,local,local_recheck,&mut transfers,&mut queued,&mut heartbeat_deadline,
                            family_negotiated.then_some(&*families),paired,shared_client.as_mut(),Some(shared_binding),TransferInput::SharedBinary(Message::Binary(raw))).await?;
                        continue;
                    }
                    ensure!(transfer_negotiated&&raw.len()<=FILE_TRANSFER_MAX_FRAME,"file transfer binary not negotiated or too large");
                    if updates.as_ref().is_some_and(|channel|channel.pending()){anyhow::bail!("expected update commit");}
                    ensure!(pending_job.is_none(),"binary transfer while family invocation pending");
                    dispatch_transfer(&mut socket,signals,&stamp,local,local_recheck,&mut transfers,&mut queued,&mut heartbeat_deadline,family_negotiated.then_some(&*families),paired,shared_client.as_mut(),None,TransferInput::Binary(Message::Binary(raw))).await?;
                }
                _=>anyhow::bail!("runtime connection or frame failed"),
            }
        }
    }.await;
    transcript.abort();
    let transfer_cleanup = if handoff_cleaned {
        Ok(())
    } else {
        transfers.as_mut().map(|t| t.shutdown()).unwrap_or(Ok(()))
    };
    // Always attempt both cleanups, even if either one fails. Never reconnect
    // with uncertain owned process or transfer state.
    let exit = outcome
        .as_ref()
        .err()
        .and_then(|e| e.downcast_ref::<RuntimeInterrupted>())
        .map(|e| e.0);
    let retain = family_negotiated
        && mode == RuntimeMode::Resume
        && matches!(exit, Some(RuntimeExit::Retry | RuntimeExit::Closed));
    let cleanup = if handoff_cleaned {
        Ok(())
    } else if retain {
        // This legacy core has never admitted a job in negotiated family mode.
        // Do not shut down the global AST helper of retained family contexts.
        families.transport_lost()
    } else {
        let family_cleanup = families.clear();
        let personal_cleanup = kernel.disconnect();
        family_cleanup.and(personal_cleanup)
    };
    transfer_cleanup.context("native file transfer cleanup failed")?;
    cleanup.context("native runtime owned cleanup failed")?;
    if family_negotiated && !retain {
        let code = match exit {
            Some(RuntimeExit::LocalStop | RuntimeExit::UpdateStaged | RuntimeExit::Shutdown) => {
                Some(CLOSE_SHUTDOWN)
            }
            Some(RuntimeExit::Revoked) => Some(CLOSE_REVOKED),
            Some(RuntimeExit::PlannedHandoff) => Some(1012),
            None => Some(1002),
            _ => None,
        };
        if let Some(code) = code {
            use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};
            let _ = timeout(
                Duration::from_secs(1),
                socket.send(Message::Close(Some(CloseFrame {
                    code: CloseCode::from(code),
                    reason: "native runtime closed".into(),
                }))),
            )
            .await;
        }
    }
    outcome
}

fn next_backoff(current: Duration) -> Duration {
    (current * 2).min(Duration::from_secs(30))
}

fn bounded_conflict_wait(
    delay: Duration,
    since: Option<Instant>,
    now: Instant,
) -> Result<Duration> {
    let Some(since) = since else {
        return Ok(delay);
    };
    let limit = since + Duration::from_secs(30);
    ensure!(
        now < limit,
        "previous runtime connection did not release within bound"
    );
    Ok(delay.min(limit.saturating_duration_since(now)))
}

pub async fn run(
    base: Url,
    local: ValidatedOsUserLaunch,
    paired: &OsUserPairRecord,
    mut local_recheck: impl FnMut() -> Result<()>,
    mode: RuntimeMode,
) -> Result<()> {
    #[cfg(windows)]
    let (mut signals, mode, mut idle) = match mode {
        RuntimeMode::ResumeStdin => (LocalStop::stdin_pipe()?, RuntimeMode::Resume, None),
        RuntimeMode::ResumeIdlePipe => {
            let (signals, idle) = IdleControl::from_inherited()?;
            (signals, RuntimeMode::Resume, Some(idle))
        }
        _ => (LocalStop::new()?, mode, None),
    };
    #[cfg(not(windows))]
    let (mut signals, mut idle) = (LocalStop::new()?, None);
    let mut families = RuntimeFamilies::new()?;
    let mut delay = Duration::from_secs(1);
    let mut conflicts_since: Option<Instant> = None;
    let mut standby = None;
    loop {
        let mut reached_ready = false;
        let outcome = run_session(
            &base,
            &local,
            paired,
            &mut local_recheck,
            &mut signals,
            &mut idle,
            mode,
            &mut reached_ready,
            &mut families,
            &mut standby,
        )
        .await;
        if reached_ready {
            delay = Duration::from_secs(1);
            conflicts_since = None;
        }
        match outcome {
            Ok(()) => {
                ensure!(
                    mode == RuntimeMode::Probe,
                    "runtime stopped without an explicit outcome"
                );
                println!("Verified native OS-user readiness probe completed and stopped.");
                return Ok(());
            }
            Err(error) => {
                if synthetic_runtime_trace_enabled() {
                    let exit = error
                        .downcast_ref::<RuntimeInterrupted>()
                        .map(|value| value.0);
                    let stage = if error
                        .chain()
                        .any(|cause| cause.to_string() == "native runtime heartbeat deadline")
                    {
                        "runtime_heartbeat_deadline"
                    } else {
                        "session_exit"
                    };
                    eprintln!(
                        "AIC_SYNTHETIC_NATIVE_RUNTIME stage={stage} exit={exit:?} reached_ready={reached_ready}"
                    );
                }
                let Some(exit) = error
                    .downcast_ref::<RuntimeInterrupted>()
                    .map(|value| value.0)
                else {
                    // Local validation, kernel cleanup, protocol, TLS or
                    // authorization error: terminal; never automatic retry.
                    return Err(error);
                };
                if mode == RuntimeMode::Probe {
                    return Err(error.context("native readiness probe did not complete"));
                }
                match exit {
                    RuntimeExit::LocalStop
                    | RuntimeExit::Revoked
                    | RuntimeExit::Shutdown
                    | RuntimeExit::UpdateStaged => {
                        println!("{}", RuntimeInterrupted(exit));
                        return Ok(());
                    }
                    RuntimeExit::Closed | RuntimeExit::CleanClosed
                        if mode == RuntimeMode::Once && reached_ready =>
                    {
                        return Ok(());
                    }
                    _ if mode != RuntimeMode::Resume => return Err(error),
                    _ => {}
                }
                // A startup can follow a real native readiness probe whose
                // relay-side close is still finalizing. Waiting never evicts
                // another session. Once a conflict was observed, keep the
                // same absolute bound until a real ReadyAck, even if an
                // intervening transport failure occurs.
                if exit == RuntimeExit::Conflict && conflicts_since.is_none() {
                    conflicts_since = Some(Instant::now());
                }
                if exit == RuntimeExit::PlannedHandoff && standby.is_some() {
                    // No reconnect backoff: complete the already-open target handshake.
                    continue;
                }
                standby = None;
                let wait = bounded_conflict_wait(delay, conflicts_since, Instant::now())?;
                println!(
                    "Native runtime reconnecting after {}s (no job resubmission).",
                    wait.as_secs()
                );
                tokio::select! {
                    biased;
                    _=signals.wait()=>return Ok(()),
                    _=tokio::time::sleep(wait)=>{}
                }
                delay = next_backoff(delay);
            }
        }
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use std::io::{Error as IoError, ErrorKind};
    use tokio_tungstenite::tungstenite::{Error, error::ProtocolError, http::Response};

    fn interruption(error: anyhow::Error) -> Option<RuntimeExit> {
        error
            .downcast_ref::<RuntimeInterrupted>()
            .map(|value| value.0)
    }

    #[test]
    fn runtime_heartbeat_uses_original_inbound_time() {
        let start = Instant::now();
        let mut deadline = start + HEARTBEAT_TIMEOUT;
        note_runtime_inbound(&mut deadline, start + Duration::from_secs(10));
        assert_eq!(deadline, start + Duration::from_secs(35));
        // A queued control received earlier must not shift the deadline
        // backwards or extend it from the later time it was processed.
        note_runtime_inbound(&mut deadline, start + Duration::from_secs(3));
        assert_eq!(deadline, start + Duration::from_secs(35));
        // Typed timeout context must preserve the reconnect classification.
        assert_eq!(
            interruption(
                interrupted(RuntimeExit::Retry).context("native transfer heartbeat deadline")
            ),
            Some(RuntimeExit::Retry)
        );
    }

    #[test]
    fn runtime_classifies_only_typed_transient_errors() {
        for code in [401, 403, 400, 404, 302] {
            let response = Response::builder().status(code).body(None).unwrap();
            assert_eq!(
                interruption(transport_error(Error::Http(Box::new(response)))),
                None
            );
        }
        for code in [429, 502, 503, 504] {
            let response = Response::builder().status(code).body(None).unwrap();
            assert_eq!(
                interruption(transport_error(Error::Http(Box::new(response)))),
                Some(RuntimeExit::Retry)
            );
        }
        let duplicate = Response::builder().status(409).body(None).unwrap();
        assert_eq!(
            interruption(transport_error(Error::Http(Box::new(duplicate)))),
            Some(RuntimeExit::Conflict)
        );
        assert_eq!(
            interruption(transport_error(Error::Io(IoError::from(
                ErrorKind::TimedOut
            )))),
            Some(RuntimeExit::Retry)
        );
        assert_eq!(
            interruption(transport_error(Error::Io(IoError::from(
                ErrorKind::PermissionDenied
            )))),
            None
        );
        assert_eq!(
            interruption(transport_error(Error::Protocol(
                ProtocolError::ResetWithoutClosingHandshake
            ))),
            Some(RuntimeExit::Closed)
        );
        assert_eq!(
            interruption(close_error(Some(CLOSE_REVOKED))),
            Some(RuntimeExit::Revoked)
        );
        assert_eq!(
            interruption(close_error(Some(CLOSE_SHUTDOWN))),
            Some(RuntimeExit::Shutdown)
        );
        assert_eq!(interruption(close_error(Some(1008))), None);
        assert_eq!(interruption(close_error(Some(4003))), None);
        assert_eq!(
            interruption(close_error(Some(1001))),
            Some(RuntimeExit::Closed)
        );
        assert_eq!(
            interruption(close_error(Some(1013))),
            Some(RuntimeExit::Retry)
        );
    }

    #[test]
    #[cfg(windows)]
    fn windows_dns_retry_is_only_wsa_try_again() {
        assert_eq!(
            interruption(transport_error(Error::Io(IoError::from_raw_os_error(
                11002
            )))),
            Some(RuntimeExit::Retry)
        );
        for code in [11001, 11003, 11004] {
            assert_eq!(
                interruption(transport_error(Error::Io(IoError::from_raw_os_error(code)))),
                None
            );
        }
    }

    #[test]
    fn probe_close_ignores_only_control_frames_and_rejects_raw_reset() {
        use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};
        assert!(!probe_close_progress(Some(Ok(Message::Ping(vec![1].into())))).unwrap());
        assert!(!probe_close_progress(Some(Ok(Message::Pong(vec![1].into())))).unwrap());
        assert!(probe_close_progress(Some(Ok(Message::Close(None)))).unwrap());
        assert!(
            probe_close_progress(Some(Ok(Message::Close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: "".into(),
            })))))
            .unwrap()
        );
        assert!(probe_close_progress(None).unwrap());
        assert!(probe_close_progress(Some(Err(Error::ConnectionClosed))).unwrap());
        assert!(probe_close_progress(Some(Err(Error::AlreadyClosed))).unwrap());
        assert!(
            probe_close_progress(Some(Err(Error::Protocol(
                ProtocolError::ResetWithoutClosingHandshake
            ))))
            .is_err()
        );
        assert!(
            probe_close_progress(Some(Err(Error::Io(IoError::from(
                ErrorKind::UnexpectedEof
            )))))
            .is_err()
        );
        assert!(
            probe_close_progress(Some(Ok(Message::Close(Some(CloseFrame {
                code: CloseCode::Policy,
                reason: "".into(),
            })))))
            .is_err()
        );
        assert!(probe_close_progress(Some(Ok(Message::Text("synthetic job".into())))).is_err());
        assert!(probe_close_progress(Some(Ok(Message::Binary(vec![1].into())))).is_err());
    }

    #[test]
    fn owner_managed_sharing_echo_requires_shared_capability_and_single_owner() {
        use tokio_tungstenite::tungstenite::http::{HeaderMap, HeaderValue};
        let owner = Uuid::new_v4();
        let mut headers = HeaderMap::new();
        assert_eq!(negotiated_sharing_owner(&headers, true).unwrap(), None);
        let echo = ai_commander_protocol::shared_space::owner_managed_sharing_echo(owner).unwrap();
        headers.insert(
            OWNER_MANAGED_SHARING_HEADER,
            HeaderValue::from_str(&echo).unwrap(),
        );
        assert!(negotiated_sharing_owner(&headers, false).is_err());
        assert_eq!(
            negotiated_sharing_owner(&headers, true).unwrap(),
            Some(owner)
        );
        headers.append(
            OWNER_MANAGED_SHARING_HEADER,
            HeaderValue::from_str(&echo).unwrap(),
        );
        assert!(negotiated_sharing_owner(&headers, true).is_err());
        headers.remove(OWNER_MANAGED_SHARING_HEADER);
        headers.insert(
            OWNER_MANAGED_SHARING_HEADER,
            HeaderValue::from_static("owner_managed_sharing_v1"),
        );
        assert!(negotiated_sharing_owner(&headers, true).is_err());
    }

    #[test]
    fn backoff_is_bounded_and_resets_only_on_real_ready() {
        let mut d = Duration::from_secs(1);
        let mut observed = Vec::new();
        for _ in 0..9 {
            observed.push(d.as_secs());
            d = next_backoff(d);
        }
        assert_eq!(observed, [1, 2, 4, 8, 16, 30, 30, 30, 30]);
        let start = Instant::now();
        assert_eq!(
            bounded_conflict_wait(
                Duration::from_secs(30),
                Some(start),
                start + Duration::from_secs(29)
            )
            .unwrap(),
            Duration::from_secs(1)
        );
        assert!(
            bounded_conflict_wait(
                Duration::from_secs(1),
                Some(start),
                start + Duration::from_secs(30)
            )
            .is_err()
        );
    }
}
