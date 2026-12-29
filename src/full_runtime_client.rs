//! Native full-account runtime transport. This staged foreground entry point
//! accepts only an explicitly locally consented, owner-paired grant and a
//! real native kernel. No legacy ready/Job fallback or review override.
#[path = "web_update.rs"]
mod web_update;
use crate::{
    agent_platform::LocalStop,
    agent_state::OsUserPairRecord,
    local_policy::os_user::{LegacyScope, OsUserReceiptV3, OsUserSubject},
    os_user_identity::{actual_home, actual_subject},
    tools::OsUserKernel,
    wire::{
        CLOSE_REVOKED, CLOSE_SHUTDOWN, FULL_GRANT_HANDSHAKE_HEADER, FULL_RUNTIME_CAPABILITIES_V1,
        FULL_RUNTIME_HANDSHAKE_MAX_FRAME, FULL_RUNTIME_HANDSHAKE_TIMEOUT_SECS,
        FULL_RUNTIME_HANDSHAKE_VERSION, FULL_RUNTIME_MAX_FRAME, FullRuntimeContract,
        FullRuntimeFrame, FullRuntimeJob, FullRuntimeReply, FullRuntimeStamp,
        FullRuntimeTranscript, FullRuntimeWireError, OWNER_SHARING_RUNTIME_VERSION,
        OwnerSharingPolicy, OwnerSharingPolicyFrame, WORKSPACE_MAX_PROJECTIONS,
        WORKSPACE_MAX_SCOPED_CORES, WORKSPACE_RUNTIME_HEADER, WorkspaceActorKey,
        WorkspaceAuthority, WorkspaceConsent, WorkspaceConsentFrame, WorkspaceInvalidationFrame,
        WorkspaceJob, WorkspaceReply, fail, secret,
    },
    workspace_consent,
};
use ai_commander_protocol::official_update::{
    UPDATE_HEADER, UPDATE_VERSION, UpdateFrame, parse_update_frame,
};
use anyhow::{Context, Result, ensure};
use futures_util::{SinkExt, StreamExt};
use reqwest::Url;
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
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

const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(25);
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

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
    Probe,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RuntimeExit {
    LocalStop,
    Revoked,
    Shutdown,
    UpdateStaged,
    Closed,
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

// Capability negotiation is separate from authority: all new non-probe
// runtimes advertise support, even when no valid local workspace receipt
// exists. The old relay may omit the echo; that leaves personal v1 unchanged.
fn current_owner_policy(
    local: &ValidatedOsUserLaunch,
    paired: &OsUserPairRecord,
) -> Option<OwnerSharingPolicy> {
    workspace_consent::load(
        local.protected_paths().first()?,
        paired,
        local.receipt(),
        workspace_consent::unix_now().ok()?,
    )
    .ok()
    .flatten()
}

async fn workspace_negotiate(
    socket: &mut Socket,
    signals: &mut LocalStop,
    stamp: &FullRuntimeStamp,
    local: &ValidatedOsUserLaunch,
    paired: &OsUserPairRecord,
) -> Result<Option<OwnerSharingPolicy>> {
    let proposed = current_owner_policy(local, paired);
    let frame = match &proposed {
        Some(policy) => OwnerSharingPolicyFrame::offer(stamp, policy.clone()),
        None => OwnerSharingPolicyFrame::no_policy(stamp),
    };
    let text = serde_json::to_string(&frame)?;
    ensure!(
        text.len() <= FULL_RUNTIME_HANDSHAKE_MAX_FRAME,
        "workspace handshake frame too large"
    );
    let deadline = Instant::now() + Duration::from_secs(FULL_RUNTIME_HANDSHAKE_TIMEOUT_SECS);
    tokio::select! {
        biased;
        _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
        res=timeout_at(deadline,socket.send(Message::Text(text.into())))=>{
            res.map_err(|_|interrupted(RuntimeExit::Retry))?.map_err(transport_error)?;
        }
    }
    let incoming = tokio::select! {
        biased;
        _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
        res=timeout_at(deadline,socket.next())=>res.map_err(|_|interrupted(RuntimeExit::Retry))?,
    };
    let text = match incoming {
        Some(Ok(Message::Text(text))) => text,
        Some(Ok(Message::Close(c))) => return Err(close_error(c.map(|f| u16::from(f.code)))),
        Some(Err(e)) => return Err(transport_error(e)),
        None => return Err(interrupted(RuntimeExit::Closed)),
        _ => anyhow::bail!("invalid workspace negotiation reply"),
    };
    ensure!(
        text.len() <= FULL_RUNTIME_HANDSHAKE_MAX_FRAME,
        "workspace acknowledgment too large"
    );
    let ack: OwnerSharingPolicyFrame = serde_json::from_str(&text)
        .map_err(|_| anyhow::anyhow!("invalid workspace acknowledgment"))?;
    let now = workspace_consent::unix_now()?;
    match proposed {
        None => {
            ensure!(
                ack.matches_no_policy_ack(stamp),
                "workspace capability binding refused"
            );
            Ok(None)
        }
        Some(consent) => {
            ensure!(
                ack.matches_ack(stamp, &consent, now),
                "workspace consent acknowledgment mismatch"
            );
            if current_owner_policy(local, paired).as_ref() != Some(&consent) {
                return Err(interrupted(RuntimeExit::Retry));
            }
            if matches!(ack, OwnerSharingPolicyFrame::Ack { accepted: true, .. }) {
                Ok(Some(consent))
            } else {
                // A denied/moved/revoked workspace does not alter the
                // previously authenticated personal device grant.
                Ok(None)
            }
        }
    }
}

async fn send_workspace_control<T: serde::Serialize>(
    socket: &mut Socket,
    signals: &mut LocalStop,
    frame: &T,
) -> Result<()> {
    let text = serde_json::to_string(frame)?;
    ensure!(
        text.len() <= FULL_RUNTIME_HANDSHAKE_MAX_FRAME,
        "workspace control frame exceeds bound"
    );
    tokio::select! {
        biased;
        _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
        res=timeout(CONNECT_TIMEOUT,socket.send(Message::Text(text.into())))=>{
            res.map_err(|_|interrupted(RuntimeExit::Retry))?.map_err(transport_error)?;
        }
    }
    Ok(())
}
type ProjectionIdentity = (Uuid, Uuid, Uuid, u64);
fn projection_identity(c: &WorkspaceConsent) -> ProjectionIdentity {
    (
        c.workspace_id,
        c.device_epoch,
        c.consent_id,
        c.consent_epoch,
    )
}
fn key_projection(k: &WorkspaceActorKey) -> ProjectionIdentity {
    (
        k.workspace_id,
        k.device_epoch,
        k.consent_id,
        k.consent_epoch,
    )
}
fn key_matches_projection(k: &WorkspaceActorKey, c: &WorkspaceConsent) -> bool {
    key_projection(k) == projection_identity(c)
        && k.physical_owner_account_id == c.physical_owner_account_id
        && k.relay_origin == c.relay_origin
        && k.permission_mask & !c.permission_mask == 0
}
fn same_actor_epoch(a: &WorkspaceActorKey, b: &WorkspaceActorKey) -> bool {
    key_projection(a) == key_projection(b)
        && a.physical_owner_account_id == b.physical_owner_account_id
        && a.relay_origin == b.relay_origin
        && a.actor_account_id == b.actor_account_id
        && a.oauth_client_id == b.oauth_client_id
        && a.oauth_family_id == b.oauth_family_id
        && a.membership_epoch == b.membership_epoch
        && a.grant_epoch == b.grant_epoch
}
fn disconnect_projection(
    kernels: &mut HashMap<WorkspaceActorKey, OsUserKernel>,
    identity: ProjectionIdentity,
) -> Result<()> {
    let keys = kernels
        .keys()
        .filter(|k| key_projection(k) == identity)
        .cloned()
        .collect::<Vec<_>>();
    for key in keys {
        // Keep failed cleanup owned by outer close/Drop, never report success.
        kernels
            .get(&key)
            .context("workspace kernel missing")?
            .disconnect()?;
        kernels.remove(&key);
    }
    Ok(())
}

async fn workspace_reply(
    socket: &mut Socket,
    signals: &mut LocalStop,
    stamp: &FullRuntimeStamp,
    id: Uuid,
    authority: WorkspaceAuthority,
    result: Value,
) -> Result<()> {
    let frame = WorkspaceReply::new(
        FullRuntimeReply {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            id,
            result,
        },
        authority,
    );
    let text = serde_json::to_string(&frame)?;
    ensure!(
        text.len() <= FULL_RUNTIME_MAX_FRAME,
        "workspace reply exceeds size bound"
    );
    tokio::select! {
        biased;
        _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
        res=timeout(CONNECT_TIMEOUT,socket.send(Message::Text(text.into())))=>{
            res.map_err(|_|interrupted(RuntimeExit::Retry))?.map_err(transport_error)?;
        }
    }
    Ok(())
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
async fn run_session(
    base: &Url,
    local: &ValidatedOsUserLaunch,
    paired: &OsUserPairRecord,
    local_recheck: &mut impl FnMut() -> Result<()>,
    signals: &mut LocalStop,
    mode: RuntimeMode,
    reached_ready: &mut bool,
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
    if mode != RuntimeMode::Probe {
        request.headers_mut().insert(
            WORKSPACE_RUNTIME_HEADER,
            HeaderValue::from_static(OWNER_SHARING_RUNTIME_VERSION),
        );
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
    }
    // Overall WebSocket allocation bound matches legacy tools. During
    // negotiation every text message has the stricter 8KiB logical bound.
    let config = WebSocketConfig::default()
        .max_message_size(Some(FULL_RUNTIME_MAX_FRAME))
        .max_frame_size(Some(FULL_RUNTIME_MAX_FRAME));
    let connector = crate::tls_client::websocket_connector()?;
    let connected = tokio::select! {
        biased;
        _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
        result=timeout(CONNECT_TIMEOUT,connect_async_tls_with_config(request,Some(config),false,connector))=>result,
    };
    let (mut socket, response) = connected
        .map_err(|_| interrupted(RuntimeExit::Retry))?
        .map_err(transport_error)?;
    let mut values = response.headers().get_all(WORKSPACE_RUNTIME_HEADER).iter();
    let workspace_negotiated = match values.next() {
        None => false,
        Some(value) => {
            ensure!(
                mode != RuntimeMode::Probe
                    && value.as_bytes() == OWNER_SHARING_RUNTIME_VERSION.as_bytes()
                    && values.next().is_none(),
                "invalid workspace runtime capability echo"
            );
            true
        }
    };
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
    let kernel = OsUserKernel::initialize(local, &binding)?;
    // A scoped core owns only its own process/search handles and history.
    // Never allow a shared actor to dispatch into the personal kernel.
    let mut workspace_kernels: HashMap<WorkspaceActorKey, OsUserKernel> = HashMap::new();
    let mut sharing_session_job_ids = HashSet::new();
    let mut projections: HashMap<Uuid, WorkspaceConsent> = HashMap::new();
    let mut withdrawn_projections: HashMap<ProjectionIdentity, WorkspaceConsent> = HashMap::new();
    let mut withdrawn_actors: HashSet<WorkspaceActorKey> = HashSet::new();
    // After construction every exit (including malformed/mismatched frames)
    // performs the exact owned process/search cleanup.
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
        let workspace=if workspace_negotiated {
            let active=workspace_negotiate(&mut socket,signals,&stamp,local,paired).await?;
            local.validate_current()?;
            local_recheck()?;
            active
        } else {None};
        *reached_ready = true;
        if mode == RuntimeMode::Probe {
            return probe_ready(&mut socket, signals, &stamp).await;
        }
        println!("Verified native OS-user runtime ready (foreground session).");
        loop {
            let next=tokio::select! {
                biased;
                _=signals.wait()=>return Err(interrupted(RuntimeExit::LocalStop)),
                result=timeout(HEARTBEAT_TIMEOUT,socket.next())=>result.map_err(|_| interrupted(RuntimeExit::Retry))?,
            };
            if let Some(active)=workspace.as_ref() {
                if current_owner_policy(local,paired).as_ref()!=Some(active) {
                    // Local policy changes invalidate the policy-first evidence
                    // before any next job; reconnect with unchanged personal pair.
                    return Err(interrupted(RuntimeExit::Retry));
                }
                let now=workspace_consent::unix_now()?;
                let expired=projections.values().filter(|c|!active.accepts(c,now)).cloned().collect::<Vec<_>>();
                for c in expired {
                    disconnect_projection(&mut workspace_kernels,projection_identity(&c))?;
                    projections.remove(&c.workspace_id);
                    withdrawn_projections.insert(projection_identity(&c),c);
                }
            }
            if withdrawn_projections.len()>=65536 || withdrawn_actors.len()>=65536 {
                return Err(interrupted(RuntimeExit::Retry));
            }
            match next {
                None=>return Err(interrupted(RuntimeExit::Closed)),
                Some(Ok(Message::Close(frame)))=>return Err(close_error(frame.map(|f|u16::from(f.code)))),
                Some(Err(error))=>return Err(transport_error(error)),
                Some(Ok(Message::Ping(p)))=>{
                    timeout(CONNECT_TIMEOUT,socket.send(Message::Pong(p))).await
                        .map_err(|_| interrupted(RuntimeExit::Retry))?
                        .map_err(transport_error)?;
                }
                Some(Ok(Message::Pong(_)))=>{}
                Some(Ok(Message::Text(text)))=>{
                    ensure!(text.len()<=FULL_RUNTIME_MAX_FRAME,"runtime job exceeds size bound");
                    if let Some(channel) = updates.as_mut() {
                        if let Ok(frame) = parse_update_frame(text.as_bytes()) {
                            local_recheck()?;
                            match &frame {
                                UpdateFrame::Prepare { intent } => {
                                    ensure!(!channel.pending(), "unexpected second update request");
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
                                UpdateFrame::Commit { .. } => {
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
                        ensure!(!channel.pending(), "expected update commit");
                    }
                    if let Ok(frame)=serde_json::from_str::<WorkspaceConsentFrame>(&text) {
                        local.validate_current()?;local_recheck()?;
                        ensure!(workspace_negotiated && text.len()<=FULL_RUNTIME_HANDSHAKE_MAX_FRAME,"workspace proposal without negotiated authority");
                        let WorkspaceConsentFrame::Offer{device_id,access_grant,session_generation,consent}=frame else {
                            anyhow::bail!("unexpected workspace proposal direction");
                        };
                        ensure!(device_id==stamp.device_id() && &access_grant==stamp.access_grant() && session_generation==stamp.session_generation(),"workspace proposal stamp refused");
                        let now=workspace_consent::unix_now()?;
                        let identity=projection_identity(&consent);
                        let allowed=workspace.as_ref().is_some_and(|policy|current_owner_policy(local,paired).as_ref()==Some(policy) && policy.accepts(&consent,now))
                            && !withdrawn_projections.contains_key(&identity)
                            && (projections.get(&consent.workspace_id)==Some(&consent) || (!projections.contains_key(&consent.workspace_id) && projections.len()<WORKSPACE_MAX_PROJECTIONS));
                        if allowed {projections.insert(consent.workspace_id,consent.clone());}
                        send_workspace_control(&mut socket,signals,&WorkspaceConsentFrame::ack(&stamp,consent,allowed)).await?;
                        continue;
                    }
                    if let Ok(frame)=serde_json::from_str::<WorkspaceInvalidationFrame>(&text) {
                        local.validate_current()?;local_recheck()?;
                        ensure!(workspace_negotiated && text.len()<=FULL_RUNTIME_HANDSHAKE_MAX_FRAME && frame.matches_stamp(&stamp),"workspace withdrawal stamp refused");
                        match frame {
                            WorkspaceInvalidationFrame::ProjectionWithdraw{withdrawal_id,consent,..}=>{
                                let identity=projection_identity(&consent);
                                if let Some(current)=projections.get(&consent.workspace_id) {
                                    if current==&consent {
                                        disconnect_projection(&mut workspace_kernels,identity)?;
                                        projections.remove(&consent.workspace_id);
                                        withdrawn_projections.insert(identity,consent.clone());
                                    } else {
                                        ensure!(withdrawn_projections.get(&identity)==Some(&consent),"workspace withdrawal not exact current projection");
                                    }
                                } else {ensure!(withdrawn_projections.get(&identity)==Some(&consent),"unknown workspace projection withdrawal");}
                                send_workspace_control(&mut socket,signals,&WorkspaceInvalidationFrame::projection_withdraw_ack(&stamp,withdrawal_id,consent)).await?;
                            }
                            WorkspaceInvalidationFrame::ActorWithdraw{withdrawal_id,actor_key,..}=>{
                                ensure!(projections.get(&actor_key.workspace_id).is_some_and(|c|key_matches_projection(&actor_key,c)) || withdrawn_projections.get(&key_projection(&actor_key)).is_some_and(|c|key_matches_projection(&actor_key,c)),"workspace actor withdrawal not exact projection");
                                ensure!(!workspace_kernels.keys().any(|key|same_actor_epoch(key,&actor_key) && key!=&actor_key),"workspace actor withdrawal key not exact active actor");
                                if let Some(scoped)=workspace_kernels.get(&actor_key) {scoped.disconnect()?;}
                                workspace_kernels.remove(&actor_key);
                                withdrawn_actors.insert(actor_key.clone());
                                send_workspace_control(&mut socket,signals,&WorkspaceInvalidationFrame::actor_withdraw_ack(&stamp,withdrawal_id,actor_key)).await?;
                            }
                            _=>anyhow::bail!("workspace unexpected withdrawal acknowledgment"),
                        }
                        continue;
                    }
                    if let Ok(shared)=serde_json::from_str::<WorkspaceJob>(&text) {
                        local.validate_current()?;
                        local_recheck()?;
                        let policy=workspace.as_ref().context("workspace runtime not locally authorized")?;
                        if current_owner_policy(local,paired).as_ref()!=Some(policy) {
                            return Err(interrupted(RuntimeExit::Retry));
                        }
                        let id=shared.job.id;
                        match transcript.check_job(&shared.job) {
                            Ok(())=>{}
                            Err(FullRuntimeWireError::DuplicateJob)=>{
                                workspace_reply(&mut socket,signals,&stamp,id,shared.authority,
                                    fail("duplicate workspace job ID; not executed again")).await?;
                                continue;
                            }
                            Err(error)=>return Err(wire_error(error)),
                        }
                        if sharing_session_job_ids.contains(&id) {
                            workspace_reply(&mut socket,signals,&stamp,id,shared.authority,
                                fail("duplicate workspace job ID; not executed again")).await?;
                            continue;
                        }
                        if sharing_session_job_ids.len()>=65536 {
                            return Err(interrupted(RuntimeExit::Retry));
                        }
                        sharing_session_job_ids.insert(id);
                        let now=workspace_consent::unix_now()?;
                        let active=projections.get(&shared.authority.workspace_id);
                        if !active.is_some_and(|c|policy.accepts(c,now) && shared.valid_for(&stamp,c,now)) {
                            workspace_reply(&mut socket,signals,&stamp,id,shared.authority,
                                fail("workspace authority or native permission refused")).await?;
                            continue;
                        }
                        let key=shared.authority.actor_key();
                        if withdrawn_actors.iter().any(|old|same_actor_epoch(old,&key))
                            || withdrawn_projections.contains_key(&key_projection(&key)) {
                            workspace_reply(&mut socket,signals,&stamp,id,shared.authority,fail("workspace authority withdrawn")).await?;
                            continue;
                        }
                        if workspace_kernels.keys().any(|old| old.workspace_id==key.workspace_id && old.actor_account_id==key.actor_account_id
                            && old.oauth_family_id==key.oauth_family_id && old.oauth_client_id==key.oauth_client_id
                            && old!=&key) {
                            return Err(interrupted(RuntimeExit::Retry));
                        }
                        if !workspace_kernels.contains_key(&key) {
                            if workspace_kernels.len()>=WORKSPACE_MAX_SCOPED_CORES {
                                workspace_reply(&mut socket,signals,&stamp,id,shared.authority,
                                    fail("workspace native session limit reached")).await?;
                                continue;
                            }
                            let new=OsUserKernel::initialize(local,&binding)?;
                            workspace_kernels.insert(key.clone(),new);
                        }
                        let verified=VerifiedFullJob{stamp:stamp.clone(),job:shared.job};
                        let result=workspace_kernels.get(&key).context("workspace kernel missing")?
                            .invoke_workspace(&verified);
                        local.validate_current()?;
                        local_recheck()?;
                        if current_owner_policy(local,paired).as_ref()!=Some(policy)
                            || shared.authority.expires_at<=workspace_consent::unix_now()? {
                            return Err(interrupted(RuntimeExit::Retry));
                        }
                        workspace_reply(&mut socket,signals,&stamp,id,shared.authority,result).await?;
                        continue;
                    }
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
                    // A negotiated active standing policy shares one bounded
                    // replay domain across personal and enterprise envelopes.
                    // Legacy/no-policy sessions keep the original transcript.
                    if workspace.is_some() {
                        if sharing_session_job_ids.contains(&job.id) {
                            reply(&mut socket,signals,&stamp,job.id,fail("duplicate runtime job ID; not executed again")).await?;
                            continue;
                        }
                        if sharing_session_job_ids.len()>=65536 {return Err(interrupted(RuntimeExit::Retry));}
                        sharing_session_job_ids.insert(job.id);
                    }
                    let verified=VerifiedFullJob{stamp:stamp.clone(),job};
                    let result=kernel.invoke(&verified);
                    reply(&mut socket,signals,&stamp,verified.id(),result).await?;
                }
                _=>anyhow::bail!("runtime connection or frame failed"),
            }
        }
    }.await;
    transcript.abort();
    // A failed cleanup is terminal even if the network failure was
    // otherwise transient. Never reconnect with uncertain owned children.
    let personal_cleanup = kernel.disconnect();
    let mut scoped_cleanup_failed = false;
    for (_, scoped) in workspace_kernels {
        if scoped.disconnect().is_err() {
            scoped_cleanup_failed = true;
        }
    }
    personal_cleanup.context("native runtime owned cleanup failed")?;
    ensure!(
        !scoped_cleanup_failed,
        "workspace native runtime owned cleanup failed"
    );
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
    let (mut signals, mode) = if mode == RuntimeMode::ResumeStdin {
        (LocalStop::stdin_pipe()?, RuntimeMode::Resume)
    } else {
        (LocalStop::new()?, mode)
    };
    #[cfg(not(windows))]
    let mut signals = LocalStop::new()?;
    let mut delay = Duration::from_secs(1);
    let mut conflicts_since: Option<Instant> = None;
    loop {
        let mut reached_ready = false;
        let outcome = run_session(
            &base,
            &local,
            paired,
            &mut local_recheck,
            &mut signals,
            mode,
            &mut reached_ready,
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
                    RuntimeExit::Closed if mode == RuntimeMode::Once && reached_ready => {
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
