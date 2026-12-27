//! Native full-account runtime transport. This staged foreground entry point
//! accepts only an explicitly locally consented, owner-paired grant and a
//! real native kernel. No legacy ready/Job fallback or review override.
use crate::{
    agent_platform::{LocalStop, require_unprivileged},
    agent_state::OsUserPairRecord,
    local_policy::os_user::{LegacyScope, OsUserReceiptV3, OsUserSubject},
    tools::OsUserKernel,
    wire::{
        CLOSE_REVOKED, CLOSE_SHUTDOWN, FULL_GRANT_HANDSHAKE_HEADER, FULL_RUNTIME_CAPABILITIES_V1,
        FULL_RUNTIME_HANDSHAKE_MAX_FRAME, FULL_RUNTIME_HANDSHAKE_TIMEOUT_SECS,
        FULL_RUNTIME_HANDSHAKE_VERSION, FULL_RUNTIME_MAX_FRAME, FullRuntimeContract,
        FullRuntimeFrame, FullRuntimeJob, FullRuntimeReply, FullRuntimeStamp,
        FullRuntimeTranscript, FullRuntimeWireError, fail, secret,
    },
};
use anyhow::{Context, Result, ensure};
use futures_util::{SinkExt, StreamExt};
use reqwest::Url;
use serde_json::Value;
use std::{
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

fn actual_subject() -> Result<OsUserSubject> {
    require_unprivileged("full runtime requires an ordinary local account")?;
    #[cfg(target_os = "linux")]
    {
        OsUserSubject::linux_uid(unsafe { libc::geteuid() })
    }
    #[cfg(windows)]
    {
        crate::agent_state::current_os_user_subject()
    }
}

#[cfg(target_os = "linux")]
fn actual_home() -> Result<PathBuf> {
    use std::{
        ffi::{CStr, OsString},
        os::unix::ffi::OsStringExt,
        ptr,
    };
    let uid = unsafe { libc::geteuid() };
    ensure!(
        uid != 0 && unsafe { libc::getegid() } != 0,
        "ordinary OS account required"
    );
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = ptr::null_mut();
    let mut bytes = vec![0u8; 65536];
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut entry,
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            &mut found,
        )
    };
    ensure!(
        status == 0 && !found.is_null() && !entry.pw_dir.is_null(),
        "current account home unavailable"
    );
    let home = PathBuf::from(OsString::from_vec(unsafe {
        CStr::from_ptr(entry.pw_dir).to_bytes().to_vec()
    }));
    canonical_home(&home)
}

#[cfg(windows)]
fn actual_home() -> Result<PathBuf> {
    use std::{
        ffi::OsString,
        os::windows::{
            ffi::OsStringExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::HANDLE,
        Security::TOKEN_QUERY,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    #[link(name = "userenv")]
    unsafe extern "system" {
        fn GetUserProfileDirectoryW(token: HANDLE, path: *mut u16, size: *mut u32) -> i32;
    }
    let mut handle = ptr::null_mut();
    ensure!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } != 0
            && !handle.is_null(),
        "current account profile token unavailable"
    );
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut size = 0u32;
    unsafe {
        GetUserProfileDirectoryW(token.as_raw_handle(), ptr::null_mut(), &mut size);
    }
    ensure!(
        (2..=32768).contains(&size),
        "current account profile path unavailable"
    );
    let mut wide = vec![0u16; size as usize];
    ensure!(
        unsafe { GetUserProfileDirectoryW(token.as_raw_handle(), wide.as_mut_ptr(), &mut size) }
            != 0,
        "current account profile path unavailable"
    );
    let end = wide
        .iter()
        .position(|c| *c == 0)
        .context("invalid current profile path")?;
    ensure!(end > 0, "empty current account profile");
    canonical_home(&PathBuf::from(OsString::from_wide(&wide[..end])))
}

fn canonical_home(path: &Path) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "current account home must be absolute");
    let home = path.canonicalize()?;
    ensure!(
        home.is_dir() && home.parent().is_some(),
        "invalid current account home"
    );
    Ok(home)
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
        let subject = actual_subject()?;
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
        let home = actual_home()?;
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
        let subject = actual_subject()?;
        ensure!(
            subject == self.subject && actual_home()? == self.home,
            "current local account or home changed"
        );
        self.receipt.validate_launch(
            3,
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
        _=signals.wait()=>anyhow::bail!("local stop during runtime handshake"),
        res=timeout_at(deadline, socket.send(Message::Text(text.into())))=>{
            res.context("runtime handshake timed out")?.map_err(|_| anyhow::anyhow!("runtime handshake send failed"))?;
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
        _=signals.wait()=>anyhow::bail!("local stop during runtime handshake"),
        res=timeout_at(deadline,socket.next())=>res.context("runtime handshake timed out")?,
    };
    let Some(Ok(Message::Text(text))) = frame else {
        anyhow::bail!("runtime handshake refused");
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
        _=signals.wait()=>anyhow::bail!("local stop during runtime reply"),
        res=timeout(CONNECT_TIMEOUT,socket.send(Message::Text(text.into())))=>{
            res.context("runtime reply timed out")?.map_err(|_| anyhow::anyhow!("runtime reply send failed"))?;
        }
    }
    Ok(())
}

// Staged foreground run: one session only. Loss/revocation/stop does not
// retry or downgrade. The native installed-object guard remains held by
// the binary through this function; local_recheck verifies it before every
// new admitted job. The real typed kernel is constructed before Ready.
pub async fn run_once(
    base: Url,
    local: ValidatedOsUserLaunch,
    paired: &OsUserPairRecord,
    mut local_recheck: impl FnMut() -> Result<()>,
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
    // Overall WebSocket allocation bound matches legacy tools. During
    // negotiation every text message has the stricter 8KiB logical bound.
    let config = WebSocketConfig::default()
        .max_message_size(Some(FULL_RUNTIME_MAX_FRAME))
        .max_frame_size(Some(FULL_RUNTIME_MAX_FRAME));
    let connector = crate::tls_client::websocket_connector()?;
    let mut signals = LocalStop::new()?;
    let connected = tokio::select! {
        biased;
        _=signals.wait()=>return Ok(()),
        result=timeout(CONNECT_TIMEOUT,connect_async_tls_with_config(request,Some(config),false,connector))=>result,
    };
    let (mut socket, _) = connected
        .context("full runtime connection timed out")?
        .map_err(|_| anyhow::anyhow!("full runtime connection refused"))?;
    let deadline = Instant::now() + Duration::from_secs(FULL_RUNTIME_HANDSHAKE_TIMEOUT_SECS);
    let device_id = paired.device_id();
    let access_grant = paired.access_grant().clone();
    let client_nonce = secret();
    let execution_contract = FullRuntimeContract::OsUserNativeV1;
    let hello = FullRuntimeFrame::Hello {
        device_id,
        access_grant: access_grant.clone(),
        client_nonce: client_nonce.clone(),
        execution_contract,
    };
    let mut transcript = FullRuntimeTranscript::begin(&hello).map_err(wire_error)?;
    send_phase(&mut socket, &mut signals, deadline, &hello).await?;
    let challenge = recv_phase(&mut socket, &mut signals, deadline).await?;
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
    let kernel = OsUserKernel::initialize(&local, &binding)?;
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
        send_phase(&mut socket,&mut signals,deadline,&ready).await?;
        let activated=recv_phase(&mut socket,&mut signals,deadline).await?;
        transcript.observe(&activated).map_err(wire_error)?;
        let confirm=FullRuntimeFrame::ConfirmActive {device_id,access_grant,client_nonce,execution_contract,server_nonce,session_generation};
        transcript.observe(&confirm).map_err(wire_error)?;
        send_phase(&mut socket,&mut signals,deadline,&confirm).await?;
        let ack=recv_phase(&mut socket,&mut signals,deadline).await?;
        transcript.observe(&ack).map_err(wire_error)?;
        let stamp=transcript.completed_stamp().context("runtime final acknowledgement missing")?;
        ensure!(stamp==binding.stamp,"runtime final binding changed");
        local.validate_current()?;
        local_recheck()?;
        println!("Verified native OS-user runtime ready (foreground session).");
        loop {
            let next=tokio::select! {
                biased;
                _=signals.wait()=>break,
                result=timeout(HEARTBEAT_TIMEOUT,socket.next())=>result.context("runtime heartbeat timed out")?,
            };
            match next {
                None=>break,
                Some(Ok(Message::Close(frame)))=>{
                    let code=frame.map(|f|u16::from(f.code));
                    ensure!(matches!(code,None|Some(1000|1001|CLOSE_REVOKED|CLOSE_SHUTDOWN)),
                        "runtime connection closed by policy");
                    break;
                }
                Some(Ok(Message::Ping(p)))=>{
                    timeout(CONNECT_TIMEOUT,socket.send(Message::Pong(p))).await
                        .context("runtime heartbeat reply timed out")?
                        .map_err(|_|anyhow::anyhow!("runtime heartbeat reply failed"))?;
                }
                Some(Ok(Message::Pong(_)))=>{}
                Some(Ok(Message::Text(text)))=>{
                    ensure!(text.len()<=FULL_RUNTIME_MAX_FRAME,"runtime job exceeds size bound");
                    let job: FullRuntimeJob=serde_json::from_str(&text)
                        .map_err(|_|anyhow::anyhow!("invalid full runtime job"))?;
                    local.validate_current()?;
                    local_recheck()?;
                    match transcript.check_job(&job) {
                        Ok(())=>{}
                        Err(FullRuntimeWireError::DuplicateJob)=>{
                            reply(&mut socket,&mut signals,&stamp,job.id,fail("duplicate job ID; not executed again")).await?;
                            continue;
                        }
                        Err(error)=>return Err(wire_error(error)),
                    }
                    let verified=VerifiedFullJob{stamp:stamp.clone(),job};
                    let result=kernel.invoke(&verified);
                    reply(&mut socket,&mut signals,&stamp,verified.id(),result).await?;
                }
                _=>anyhow::bail!("runtime connection or frame failed"),
            }
        }
        Ok(())
    }.await;
    transcript.abort();
    let cleaned = kernel.disconnect();
    // Do not reconnect or resubmit an uncertain operation.
    outcome.and(cleaned)
}
