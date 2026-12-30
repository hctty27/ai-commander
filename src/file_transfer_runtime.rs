//! Connection-scoped file transfer state. Only the authenticated personal
//! runtime dispatcher may create this, with the actual local launch receipt.
//! There is never a durable network capability or a new local MCP tool.
use crate::{
    file_transfer_direct::{self, DirectTask},
    file_transfer_kernel::{TransferKernel, TransferMetadata, TransferProgress},
    full_runtime_client::ValidatedOsUserLaunch,
    wire::{
        DirectStatus, FILE_TRANSFER_TTL_SECS, FileTransferBinaryChunk, FileTransferBinaryKind,
        FileTransferContext, FileTransferErrorCode as Code, FileTransferOperation as Op,
        FileTransferRequest, FileTransferResponse, FileTransferResult as Reply, FileTransferRole,
        FileTransferState, file_transfer_sequence,
    },
};
use ai_commander_protocol::shared_file_transfer::{
    SharedTransferBinaryChunk, SharedTransferBinding,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;
const MAX_REQUEST_IDS: usize = 65536;
const MAX_RETIRED_TRANSFERS: usize = 256;
pub(crate) enum TransferInput {
    Control(FileTransferRequest),
    Binary(Message),
    SharedBinary(Message),
}
impl TransferInput {
    pub(crate) fn context(&self, extended: bool) -> Result<FileTransferContext> {
        match self {
            Self::Control(r) => Ok(r.context.clone()),
            Self::Binary(Message::Binary(raw)) => {
                let chunk = FileTransferBinaryChunk::decode_with_capacity(raw, extended)
                    .map_err(anyhow::Error::msg)?;
                ensure!(
                    chunk.kind == FileTransferBinaryKind::WriteChunk,
                    "unexpected transfer binary direction"
                );
                Ok(chunk.context)
            }
            Self::SharedBinary(Message::Binary(raw)) => {
                ensure!(extended, "shared binary requires transfer v2");
                let shared = SharedTransferBinaryChunk::decode(raw).map_err(anyhow::Error::msg)?;
                ensure!(
                    shared.chunk.kind == FileTransferBinaryKind::WriteChunk,
                    "unexpected delegated binary direction"
                );
                Ok(shared.chunk.context)
            }
            _ => anyhow::bail!("unexpected transfer input"),
        }
    }
    fn operation(&self) -> Option<&Op> {
        if let Self::Control(r) = self {
            Some(&r.operation)
        } else {
            None
        }
    }
}
pub(crate) enum TransferPacket {
    Json(FileTransferResponse),
    Binary(Vec<u8>),
}
impl TransferPacket {
    pub(crate) fn error(context: FileTransferContext, code: Code) -> Self {
        Self::Json(FileTransferResponse::new(context, Reply::Error { code }))
    }
    pub(crate) fn committed(&self) -> bool {
        matches!(self,Self::Json(r) if matches!(r.result,Reply::Finished{committed:true,..}))
    }
    pub(crate) fn message(self) -> Result<Message> {
        match self {
            Self::Json(r) => Ok(Message::Text(serde_json::to_string(&r)?.into())),
            Self::Binary(b) => Ok(Message::Binary(b.into())),
        }
    }
}
struct Active {
    id: Uuid,
    shared: Option<SharedTransferBinding>,
    kernel: Arc<Mutex<TransferKernel>>,
    flag: Arc<AtomicBool>,
    progress: Arc<TransferProgress>,
    role: FileTransferRole,
    started: Instant,
    direct: Option<DirectTask>,
    direct_attempted: bool,
    public_direct_attempted: bool,
}
impl Active {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, TransferKernel>> {
        self.kernel
            .lock()
            .map_err(|_| anyhow::anyhow!("transfer kernel unavailable"))
    }
    fn metadata(&self) -> Result<TransferMetadata> {
        self.lock()?.status().context("transfer not opened")
    }
    fn state(&self) -> Result<FileTransferState> {
        let k = self.lock()?;
        Ok(if k.is_finished() {
            FileTransferState::Finished
        } else if k.is_cancelled() {
            FileTransferState::Cancelled
        } else {
            FileTransferState::Active
        })
    }
    fn status(&self) -> Result<Reply> {
        let m = self.metadata()?;
        Ok(Reply::Status {
            role: self.role,
            size: m.size,
            sha256: m.sha256,
            offset: m.offset,
            state: self.state()?,
        })
    }
    fn stop_direct(&mut self) -> Result<DirectStatus> {
        if let Some(mut d) = self.direct.take() {
            d.cancel()?;
            Ok(d.status())
        } else {
            Ok(DirectStatus::Cancelled)
        }
    }
    fn stop(&mut self) -> Result<()> {
        self.flag.store(true, Ordering::Release);
        self.stop_direct()?;
        self.lock()?.cancel()?;
        Ok(())
    }
    fn ensure_idle(&self) -> Result<()> {
        ensure!(
            self.direct.is_none(),
            "direct transfer still attached; abort before relay"
        );
        Ok(())
    }
}
struct Retired {
    shared: Option<SharedTransferBinding>,
    status: Option<Reply>,
}

pub(crate) struct TransferRuntime {
    local: ValidatedOsUserLaunch,
    local_ip: Option<IpAddr>,
    direct_allowed: bool,
    public_direct_allowed: bool,
    extended: bool,
    active: Option<Active>,
    retired: HashMap<Uuid, Retired>,
    requests: HashSet<Uuid>,
    last_request: u64,
    last_transfer: u64,
    retired_order: VecDeque<Uuid>,
}
impl TransferRuntime {
    pub(crate) fn new(
        local: &ValidatedOsUserLaunch,
        local_ip: Option<IpAddr>,
        direct_allowed: bool,
        public_direct_allowed: bool,
        extended: bool,
    ) -> Self {
        Self {
            local: local.clone(),
            local_ip,
            direct_allowed,
            public_direct_allowed,
            extended,
            active: None,
            retired: HashMap::new(),
            requests: HashSet::new(),
            last_request: 0,
            last_transfer: 0,
            retired_order: VecDeque::new(),
        }
    }
    /// Update admission is conservative even if a worker/lock has not
    /// confirmed cleanup. A failed unopened request holds no file stage.
    pub(crate) fn busy_for_update(&self) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        if active.direct.is_some() {
            return true;
        }
        match active.kernel.try_lock() {
            Ok(kernel) => {
                !kernel.is_finished() && !kernel.is_cancelled() && kernel.status().is_some()
            }
            Err(_) => true,
        }
    }
    pub(crate) fn has_active(&self) -> bool {
        self.active.as_ref().is_some_and(|a| {
            a.state().ok() == Some(FileTransferState::Active) && a.metadata().is_ok()
        })
    }
    pub(crate) fn flag(&self) -> Option<Arc<AtomicBool>> {
        self.active.as_ref().map(|a| Arc::clone(&a.flag))
    }
    pub(crate) fn extended(&self) -> bool {
        self.extended
    }
    pub(crate) fn progress(&self) -> Option<Arc<TransferProgress>> {
        self.active.as_ref().map(|a| Arc::clone(&a.progress))
    }
    pub(crate) fn active_id(&self) -> Option<Uuid> {
        self.active.as_ref().map(|a| a.id)
    }
    pub(crate) fn active_shared_binding(&self) -> Option<&SharedTransferBinding> {
        self.active.as_ref()?.shared.as_ref()
    }
    pub(crate) fn binding_for_binary(&self, raw: &[u8]) -> Result<SharedTransferBinding> {
        let chunk = SharedTransferBinaryChunk::decode(raw).map_err(anyhow::Error::msg)?;
        let binding = self
            .active_shared_binding()
            .context("no delegated transfer stage")?;
        ensure!(
            chunk.matches(binding) && chunk.chunk.kind == FileTransferBinaryKind::WriteChunk,
            "delegated transfer binary identity changed"
        );
        Ok(binding.clone())
    }
    /// Shared receipt/member loss stops only its exact active stage, never
    /// an ordinary owner transfer or an unrelated shared binding.
    pub(crate) fn cancel_shared_if(
        &mut self,
        denied: impl FnOnce(&SharedTransferBinding) -> bool,
    ) -> Result<()> {
        if let Some(active) = self.active.as_mut() {
            if active.shared.as_ref().is_some_and(denied)
                && active.state()? == FileTransferState::Active
            {
                active.stop()?;
            }
        }
        Ok(())
    }
    pub(crate) fn expire(&mut self) -> Result<()> {
        if let Some(a) = self.active.as_mut() {
            if (if self.extended {
                a.progress.expired()
            } else {
                a.started.elapsed() >= Duration::from_secs(FILE_TRANSFER_TTL_SECS)
            }) && a.state()? == FileTransferState::Active
            {
                a.stop()?;
            }
        }
        Ok(())
    }
    pub(crate) fn shutdown(&mut self) -> Result<()> {
        if let Some(a) = self.active.as_mut() {
            a.stop()?;
        }
        Ok(())
    }
    /// Bind each request ID for the entire authenticated generation. A fresh
    /// open can never replace an active transfer or resurrect a retired ID.
    pub(crate) fn prepare(
        &mut self,
        input: &TransferInput,
        ctx: &FileTransferContext,
        shared: Option<&SharedTransferBinding>,
    ) -> std::result::Result<(), Code> {
        let opening = input
            .operation()
            .is_some_and(|op| matches!(op, Op::OpenRead { .. } | Op::OpenWrite { .. }));
        if let Some(binding) = shared {
            if !self.extended
                || !binding.matches_context(ctx)
                || input
                    .operation()
                    .is_some_and(|op| !binding.matches_operation(op))
            {
                return Err(Code::PermissionDenied);
            }
            match input {
                TransferInput::SharedBinary(Message::Binary(raw)) => {
                    let chunk =
                        SharedTransferBinaryChunk::decode(raw).map_err(|_| Code::InvalidRequest)?;
                    if !chunk.matches(binding)
                        || chunk.chunk.kind != FileTransferBinaryKind::WriteChunk
                    {
                        return Err(Code::PermissionDenied);
                    }
                }
                TransferInput::Control(_) => {}
                _ => return Err(Code::PermissionDenied),
            }
        } else if matches!(input, TransferInput::SharedBinary(_)) {
            return Err(Code::PermissionDenied);
        }
        // Transfer IDs are global to the physical socket. An existing ID
        // never changes its ordinary/delegated authority, even after retirement.
        let active = self.active.as_ref().filter(|a| a.id == ctx.transfer_id);
        let retired = self.retired.get(&ctx.transfer_id);
        if active.is_some_and(|a| a.shared.as_ref() != shared)
            || retired.is_some_and(|a| a.shared.as_ref() != shared)
        {
            return Err(Code::PermissionDenied);
        }
        if shared.is_some() && !opening && active.is_none() && retired.is_none() {
            return Err(Code::Stale);
        }
        if self.extended {
            let request = file_transfer_sequence(ctx.request_id).ok_or(Code::InvalidRequest)?;
            if !ctx.capacity_sequence_ids() || request <= self.last_request {
                return Err(Code::Stale);
            }
            self.last_request = request;
        } else {
            if self.requests.len() >= MAX_REQUEST_IDS {
                return Err(Code::LimitExceeded);
            }
            if !self.requests.insert(ctx.request_id) {
                return Err(Code::Stale);
            }
        }
        if let Some(op) = input.operation() {
            if !op.valid_with_capacity(self.extended) {
                return Err(Code::InvalidRequest);
            }
            if op.is_direct() && !self.direct_allowed {
                return Err(Code::Unsupported);
            }
            if op.is_public_direct() && !self.public_direct_allowed {
                return Err(Code::Unsupported);
            }
            if matches!(
                op,
                Op::OpenWrite {
                    overwrite: true,
                    ..
                }
            ) {
                return Err(Code::Unsupported);
            }
            if matches!(op, Op::OpenRead { .. } | Op::OpenWrite { .. }) {
                let next_transfer = if self.extended {
                    let sequence =
                        file_transfer_sequence(ctx.transfer_id).ok_or(Code::InvalidRequest)?;
                    if sequence <= self.last_transfer {
                        return Err(Code::Stale);
                    }
                    Some(sequence)
                } else {
                    None
                };
                if self.retired.contains_key(&ctx.transfer_id) {
                    return Err(Code::Stale);
                }
                if let Some(a) = self.active.as_ref() {
                    if a.id == ctx.transfer_id {
                        return Err(Code::PendingConflict);
                    }
                    if a.state().map_err(|_| Code::IoFailure)? == FileTransferState::Active
                        && a.metadata().is_ok()
                    {
                        return Err(Code::PendingConflict);
                    }
                }
                if let Some(mut prior) = self.active.take() {
                    if self.retired.len() >= MAX_RETIRED_TRANSFERS {
                        if self.extended {
                            let evicted = self.retired_order.pop_front().ok_or(Code::IoFailure)?;
                            self.retired.remove(&evicted);
                        } else {
                            self.active = Some(prior);
                            return Err(Code::LimitExceeded);
                        }
                    }
                    if prior.stop().is_err() {
                        self.active = Some(prior);
                        return Err(Code::IoFailure);
                    }
                    let status = prior.status().ok();
                    self.retired.insert(
                        prior.id,
                        Retired {
                            shared: prior.shared,
                            status,
                        },
                    );
                    if self.extended {
                        self.retired_order.push_back(prior.id);
                    }
                }
                let kernel = TransferKernel::new_with_capacity(&self.local, self.extended)
                    .map_err(|_| Code::PermissionDenied)?;
                let flag = kernel.cancellation_flag();
                let progress = kernel.progress_handle();
                if let Some(sequence) = next_transfer {
                    self.last_transfer = sequence;
                }
                self.active = Some(Active {
                    id: ctx.transfer_id,
                    shared: shared.cloned(),
                    kernel: Arc::new(Mutex::new(kernel)),
                    flag,
                    progress,
                    role: if matches!(op, Op::OpenRead { .. }) {
                        FileTransferRole::Source
                    } else {
                        FileTransferRole::Destination
                    },
                    started: Instant::now(),
                    direct: None,
                    direct_attempted: false,
                    public_direct_attempted: false,
                });
            }
        }
        Ok(())
    }
    pub(crate) fn execute(
        &mut self,
        input: TransferInput,
        ctx: FileTransferContext,
        shared: Option<&SharedTransferBinding>,
    ) -> TransferPacket {
        let result = self.execute_inner(input, &ctx, shared);
        match result {
            Ok(packet) => packet,
            Err(error) => TransferPacket::error(ctx, error_code(&error)),
        }
    }
    fn execute_inner(
        &mut self,
        input: TransferInput,
        ctx: &FileTransferContext,
        shared: Option<&SharedTransferBinding>,
    ) -> Result<TransferPacket> {
        if let Some(retired) = self.retired.get(&ctx.transfer_id) {
            if retired.shared.as_ref() != shared {
                return Ok(TransferPacket::error(ctx.clone(), Code::PermissionDenied));
            }
            let reply = match (input.operation(), &retired.status) {
                (Some(Op::Status), Some(s)) => s.clone(),
                (
                    Some(Op::Finish | Op::Cancel),
                    Some(Reply::Status {
                        size,
                        sha256,
                        role,
                        state: FileTransferState::Finished,
                        ..
                    }),
                ) => Reply::Finished {
                    size: *size,
                    sha256: sha256.clone(),
                    committed: *role == FileTransferRole::Destination,
                },
                (Some(Op::Cancel), _) => Reply::Cancelled,
                _ => Reply::Error { code: Code::Stale },
            };
            return Ok(TransferPacket::Json(FileTransferResponse::new(
                ctx.clone(),
                reply,
            )));
        }
        let Some(a) = self.active.as_mut().filter(|a| a.id == ctx.transfer_id) else {
            let code = if self.extended
                && file_transfer_sequence(ctx.transfer_id).is_some_and(|n| n <= self.last_transfer)
            {
                Code::Stale
            } else {
                Code::NotFound
            };
            return Ok(TransferPacket::error(ctx.clone(), code));
        };
        if a.shared.as_ref() != shared {
            return Ok(TransferPacket::error(ctx.clone(), Code::PermissionDenied));
        }
        if (if self.extended {
            a.progress.expired()
        } else {
            a.started.elapsed() >= Duration::from_secs(FILE_TRANSFER_TTL_SECS)
        }) && a.state()? == FileTransferState::Active
        {
            a.stop()?;
            return Ok(TransferPacket::error(ctx.clone(), Code::Stale));
        }
        let reply = match input {
            TransferInput::Control(r) => match r.operation {
                Op::OpenRead { path } => {
                    let m = a.lock()?.open_read(&path)?;
                    opened(a.role, m)
                }
                Op::OpenWrite {
                    path,
                    size,
                    sha256,
                    overwrite,
                } => {
                    let m = a.lock()?.open_write(&path, size, &sha256, overwrite)?;
                    opened(a.role, m)
                }
                Op::Read { offset, limit } => {
                    a.ensure_idle()?;
                    ensure!(a.role == FileTransferRole::Source, "transfer role refused");
                    let bytes = a.lock()?.read(offset, limit)?;
                    ensure!(!bytes.is_empty(), "transfer read offset at EOF");
                    return Ok(TransferPacket::Binary(
                        match shared {
                            Some(binding) => SharedTransferBinaryChunk::encode(
                                FileTransferBinaryKind::ReadChunk,
                                binding,
                                ctx,
                                offset,
                                &bytes,
                            ),
                            None => FileTransferBinaryChunk::encode_with_capacity(
                                FileTransferBinaryKind::ReadChunk,
                                ctx,
                                offset,
                                &bytes,
                                self.extended,
                            ),
                        }
                        .map_err(anyhow::Error::msg)?,
                    ));
                }
                Op::Status => a.status()?,
                Op::Finish => {
                    if a.direct
                        .as_ref()
                        .is_some_and(|d| d.status() != DirectStatus::Complete)
                    {
                        return Ok(TransferPacket::error(ctx.clone(), Code::PendingConflict));
                    }
                    a.stop_direct()?;
                    let m = a.lock()?.finish()?;
                    Reply::Finished {
                        size: m.size,
                        sha256: m.sha256,
                        committed: a.role == FileTransferRole::Destination,
                    }
                }
                Op::Cancel => {
                    if a.state()? == FileTransferState::Finished {
                        let m = a.metadata()?;
                        Reply::Finished {
                            size: m.size,
                            sha256: m.sha256,
                            committed: a.role == FileTransferRole::Destination,
                        }
                    } else {
                        a.stop()?;
                        Reply::Cancelled
                    }
                }
                Op::DirectListen {
                    peer_device_id,
                    secret,
                } => {
                    ensure!(
                        a.role == FileTransferRole::Source
                            && a.state()? == FileTransferState::Active
                            && peer_device_id != ctx.device_id,
                        "direct source role or peer refused"
                    );
                    if a.direct_attempted || a.public_direct_attempted {
                        return Ok(TransferPacket::error(ctx.clone(), Code::Unsupported));
                    }
                    a.direct_attempted = true;
                    let Some(ip) = self.local_ip else {
                        return Ok(TransferPacket::error(ctx.clone(), Code::Unsupported));
                    };
                    match file_transfer_direct::listen_with_capacity(
                        ip,
                        ctx.transfer_id,
                        ctx.device_id,
                        peer_device_id,
                        &secret,
                        Arc::clone(&a.kernel),
                        self.extended,
                    ) {
                        Ok((endpoint, d)) => {
                            a.direct = Some(d);
                            Reply::DirectOffered { endpoint }
                        }
                        Err(_) => Reply::Error {
                            code: Code::Unsupported,
                        },
                    }
                }
                Op::DirectConnect {
                    peer_device_id,
                    secret,
                    endpoint,
                } => {
                    ensure!(
                        a.role == FileTransferRole::Destination
                            && a.state()? == FileTransferState::Active
                            && peer_device_id != ctx.device_id,
                        "direct destination role or peer refused"
                    );
                    if a.direct_attempted || a.public_direct_attempted {
                        return Ok(TransferPacket::error(ctx.clone(), Code::Unsupported));
                    }
                    a.direct_attempted = true;
                    // Synthetic debug fixture only; release builds ignore the flag.
                    if cfg!(debug_assertions)
                        && crate::tls_client::explicit_ca()
                        && std::env::var("AIC_TEST_FILE_TRANSFER_DIRECT_FAIL")
                            .ok()
                            .as_deref()
                            == Some("1")
                    {
                        return Ok(TransferPacket::error(ctx.clone(), Code::Unsupported));
                    }
                    let Some(ip) = self.local_ip else {
                        return Ok(TransferPacket::error(ctx.clone(), Code::Unsupported));
                    };
                    match file_transfer_direct::connect_with_capacity(
                        ip,
                        ctx.transfer_id,
                        peer_device_id,
                        ctx.device_id,
                        endpoint,
                        &secret,
                        Arc::clone(&a.kernel),
                        self.extended,
                    ) {
                        Ok(d) => {
                            let state = d.status();
                            a.direct = Some(d);
                            Reply::DirectState {
                                state,
                                offset: a.metadata()?.offset,
                            }
                        }
                        Err(_) => Reply::Error {
                            code: Code::Unsupported,
                        },
                    }
                }
                Op::PublicDirectListen {
                    peer_device_id,
                    source_address,
                    destination_address,
                    secret,
                } => {
                    ensure!(
                        a.role == FileTransferRole::Source
                            && a.state()? == FileTransferState::Active
                            && peer_device_id != ctx.device_id
                            && a.direct.is_none(),
                        "public direct source role, peer or prior worker refused"
                    );
                    if a.public_direct_attempted {
                        return Ok(TransferPacket::error(ctx.clone(), Code::Unsupported));
                    }
                    a.public_direct_attempted = true;
                    let Some(ip) = self.local_ip else {
                        return Ok(TransferPacket::error(ctx.clone(), Code::Unsupported));
                    };
                    match file_transfer_direct::listen_public_with_capacity(
                        ip,
                        ctx.transfer_id,
                        ctx.device_id,
                        peer_device_id,
                        &source_address,
                        &destination_address,
                        &secret,
                        Arc::clone(&a.kernel),
                        self.extended,
                    ) {
                        Ok((endpoint, d)) => {
                            a.direct = Some(d);
                            Reply::PublicDirectOffered { endpoint }
                        }
                        Err(_) => Reply::Error {
                            code: Code::Unsupported,
                        },
                    }
                }
                Op::PublicDirectConnect {
                    peer_device_id,
                    source_address,
                    destination_address,
                    secret,
                    endpoint,
                } => {
                    ensure!(
                        a.role == FileTransferRole::Destination
                            && a.state()? == FileTransferState::Active
                            && peer_device_id != ctx.device_id
                            && a.direct.is_none(),
                        "public direct destination role, peer or prior worker refused"
                    );
                    if a.public_direct_attempted {
                        return Ok(TransferPacket::error(ctx.clone(), Code::Unsupported));
                    }
                    a.public_direct_attempted = true;
                    if cfg!(debug_assertions)
                        && crate::tls_client::explicit_ca()
                        && std::env::var("AIC_TEST_FILE_TRANSFER_DIRECT_FAIL")
                            .ok()
                            .as_deref()
                            == Some("1")
                    {
                        return Ok(TransferPacket::error(ctx.clone(), Code::Unsupported));
                    }
                    let Some(ip) = self.local_ip else {
                        return Ok(TransferPacket::error(ctx.clone(), Code::Unsupported));
                    };
                    match file_transfer_direct::connect_public_with_capacity(
                        ip,
                        ctx.transfer_id,
                        peer_device_id,
                        ctx.device_id,
                        &source_address,
                        &destination_address,
                        endpoint,
                        &secret,
                        Arc::clone(&a.kernel),
                        self.extended,
                    ) {
                        Ok(d) => {
                            let state = d.status();
                            a.direct = Some(d);
                            Reply::DirectState {
                                state,
                                offset: a.metadata()?.offset,
                            }
                        }
                        Err(_) => Reply::Error {
                            code: Code::Unsupported,
                        },
                    }
                }
                Op::DirectStatus => Reply::DirectState {
                    state: a
                        .direct
                        .as_ref()
                        .map(|d| d.status())
                        .unwrap_or(DirectStatus::Cancelled),
                    offset: a.metadata()?.offset,
                },
                Op::DirectAbort => {
                    let state = a.stop_direct()?;
                    Reply::DirectState {
                        state,
                        offset: a.metadata()?.offset,
                    }
                }
            },
            TransferInput::SharedBinary(Message::Binary(raw)) => {
                a.ensure_idle()?;
                let binding = shared.context("delegated binary lacks exact binding")?;
                let chunk = SharedTransferBinaryChunk::decode(&raw).map_err(anyhow::Error::msg)?;
                ensure!(
                    a.role == FileTransferRole::Destination
                        && chunk.matches(binding)
                        && chunk.chunk.kind == FileTransferBinaryKind::WriteChunk
                        && chunk.chunk.context == *ctx,
                    "delegated transfer data frame mismatch"
                );
                Reply::Ack {
                    offset: a.lock()?.write(chunk.chunk.offset, chunk.chunk.payload)?,
                }
            }
            TransferInput::Binary(Message::Binary(raw)) => {
                a.ensure_idle()?;
                ensure!(
                    a.role == FileTransferRole::Destination,
                    "transfer role refused"
                );
                let chunk = FileTransferBinaryChunk::decode_with_capacity(&raw, self.extended)
                    .map_err(anyhow::Error::msg)?;
                ensure!(
                    chunk.kind == FileTransferBinaryKind::WriteChunk && chunk.context == *ctx,
                    "transfer binary binding mismatch"
                );
                Reply::Ack {
                    offset: a.lock()?.write(chunk.offset, chunk.payload)?,
                }
            }
            _ => anyhow::bail!("unexpected transfer data frame"),
        };
        Ok(TransferPacket::Json(FileTransferResponse::new(
            ctx.clone(),
            reply,
        )))
    }
}
impl Drop for TransferRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
fn opened(role: FileTransferRole, m: TransferMetadata) -> Reply {
    Reply::Opened {
        role,
        size: m.size,
        sha256: m.sha256,
        offset: m.offset,
    }
}
// Return safe diagnostic categories, never local paths, content or credential material.
fn error_code(error: &anyhow::Error) -> Code {
    if let Some(native) = error.downcast_ref::<std::io::Error>() {
        match native.kind() {
            std::io::ErrorKind::PermissionDenied => return Code::PermissionDenied,
            std::io::ErrorKind::NotFound => return Code::NotFound,
            std::io::ErrorKind::AlreadyExists
                if native.get_ref().is_some_and(|cause| {
                    cause.is::<crate::os_user_path::VerifiedTransferDestinationExists>()
                }) =>
            {
                return Code::PendingConflict;
            }
            _ => {}
        }
    }
    let message = format!("{error:#}").to_ascii_lowercase();
    if message.contains("hash") || message.contains("digest") {
        Code::HashMismatch
    } else if message.contains("offset") || message.contains("incomplete") {
        Code::OffsetMismatch
    } else if message.contains("cancel") || message.contains("lifetime") {
        Code::Stale
    } else if message.contains("exists")
        || message.contains("no-clobber")
        || message.contains("already")
    {
        Code::PendingConflict
    } else if message.contains("unsupported")
        || message.contains("o_tmpfile")
        || message.contains("not supported")
    {
        Code::Unsupported
    } else if message.contains("limit") || message.contains("bound") {
        Code::LimitExceeded
    } else if message.contains("denied")
        || message.contains("refused")
        || message.contains("protected")
    {
        Code::PermissionDenied
    } else {
        Code::IoFailure
    }
}

#[cfg(test)]
mod error_tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn not_found_requires_typed_native_absence() {
        let absent = anyhow::Error::new(Error::new(ErrorKind::NotFound, "native absent"))
            .context("required file or directory");
        assert_eq!(error_code(&absent), Code::NotFound);
        let occupied = anyhow::Error::new(Error::new(
            ErrorKind::AlreadyExists,
            crate::os_user_path::VerifiedTransferDestinationExists,
        ))
        .context("destination preparation");
        assert_eq!(error_code(&occupied), Code::PendingConflict);
        let unrelated =
            anyhow::Error::new(Error::new(ErrorKind::AlreadyExists, "scratch collision"));
        assert_eq!(error_code(&unrelated), Code::IoFailure);
        let denied = anyhow::Error::new(Error::new(ErrorKind::PermissionDenied, "not found"))
            .context("required file or directory");
        assert_eq!(error_code(&denied), Code::PermissionDenied);
        assert_eq!(
            error_code(&anyhow::anyhow!("path not found")),
            Code::IoFailure
        );
        assert_eq!(
            error_code(&anyhow::anyhow!("protected path refused")),
            Code::PermissionDenied
        );
        assert_eq!(
            error_code(&anyhow::anyhow!("no-clobber destination exists")),
            Code::PendingConflict
        );
    }
}
