//! Optional authenticated full-runtime binary transfer extension. The wire
//! only validates structure and exact session binding; native filesystem and
//! authenticated Cloud account/client/grant checks remain independent.
use super::{AccessGrant, AccessMode, FullRuntimeStamp};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

pub const FILE_TRANSFER_HEADER: &str = "x-aic-file-transfer";
pub const FILE_TRANSFER_VERSION: &str = "file_transfer_v1";
pub const FILE_TRANSFER_BINARY_HEADER: &str = "x-aic-file-transfer-binary";
pub const FILE_TRANSFER_BINARY_VERSION: &str = "file_transfer_binary_v1";
pub const DIRECT_FILE_TRANSFER_HEADER: &str = "x-aic-file-transfer-direct";
pub const DIRECT_FILE_TRANSFER_VERSION: &str = "file_transfer_direct_v1";
/// Additive public direct capability; old LAN and relay modes are unchanged.
pub const PUBLIC_DIRECT_FILE_TRANSFER_HEADER: &str = "x-aic-file-transfer-public-direct";
pub const PUBLIC_DIRECT_FILE_TRANSFER_VERSION: &str = "file_transfer_public_direct_v1";

/// Legacy v1 limits remain immutable unless both peers explicitly negotiate v2.
pub const FILE_TRANSFER_CAPACITY_HEADER: &str = "x-aic-file-transfer-capacity";
pub const FILE_TRANSFER_CAPACITY_VERSION: &str = "file_transfer_capacity_v2";
pub const FILE_TRANSFER_MAX_BYTES: u64 = 1024 * 1024 * 1024;
/// Largest representable portable native file offset, not a quota.
pub const FILE_TRANSFER_MAX_NATIVE_BYTES: u64 = i64::MAX as u64;
pub const FILE_TRANSFER_IDLE_SECS: u64 = 600;
pub fn file_transfer_capacity_limit(extended: bool) -> u64 {
    if extended {
        FILE_TRANSFER_MAX_NATIVE_BYTES
    } else {
        FILE_TRANSFER_MAX_BYTES
    }
}
/// v2 uses a nonzero monotonic counter within the authenticated generation.
pub fn file_transfer_sequence(id: Uuid) -> Option<u64> {
    u64::try_from(id.as_u128()).ok().filter(|n| *n != 0)
}
pub const FILE_TRANSFER_CHUNK_BYTES: usize = 1024 * 1024;
pub const FILE_TRANSFER_BINARY_HEADER_BYTES: usize = 144;
pub const FILE_TRANSFER_MAX_FRAME: usize =
    FILE_TRANSFER_BINARY_HEADER_BYTES + FILE_TRANSFER_CHUNK_BYTES;
pub const FILE_TRANSFER_TTL_SECS: u64 = 600;

pub fn file_transfer_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_path(path: &str) -> bool {
    !path.is_empty() && path.len() <= 4096 && !path.chars().any(char::is_control)
}
fn bounded_base64(value: &str, limit: usize) -> bool {
    // Native consumer also decodes and checks canonical re-encoding. The
    // wire checks bounded alphabet/shape without allocating decoded bytes.
    if value.is_empty() || value.len() > limit || !value.len().is_multiple_of(4) {
        return false;
    }
    let plain = value.trim_end_matches('=');
    value.len() - plain.len() <= 2
        && !plain.is_empty()
        && plain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}
fn valid_secret(value: &str) -> bool {
    value.len()==43 && value.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')
        // 32 bytes, final base64url sextet can only have zero tail bits.
        && b"AEIMQUYcgkosw048".contains(&value.as_bytes()[42])
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferContext {
    pub device_id: Uuid,
    pub access_grant: AccessGrant,
    pub session_generation: Uuid,
    pub transfer_id: Uuid,
    pub request_id: Uuid,
}
impl FileTransferContext {
    pub fn new(stamp: &FullRuntimeStamp, transfer_id: Uuid, request_id: Uuid) -> Self {
        Self {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            transfer_id,
            request_id,
        }
    }
    pub fn capacity_sequence_ids(&self) -> bool {
        file_transfer_sequence(self.transfer_id).is_some()
            && file_transfer_sequence(self.request_id).is_some()
    }
    pub fn matches_stamp(&self, stamp: &FullRuntimeStamp) -> bool {
        !self.transfer_id.is_nil()
            && !self.request_id.is_nil()
            && self.device_id == stamp.device_id()
            && &self.access_grant == stamp.access_grant()
            && self.session_generation == stamp.session_generation()
    }
}

/// Raw binary frame data plane. This fixed network-order header binds every
/// payload to the same current device, grant, generation and request identity
/// as the JSON control plane. Decode borrows the payload without copying.
const BINARY_MAGIC: &[u8; 8] = b"AICFTB1\0";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileTransferBinaryKind {
    ReadChunk,
    WriteChunk,
}
#[derive(Debug)]
pub struct FileTransferBinaryChunk<'a> {
    pub kind: FileTransferBinaryKind,
    pub context: FileTransferContext,
    pub offset: u64,
    pub payload: &'a [u8],
}
fn binary_bounds(offset: u64, len: usize, extended: bool) -> bool {
    len > 0
        && len <= FILE_TRANSFER_CHUNK_BYTES
        && offset
            .checked_add(len as u64)
            .is_some_and(|end| end <= file_transfer_capacity_limit(extended))
}
fn binary_context_valid(c: &FileTransferContext) -> bool {
    !c.device_id.is_nil()
        && !c.session_generation.is_nil()
        && !c.transfer_id.is_nil()
        && !c.request_id.is_nil()
}
fn hex_byte(pair: &[u8]) -> u8 {
    let n = |x: u8| {
        if x.is_ascii_digit() {
            x - b'0'
        } else {
            x - b'a' + 10
        }
    };
    (n(pair[0]) << 4) | n(pair[1])
}
impl<'a> FileTransferBinaryChunk<'a> {
    pub fn encode(
        kind: FileTransferBinaryKind,
        context: &FileTransferContext,
        offset: u64,
        payload: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        Self::encode_with_capacity(kind, context, offset, payload, false)
    }
    pub fn encode_with_capacity(
        kind: FileTransferBinaryKind,
        context: &FileTransferContext,
        offset: u64,
        payload: &[u8],
        extended: bool,
    ) -> Result<Vec<u8>, &'static str> {
        if !binary_context_valid(context)
            || (extended && !context.capacity_sequence_ids())
            || !binary_bounds(offset, payload.len(), extended)
        {
            return Err("invalid transfer binary frame");
        }
        let mut frame = Vec::with_capacity(FILE_TRANSFER_BINARY_HEADER_BYTES + payload.len());
        frame.extend_from_slice(BINARY_MAGIC);
        frame.push(match kind {
            FileTransferBinaryKind::ReadChunk => 1,
            FileTransferBinaryKind::WriteChunk => 2,
        });
        frame.push(match context.access_grant.mode() {
            AccessMode::FullCurrentAccountV1 => 1,
            AccessMode::FullLinuxRootV1 => 2,
        });
        frame.extend_from_slice(&[0, 0]);
        for id in [
            context.device_id,
            context.session_generation,
            context.transfer_id,
            context.request_id,
            context.access_grant.grant_id(),
        ] {
            frame.extend_from_slice(id.as_bytes());
        }
        frame.extend_from_slice(&context.access_grant.epoch().to_be_bytes());
        for pair in context
            .access_grant
            .client_id_digest()
            .as_bytes()
            .chunks_exact(2)
        {
            frame.push(hex_byte(pair));
        }
        frame.extend_from_slice(&offset.to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        debug_assert_eq!(frame.len(), FILE_TRANSFER_BINARY_HEADER_BYTES);
        frame.extend_from_slice(payload);
        Ok(frame)
    }
    pub fn decode(frame: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_with_capacity(frame, false)
    }
    pub fn decode_with_capacity(frame: &'a [u8], extended: bool) -> Result<Self, &'static str> {
        if frame.len() <= FILE_TRANSFER_BINARY_HEADER_BYTES
            || frame.len() > FILE_TRANSFER_MAX_FRAME
            || &frame[..8] != BINARY_MAGIC
            || frame[10..12] != [0, 0]
        {
            return Err("invalid transfer binary header");
        }
        let kind = match frame[8] {
            1 => FileTransferBinaryKind::ReadChunk,
            2 => FileTransferBinaryKind::WriteChunk,
            _ => return Err("invalid binary direction"),
        };
        let mode = match frame[9] {
            1 => AccessMode::FullCurrentAccountV1,
            2 => AccessMode::FullLinuxRootV1,
            _ => return Err("invalid binary access mode"),
        };
        let uuid = |start: usize| {
            Uuid::from_bytes(frame[start..start + 16].try_into().expect("bounded header"))
        };
        let mut digest = [0u8; 64];
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (i, byte) in frame[100..132].iter().enumerate() {
            digest[2 * i] = HEX[(byte >> 4) as usize];
            digest[2 * i + 1] = HEX[(byte & 15) as usize];
        }
        let digest = String::from_utf8(digest.to_vec()).expect("ASCII digest");
        let grant = AccessGrant::new(
            mode,
            uuid(76),
            u64::from_be_bytes(frame[92..100].try_into().expect("bounded header")),
            digest,
        )?;
        let context = FileTransferContext {
            device_id: uuid(12),
            session_generation: uuid(28),
            transfer_id: uuid(44),
            request_id: uuid(60),
            access_grant: grant,
        };
        let offset = u64::from_be_bytes(frame[132..140].try_into().expect("bounded header"));
        let len = u32::from_be_bytes(frame[140..144].try_into().expect("bounded header")) as usize;
        let payload = &frame[FILE_TRANSFER_BINARY_HEADER_BYTES..];
        if len != payload.len()
            || !binary_bounds(offset, len, extended)
            || !binary_context_valid(&context)
            || (extended && !context.capacity_sequence_ids())
        {
            return Err("invalid binary payload bounds");
        }
        Ok(Self {
            kind,
            context,
            offset,
            payload,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectEndpoint {
    pub address: String,
    pub port: u16,
    pub certificate_der_base64: String,
}
impl DirectEndpoint {
    pub fn valid(&self) -> bool {
        self.port >= 1024
            && bounded_base64(&self.certificate_der_base64, 8192)
            && self.address.parse::<IpAddr>().is_ok_and(|ip| match ip {
                IpAddr::V4(a) => a.is_private() || a.is_loopback(),
                IpAddr::V6(a) => a.is_unique_local() || a.is_loopback(),
            })
    }
}
/// Strict canonical globally routable unicast address *class*, not an
/// ownership/route proof. Cloud must independently attest the exact accepted
/// peer socket IP, and native source must bind its actual local interface.
pub fn public_direct_ip(value: &str) -> Option<IpAddr> {
    let ip: IpAddr = value.parse().ok()?;
    if value != ip.to_string() {
        return None;
    }
    let allowed = match ip {
        IpAddr::V4(a) => {
            let [x, y, z, w] = a.octets();
            // Refuse special-use, documentation, private/shared, multicast,
            // loopback, link-local, cloud metadata/control, and broadcast.
            !matches!(x, 0 | 10 | 127 | 224..=255)
                && !matches!(w, 0 | 255)
                && !(x == 100 && (64..=127).contains(&y))
                && !(x == 169 && y == 254)
                && !(x == 172 && (16..=31).contains(&y))
                && !(x == 192
                    && (y == 168
                        || (y == 0 && matches!(z, 0 | 2))
                        || (y == 88 && z == 99)
                        || (y == 31 && z == 196)
                        || (y == 52 && z == 193)
                        || (y == 175 && z == 48)))
                && !(x == 198 && (matches!(y, 18 | 19) || (y == 51 && z == 100)))
                && !(x == 203 && y == 0 && z == 113)
                && [x, y, z, w] != [168, 63, 129, 16]
        }
        IpAddr::V6(a) => {
            let g = a.segments();
            // Restrict to global-unicast space, minus special protocol,
            // transition, documentation, and AS112 ranges.
            (g[0] & 0xe000) == 0x2000
                && !(g[0] == 0x2001 && ((g[1] & 0xfe00) == 0 || g[1] == 0xdb8))
                && g[0] != 0x2002
                && !(g[0] == 0x3fff && (g[1] & 0xf000) == 0)
                && g[..3] != [0x2620, 0x004f, 0x8000]
                && g[4..].iter().any(|n| *n != 0)
        }
    };
    allowed.then_some(ip)
}
pub fn public_direct_addresses(source: &str, destination: &str) -> Option<(IpAddr, IpAddr)> {
    let source = public_direct_ip(source)?;
    let destination = public_direct_ip(destination)?;
    (source != destination && source.is_ipv4() == destination.is_ipv4())
        .then_some((source, destination))
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicDirectEndpoint {
    pub address: String,
    pub port: u16,
    pub certificate_der_base64: String,
}
impl PublicDirectEndpoint {
    pub fn valid(&self) -> bool {
        self.port >= 32768
            && bounded_base64(&self.certificate_der_base64, 8192)
            && public_direct_ip(&self.address).is_some()
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectStatus {
    Pending,
    Active,
    Complete,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileTransferOperation {
    OpenRead {
        path: String,
    },
    OpenWrite {
        path: String,
        size: u64,
        sha256: String,
        overwrite: bool,
    },
    Read {
        offset: u64,
        limit: u32,
    },
    Status,
    Finish,
    Cancel,
    DirectListen {
        peer_device_id: Uuid,
        secret: String,
    },
    DirectConnect {
        peer_device_id: Uuid,
        secret: String,
        endpoint: DirectEndpoint,
    },
    PublicDirectListen {
        peer_device_id: Uuid,
        source_address: String,
        destination_address: String,
        secret: String,
    },
    PublicDirectConnect {
        peer_device_id: Uuid,
        source_address: String,
        destination_address: String,
        secret: String,
        endpoint: PublicDirectEndpoint,
    },
    DirectStatus,
    DirectAbort,
}
impl FileTransferOperation {
    pub fn valid(&self) -> bool {
        self.valid_with_capacity(false)
    }
    pub fn valid_with_capacity(&self, extended: bool) -> bool {
        let maximum = file_transfer_capacity_limit(extended);
        match self {
            Self::OpenRead { path } => valid_path(path),
            Self::OpenWrite {
                path, size, sha256, ..
            } => valid_path(path) && *size <= maximum && file_transfer_sha256(sha256),
            Self::Read { offset, limit } => {
                *offset <= maximum && *limit > 0 && *limit as usize <= FILE_TRANSFER_CHUNK_BYTES
            }
            Self::Status | Self::Finish | Self::Cancel | Self::DirectStatus | Self::DirectAbort => {
                true
            }
            Self::DirectListen {
                peer_device_id,
                secret,
            } => !peer_device_id.is_nil() && valid_secret(secret),
            Self::DirectConnect {
                peer_device_id,
                secret,
                endpoint,
            } => !peer_device_id.is_nil() && valid_secret(secret) && endpoint.valid(),
            Self::PublicDirectListen {
                peer_device_id,
                source_address,
                destination_address,
                secret,
            } => {
                !peer_device_id.is_nil()
                    && valid_secret(secret)
                    && public_direct_addresses(source_address, destination_address).is_some()
            }
            Self::PublicDirectConnect {
                peer_device_id,
                source_address,
                destination_address,
                secret,
                endpoint,
            } => {
                !peer_device_id.is_nil()
                    && valid_secret(secret)
                    && public_direct_addresses(source_address, destination_address).is_some()
                    && endpoint.valid()
                    && endpoint.address == *source_address
            }
        }
    }
    pub fn is_public_direct(&self) -> bool {
        matches!(
            self,
            Self::PublicDirectListen { .. } | Self::PublicDirectConnect { .. }
        )
    }
    pub fn is_direct(&self) -> bool {
        matches!(
            self,
            Self::DirectListen { .. }
                | Self::DirectConnect { .. }
                | Self::PublicDirectListen { .. }
                | Self::PublicDirectConnect { .. }
                | Self::DirectStatus
                | Self::DirectAbort
        )
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileTransferRole {
    Source,
    Destination,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileTransferState {
    Active,
    Finished,
    Cancelled,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileTransferErrorCode {
    InvalidRequest,
    PermissionDenied,
    PendingConflict,
    HashMismatch,
    OffsetMismatch,
    NotFound,
    LimitExceeded,
    Stale,
    IoFailure,
    Unsupported,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileTransferResult {
    Opened {
        role: FileTransferRole,
        size: u64,
        sha256: String,
        offset: u64,
    },
    Ack {
        offset: u64,
    },
    Status {
        role: FileTransferRole,
        size: u64,
        sha256: String,
        offset: u64,
        state: FileTransferState,
    },
    Finished {
        size: u64,
        sha256: String,
        committed: bool,
    },
    Cancelled,
    Error {
        code: FileTransferErrorCode,
    },
    DirectOffered {
        endpoint: DirectEndpoint,
    },
    PublicDirectOffered {
        endpoint: PublicDirectEndpoint,
    },
    DirectState {
        state: DirectStatus,
        offset: u64,
    },
}
impl FileTransferResult {
    pub fn valid(&self) -> bool {
        self.valid_with_capacity(false)
    }
    pub fn valid_with_capacity(&self, extended: bool) -> bool {
        let maximum = file_transfer_capacity_limit(extended);
        match self {
            Self::Opened {
                size,
                sha256,
                offset,
                ..
            }
            | Self::Status {
                size,
                sha256,
                offset,
                ..
            } => *size <= maximum && *offset <= *size && file_transfer_sha256(sha256),
            Self::Ack { offset } | Self::DirectState { offset, .. } => *offset <= maximum,
            Self::Finished { size, sha256, .. } => *size <= maximum && file_transfer_sha256(sha256),
            Self::DirectOffered { endpoint } => endpoint.valid(),
            Self::PublicDirectOffered { endpoint } => endpoint.valid(),
            Self::Cancelled | Self::Error { .. } => true,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum RequestKind {
    #[serde(rename = "file_transfer_request_v1")]
    Transfer,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum ResponseKind {
    #[serde(rename = "file_transfer_response_v1")]
    Transfer,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferRequest {
    #[serde(rename = "type")]
    kind: RequestKind,
    pub context: FileTransferContext,
    pub operation: FileTransferOperation,
}
impl FileTransferRequest {
    pub fn new(context: FileTransferContext, operation: FileTransferOperation) -> Self {
        Self {
            kind: RequestKind::Transfer,
            context,
            operation,
        }
    }
    pub fn valid_for(&self, stamp: &FullRuntimeStamp) -> bool {
        self.valid_for_with_capacity(stamp, false)
    }
    pub fn valid_for_with_capacity(&self, stamp: &FullRuntimeStamp, extended: bool) -> bool {
        self.context.matches_stamp(stamp)
            && (!extended || self.context.capacity_sequence_ids())
            && self.operation.valid_with_capacity(extended)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferResponse {
    #[serde(rename = "type")]
    kind: ResponseKind,
    pub context: FileTransferContext,
    pub result: FileTransferResult,
}
impl FileTransferResponse {
    pub fn new(context: FileTransferContext, result: FileTransferResult) -> Self {
        Self {
            kind: ResponseKind::Transfer,
            context,
            result,
        }
    }
    pub fn matches(&self, request: &FileTransferRequest) -> bool {
        self.matches_with_capacity(request, false)
    }
    pub fn matches_with_capacity(&self, request: &FileTransferRequest, extended: bool) -> bool {
        self.context == request.context
            && (!extended || self.context.capacity_sequence_ids())
            && self.result.valid_with_capacity(extended)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum ProgressKind {
    #[serde(rename = "file_transfer_progress_v2")]
    Transfer,
}
/// Non-terminal, authenticated bytes actually hashed during an existing
/// OpenRead/Finish request. The receiver must verify strictly advancing
/// processed_bytes and stable total_bytes for each exact request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferProgress {
    #[serde(rename = "type")]
    kind: ProgressKind,
    pub context: FileTransferContext,
    pub processed_bytes: u64,
    pub total_bytes: u64,
}
impl FileTransferProgress {
    pub fn new(context: FileTransferContext, processed_bytes: u64, total_bytes: u64) -> Self {
        Self {
            kind: ProgressKind::Transfer,
            context,
            processed_bytes,
            total_bytes,
        }
    }
    pub fn matches(&self, request: &FileTransferRequest) -> bool {
        self.context == request.context
            && self.context.capacity_sequence_ids()
            && matches!(
                request.operation,
                FileTransferOperation::OpenRead { .. } | FileTransferOperation::Finish
            )
            && self.processed_bytes > 0
            && self.processed_bytes <= self.total_bytes
            && self.total_bytes <= FILE_TRANSFER_MAX_NATIVE_BYTES
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn capacity_v2_requires_opt_in_retains_bounds_and_exact_progress() {
        let context = FileTransferContext {
            device_id: Uuid::new_v4(),
            session_generation: Uuid::new_v4(),
            transfer_id: Uuid::from_u128(1),
            request_id: Uuid::from_u128(2),
            access_grant: AccessGrant::new(
                AccessMode::FullLinuxRootV1,
                Uuid::new_v4(),
                7,
                "a".repeat(64),
            )
            .unwrap(),
        };
        let size = FILE_TRANSFER_MAX_BYTES + 1;
        let op = FileTransferOperation::OpenWrite {
            path: "large".into(),
            size,
            sha256: "a".repeat(64),
            overwrite: false,
        };
        assert!(!op.valid() && op.valid_with_capacity(true));
        assert!(
            !FileTransferOperation::OpenWrite {
                path: "large".into(),
                size: FILE_TRANSFER_MAX_NATIVE_BYTES + 1,
                sha256: "a".repeat(64),
                overwrite: false
            }
            .valid_with_capacity(true)
        );
        let data = [1u8, 2, 3];
        assert!(
            FileTransferBinaryChunk::encode(
                FileTransferBinaryKind::WriteChunk,
                &context,
                size,
                &data
            )
            .is_err()
        );
        let raw = FileTransferBinaryChunk::encode_with_capacity(
            FileTransferBinaryKind::WriteChunk,
            &context,
            size,
            &data,
            true,
        )
        .unwrap();
        assert!(FileTransferBinaryChunk::decode(&raw).is_err());
        assert_eq!(
            FileTransferBinaryChunk::decode_with_capacity(&raw, true)
                .unwrap()
                .offset,
            size
        );
        for offset in [FILE_TRANSFER_MAX_NATIVE_BYTES, u64::MAX] {
            assert!(
                FileTransferBinaryChunk::encode_with_capacity(
                    FileTransferBinaryKind::WriteChunk,
                    &context,
                    offset,
                    &data,
                    true
                )
                .is_err()
            );
        }
        let request = FileTransferRequest::new(
            context.clone(),
            FileTransferOperation::OpenRead {
                path: "large".into(),
            },
        );
        let reply = FileTransferResponse::new(
            context.clone(),
            FileTransferResult::Opened {
                role: FileTransferRole::Source,
                size,
                sha256: "a".repeat(64),
                offset: 0,
            },
        );
        assert!(!reply.matches(&request) && reply.matches_with_capacity(&request, true));
        let progress = FileTransferProgress::new(context.clone(), size, size);
        assert!(progress.matches(&request));
        assert!(!FileTransferProgress::new(context.clone(), 0, size).matches(&request));
        assert!(!FileTransferProgress::new(context.clone(), size + 1, size).matches(&request));
        assert!(!progress.matches(&FileTransferRequest::new(
            context.clone(),
            FileTransferOperation::Status
        )));
        let mut wrong = context;
        wrong.request_id = Uuid::new_v4();
        assert!(!wrong.capacity_sequence_ids());
        assert!(
            FileTransferBinaryChunk::encode_with_capacity(
                FileTransferBinaryKind::WriteChunk,
                &wrong,
                0,
                &data,
                true
            )
            .is_err()
        );
        assert!(!progress.matches(&FileTransferRequest::new(
            wrong,
            FileTransferOperation::Finish
        )));
    }
    #[test]
    fn strict_bounded_ops_and_private_direct_endpoint() {
        assert!(
            FileTransferOperation::OpenWrite {
                path: "/tmp/file.bin".into(),
                size: FILE_TRANSFER_MAX_BYTES,
                sha256: "a".repeat(64),
                overwrite: false
            }
            .valid()
        );
        assert!(
            serde_json::from_value::<FileTransferOperation>(
                json!({"kind":"open_write","path":"x","size":1,"sha256":"a".repeat(64)})
            )
            .is_err()
        );
        assert!(
            !FileTransferOperation::Read {
                offset: 0,
                limit: FILE_TRANSFER_CHUNK_BYTES as u32 + 1
            }
            .valid()
        );
        let mut e = DirectEndpoint {
            address: "192.168.1.4".into(),
            port: 43721,
            certificate_der_base64: "AQID".into(),
        };
        assert!(e.valid());
        for address in ["1.1.1.1", "169.254.169.254", "localhost", "0.0.0.0"] {
            e.address = address.into();
            assert!(!e.valid());
        }
        assert!(
            !FileTransferOperation::DirectListen {
                peer_device_id: Uuid::new_v4(),
                secret: "A".repeat(42)
            }
            .valid()
        );
    }
    #[test]
    fn public_direct_address_class_and_exact_pair() {
        for denied in [
            "0.0.0.0",
            "10.1.2.3",
            "100.100.100.200",
            "100.64.1.2",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.2",
            "192.168.0.3",
            "192.0.2.1",
            "198.18.1.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.1.1.1",
            "255.255.255.255",
            "168.63.129.16",
            "::1",
            "::",
            "::ffff:8.8.8.8",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "2001:db8::1",
            "2002::1",
            "2001::1",
            "3fff::1",
            "localhost",
            "8.8.8.8:443",
        ] {
            assert!(public_direct_ip(denied).is_none(), "{denied}");
        }
        for valid in ["11.11.1.2", "12.12.2.2", "2600:1234::1", "2600:1234::2"] {
            assert!(public_direct_ip(valid).is_some(), "{valid}");
        }
        assert!(public_direct_addresses("11.11.1.2", "11.11.1.2").is_none());
        assert!(public_direct_addresses("11.11.1.2", "2600:1234::2").is_none());
        let endpoint = PublicDirectEndpoint {
            address: "11.11.1.2".into(),
            port: 43721,
            certificate_der_base64: "AQID".into(),
        };
        let op = FileTransferOperation::PublicDirectConnect {
            peer_device_id: Uuid::new_v4(),
            secret: "A".repeat(43),
            source_address: "11.11.1.2".into(),
            destination_address: "12.12.2.2".into(),
            endpoint: endpoint.clone(),
        };
        assert!(op.valid() && op.is_direct() && op.is_public_direct());
        assert!(
            FileTransferResult::PublicDirectOffered {
                endpoint: endpoint.clone()
            }
            .valid()
        );
        assert!(
            !DirectEndpoint {
                address: endpoint.address.clone(),
                port: endpoint.port,
                certificate_der_base64: endpoint.certificate_der_base64.clone()
            }
            .valid()
        );
        let mut forged = serde_json::to_value(op).unwrap();
        forged["endpoint"]["address"] = json!("13.13.3.3");
        assert!(
            !serde_json::from_value::<FileTransferOperation>(forged)
                .unwrap()
                .valid()
        );
    }
    #[test]
    fn binary_roundtrip_exact_header_borrowed_payload_and_reject_malformed() {
        let context = FileTransferContext {
            device_id: Uuid::new_v4(),
            session_generation: Uuid::new_v4(),
            transfer_id: Uuid::new_v4(),
            request_id: Uuid::new_v4(),
            access_grant: AccessGrant::new(
                AccessMode::FullLinuxRootV1,
                Uuid::new_v4(),
                7,
                "a".repeat(64),
            )
            .unwrap(),
        };
        let data = [0u8, 255, 128, 1, 42];
        let frame = FileTransferBinaryChunk::encode(
            FileTransferBinaryKind::WriteChunk,
            &context,
            42,
            &data,
        )
        .unwrap();
        assert_eq!(frame.len(), FILE_TRANSFER_BINARY_HEADER_BYTES + data.len());
        let decoded = FileTransferBinaryChunk::decode(&frame).unwrap();
        assert_eq!(decoded.context, context);
        assert_eq!(decoded.kind, FileTransferBinaryKind::WriteChunk);
        assert_eq!(decoded.offset, 42);
        assert_eq!(decoded.payload, &data);
        assert_eq!(
            decoded.payload.as_ptr(),
            frame[FILE_TRANSFER_BINARY_HEADER_BYTES..].as_ptr()
        );
        for index in [0usize, 8, 9, 10, 140] {
            let mut bad = frame.clone();
            bad[index] = 255;
            assert!(FileTransferBinaryChunk::decode(&bad).is_err());
        }
        assert!(FileTransferBinaryChunk::decode(&frame[..frame.len() - 1]).is_err());
        assert!(
            FileTransferBinaryChunk::encode(
                FileTransferBinaryKind::ReadChunk,
                &context,
                FILE_TRANSFER_MAX_BYTES,
                &data
            )
            .is_err()
        );
        assert!(
            FileTransferBinaryChunk::encode(
                FileTransferBinaryKind::ReadChunk,
                &context,
                0,
                &vec![0; FILE_TRANSFER_CHUNK_BYTES + 1]
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<FileTransferOperation>(
                json!({"kind":"write","offset":0,"data_base64":"YQ=="})
            )
            .is_err()
        );
    }
}
