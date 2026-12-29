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
pub const FILE_TRANSFER_MAX_BYTES: u64 = 1024 * 1024 * 1024;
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
fn binary_bounds(offset: u64, len: usize) -> bool {
    len > 0
        && len <= FILE_TRANSFER_CHUNK_BYTES
        && offset
            .checked_add(len as u64)
            .is_some_and(|end| end <= FILE_TRANSFER_MAX_BYTES)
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
        if !binary_context_valid(context) || !binary_bounds(offset, payload.len()) {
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
        if len != payload.len() || !binary_bounds(offset, len) || !binary_context_valid(&context) {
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
    DirectStatus,
    DirectAbort,
}
impl FileTransferOperation {
    pub fn valid(&self) -> bool {
        match self {
            Self::OpenRead { path } => valid_path(path),
            Self::OpenWrite {
                path, size, sha256, ..
            } => {
                valid_path(path) && *size <= FILE_TRANSFER_MAX_BYTES && file_transfer_sha256(sha256)
            }
            Self::Read { offset, limit } => {
                *offset <= FILE_TRANSFER_MAX_BYTES
                    && *limit > 0
                    && *limit as usize <= FILE_TRANSFER_CHUNK_BYTES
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
        }
    }
    pub fn is_direct(&self) -> bool {
        matches!(
            self,
            Self::DirectListen { .. }
                | Self::DirectConnect { .. }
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
    DirectState {
        state: DirectStatus,
        offset: u64,
    },
}
impl FileTransferResult {
    pub fn valid(&self) -> bool {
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
            } => {
                *size <= FILE_TRANSFER_MAX_BYTES && *offset <= *size && file_transfer_sha256(sha256)
            }
            Self::Ack { offset } | Self::DirectState { offset, .. } => {
                *offset <= FILE_TRANSFER_MAX_BYTES
            }
            Self::Finished { size, sha256, .. } => {
                *size <= FILE_TRANSFER_MAX_BYTES && file_transfer_sha256(sha256)
            }
            Self::DirectOffered { endpoint } => endpoint.valid(),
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
        self.context.matches_stamp(stamp) && self.operation.valid()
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
        self.context == request.context && self.result.valid()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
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
