//! Delegated relay-only file-transfer wire contract. A structural binding is
//! not authority: the native local receipt and current member epoch plus the
//! Cloud's real OAuth grant must be independently verified for every stage.
use crate::{
    runtime_family::{FamilyStamp, RuntimeFamilyAuthority},
    shared_space::SharedDeviceConsent,
    wire::{
        FILE_TRANSFER_MAX_FRAME, FILE_TRANSFER_MAX_NATIVE_BYTES, FileTransferBinaryChunk,
        FileTransferBinaryKind, FileTransferContext, FileTransferOperation, FileTransferProgress,
        FileTransferRequest, FileTransferResponse, FileTransferResult, FileTransferRole,
        file_transfer_sequence,
    },
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const SHARED_FILE_TRANSFER_HEADER: &str = "x-aic-shared-file-transfer";
pub const SHARED_FILE_TRANSFER_VERSION: &str = "shared_file_transfer_v1";
const MAGIC: &[u8; 8] = b"AICSFT1\0";
const PREFIX: usize = 24;
pub const SHARED_TRANSFER_MAX_FRAME: usize = FILE_TRANSFER_MAX_FRAME + PREFIX;
pub const SHARED_TRANSFER_CONTROL_MAX_FRAME: usize = 32 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedTransferBinding {
    pub stamp: FamilyStamp,
    pub consent: SharedDeviceConsent,
    pub actor: RuntimeFamilyAuthority,
    pub member_epoch: Uuid,
    pub transfer_id: Uuid,
    pub role: FileTransferRole,
    pub binding_id: Uuid,
}
impl SharedTransferBinding {
    pub fn valid(&self) -> bool {
        self.consent.matches_device(&self.stamp)
            && self.actor.valid()
            && self.actor.account_id != self.consent.owner_account_id
            && !self.member_epoch.is_nil()
            && file_transfer_sequence(self.transfer_id).is_some()
            && !self.binding_id.is_nil()
    }
    pub fn matches_context(&self, context: &FileTransferContext) -> bool {
        self.valid()
            && self.stamp.device_id == context.device_id
            && self.stamp.access_grant == context.access_grant
            && self.stamp.session_generation == context.session_generation
            && self.transfer_id == context.transfer_id
            && context.capacity_sequence_ids()
    }
    pub fn matches_local(&self, local: &SharedDeviceConsent, current: &FamilyStamp) -> bool {
        self.valid() && self.consent == *local && self.stamp == *current
    }
    pub fn matches_operation(&self, op: &FileTransferOperation) -> bool {
        self.valid()
            && op.valid_with_capacity(true)
            && match op {
                FileTransferOperation::OpenRead { .. } | FileTransferOperation::Read { .. } => {
                    self.role == FileTransferRole::Source
                }
                FileTransferOperation::OpenWrite { overwrite, .. } => {
                    self.role == FileTransferRole::Destination && !overwrite
                }
                FileTransferOperation::Status
                | FileTransferOperation::Finish
                | FileTransferOperation::Cancel => true,
                _ => false,
            }
    }
    fn matches_result(&self, result: &FileTransferResult) -> bool {
        self.valid()
            && result.valid_with_capacity(true)
            && match result {
                FileTransferResult::Opened { role, .. }
                | FileTransferResult::Status { role, .. } => *role == self.role,
                FileTransferResult::Ack { .. } => self.role == FileTransferRole::Destination,
                FileTransferResult::Finished { committed, .. } => {
                    *committed == (self.role == FileTransferRole::Destination)
                }
                FileTransferResult::Cancelled | FileTransferResult::Error { .. } => true,
                _ => false,
            }
    }
    fn matches_kind(&self, kind: FileTransferBinaryKind) -> bool {
        matches!(
            (self.role, kind),
            (FileTransferRole::Source, FileTransferBinaryKind::ReadChunk)
                | (
                    FileTransferRole::Destination,
                    FileTransferBinaryKind::WriteChunk
                )
        )
    }
}

/// First OpenRead/OpenWrite request is the exact per-transfer native bind.
/// All later control frames repeat it; binary frames add its independent
/// binding ID to the unchanged strict v2 data plane. No legacy fallback.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum SharedTransferFrame {
    #[serde(rename = "shared_transfer_request_v1")]
    Request {
        binding: SharedTransferBinding,
        request: FileTransferRequest,
    },
    #[serde(rename = "shared_transfer_response_v1")]
    Response {
        binding: SharedTransferBinding,
        response: FileTransferResponse,
    },
    #[serde(rename = "shared_transfer_progress_v1")]
    Progress {
        binding: SharedTransferBinding,
        progress: FileTransferProgress,
    },
}
impl SharedTransferFrame {
    pub fn valid(&self) -> bool {
        match self {
            Self::Request { binding, request } => {
                binding.matches_context(&request.context)
                    && binding.matches_operation(&request.operation)
            }
            Self::Response { binding, response } => {
                binding.matches_context(&response.context)
                    && binding.matches_result(&response.result)
            }
            Self::Progress { binding, progress } => {
                binding.matches_context(&progress.context)
                    && progress.processed_bytes > 0
                    && progress.processed_bytes <= progress.total_bytes
                    && progress.total_bytes <= FILE_TRANSFER_MAX_NATIVE_BYTES
            }
        }
    }
}
pub fn parse_shared_transfer_frame(raw: &[u8]) -> Result<SharedTransferFrame, &'static str> {
    if raw.len() > SHARED_TRANSFER_CONTROL_MAX_FRAME {
        return Err("shared transfer control frame too large");
    }
    let frame: SharedTransferFrame =
        serde_json::from_slice(raw).map_err(|_| "invalid shared transfer frame")?;
    if !frame.valid() {
        return Err("invalid shared transfer frame");
    }
    Ok(frame)
}

pub fn is_shared_transfer_binary(raw: &[u8]) -> bool {
    raw.starts_with(MAGIC)
}
#[derive(Debug)]
pub struct SharedTransferBinaryChunk<'a> {
    pub binding_id: Uuid,
    pub chunk: FileTransferBinaryChunk<'a>,
}
impl<'a> SharedTransferBinaryChunk<'a> {
    pub fn encode(
        kind: FileTransferBinaryKind,
        binding: &SharedTransferBinding,
        context: &FileTransferContext,
        offset: u64,
        payload: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        if !binding.matches_context(context) || !binding.matches_kind(kind) {
            return Err("shared transfer binary binding mismatch");
        }
        let inner =
            FileTransferBinaryChunk::encode_with_capacity(kind, context, offset, payload, true)?;
        let mut out = Vec::with_capacity(PREFIX + inner.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(binding.binding_id.as_bytes());
        out.extend_from_slice(&inner);
        Ok(out)
    }
    pub fn decode(raw: &'a [u8]) -> Result<Self, &'static str> {
        if raw.len() <= PREFIX
            || raw.len() > SHARED_TRANSFER_MAX_FRAME
            || !is_shared_transfer_binary(raw)
        {
            return Err("invalid shared transfer binary envelope");
        }
        let binding_id =
            Uuid::from_slice(&raw[8..PREFIX]).map_err(|_| "invalid shared transfer binding ID")?;
        if binding_id.is_nil() {
            return Err("invalid shared transfer binding ID");
        }
        let chunk = FileTransferBinaryChunk::decode_with_capacity(&raw[PREFIX..], true)?;
        Ok(Self { binding_id, chunk })
    }
    pub fn matches(&self, binding: &SharedTransferBinding) -> bool {
        self.binding_id == binding.binding_id
            && binding.matches_context(&self.chunk.context)
            && binding.matches_kind(self.chunk.kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{AccessGrant, AccessMode};

    fn fixture(role: FileTransferRole) -> (SharedTransferBinding, FileTransferContext) {
        let stamp = FamilyStamp {
            device_id: Uuid::new_v4(),
            access_grant: AccessGrant::new(
                AccessMode::FullCurrentAccountV1,
                Uuid::new_v4(),
                1,
                "a".repeat(64),
            )
            .unwrap(),
            session_generation: Uuid::new_v4(),
        };
        let binding = SharedTransferBinding {
            consent: SharedDeviceConsent {
                device_id: stamp.device_id,
                owner_account_id: Uuid::new_v4(),
                space_id: Uuid::new_v4(),
                share_epoch: Uuid::new_v4(),
                local_consent_id: Uuid::new_v4(),
                access_grant: stamp.access_grant.clone(),
            },
            actor: RuntimeFamilyAuthority {
                account_id: Uuid::new_v4(),
                client_id_digest: [9; 32],
                oauth_family_id: Uuid::new_v4(),
            },
            stamp: stamp.clone(),
            member_epoch: Uuid::new_v4(),
            transfer_id: Uuid::from_u128(1),
            role,
            binding_id: Uuid::new_v4(),
        };
        let context = FileTransferContext {
            device_id: stamp.device_id,
            access_grant: stamp.access_grant,
            session_generation: stamp.session_generation,
            transfer_id: binding.transfer_id,
            request_id: Uuid::from_u128(2),
        };
        (binding, context)
    }

    #[test]
    fn exact_delegated_control_and_binary_never_fall_back() {
        let (binding, context) = fixture(FileTransferRole::Source);
        let frame = SharedTransferFrame::Request {
            binding: binding.clone(),
            request: FileTransferRequest::new(
                context.clone(),
                FileTransferOperation::OpenRead {
                    path: "fixture".into(),
                },
            ),
        };
        let raw = serde_json::to_vec(&frame).unwrap();
        assert_eq!(parse_shared_transfer_frame(&raw).unwrap(), frame);
        assert!(serde_json::from_slice::<FileTransferRequest>(&raw).is_err());

        let data = SharedTransferBinaryChunk::encode(
            FileTransferBinaryKind::ReadChunk,
            &binding,
            &context,
            0,
            b"fixture",
        )
        .unwrap();
        assert!(is_shared_transfer_binary(&data));
        assert!(FileTransferBinaryChunk::decode_with_capacity(&data, true).is_err());
        let parsed = SharedTransferBinaryChunk::decode(&data).unwrap();
        assert!(parsed.matches(&binding));
        assert_eq!(parsed.chunk.payload, b"fixture");
        let mut wrong = binding.clone();
        wrong.binding_id = Uuid::new_v4();
        assert!(!parsed.matches(&wrong));
        wrong = binding.clone();
        wrong.stamp.session_generation = Uuid::new_v4();
        assert!(!parsed.matches(&wrong));
        assert!(
            SharedTransferBinaryChunk::encode(
                FileTransferBinaryKind::WriteChunk,
                &binding,
                &context,
                0,
                b"fixture"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_owner_impersonation_and_unsupported_direct_or_overwrite() {
        let (mut binding, _) = fixture(FileTransferRole::Destination);
        assert!(binding.matches_operation(&FileTransferOperation::Cancel));
        assert!(!binding.matches_operation(&FileTransferOperation::DirectAbort));
        assert!(
            !binding.matches_operation(&FileTransferOperation::OpenWrite {
                path: "fixture".into(),
                size: 1,
                sha256: "a".repeat(64),
                overwrite: true,
            })
        );
        assert!(
            !binding.matches_operation(&FileTransferOperation::OpenRead {
                path: "fixture".into()
            })
        );
        binding.actor.account_id = binding.consent.owner_account_id;
        assert!(!binding.valid());
    }
}
