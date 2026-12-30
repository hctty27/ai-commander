//! Additive authenticated runtime family ownership and bounded retention vocabulary.
//! A wire frame is NOT an authorization proof. Only the current authenticated
//! device session and current durable OAuth family/grant may establish a lease.
use crate::wire::{
    AccessGrant, FullRuntimeJob, FullRuntimeReply, FullRuntimeStamp, canonical_device_secret,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fmt};
use uuid::Uuid;

pub const RUNTIME_FAMILY_LEASE_HEADER: &str = "x-aic-runtime-family-lease";
pub const RUNTIME_FAMILY_LEASE_VERSION: &str = "runtime_family_lease_v1";
pub const FAMILY_LEASE_SECS: u64 = 30;
pub const FAMILY_RENEW_INTERVAL_SECS: u64 = 10;
/// A wire batch bound, not a total family-context/admission limit.
pub const FAMILY_RESUME_BATCH: usize = 16;
pub const FAMILY_CONTROL_MAX_FRAME: usize = 64 * 1024;
/// Preserve the existing logical data-frame limit with bounded wrapper headroom.
pub const FAMILY_DATA_MAX_FRAME: usize = crate::wire::FULL_RUNTIME_MAX_FRAME + 4096;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyStamp {
    pub device_id: Uuid,
    pub access_grant: AccessGrant,
    pub session_generation: Uuid,
}
impl FamilyStamp {
    pub fn from_stamp(stamp: &FullRuntimeStamp) -> Self {
        Self {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
        }
    }
    pub fn valid(&self) -> bool {
        !self.device_id.is_nil() && !self.session_generation.is_nil()
    }
    pub fn matches(&self, stamp: &FullRuntimeStamp) -> bool {
        self.valid() && self == &Self::from_stamp(stamp)
    }
    pub fn same_device_grant(&self, other: &Self) -> bool {
        self.valid()
            && other.valid()
            && self.device_id == other.device_id
            && self.access_grant == other.access_grant
    }
    pub fn matches_job(&self, job: &FullRuntimeJob) -> bool {
        self.valid()
            && self.device_id == job.device_id
            && self.access_grant == job.access_grant
            && self.session_generation == job.session_generation
            && !job.id.is_nil()
            && !job.tool.is_empty()
            && job.args.is_object()
    }
    pub fn matches_reply(&self, id: Uuid, reply: &FullRuntimeReply) -> bool {
        self.valid()
            && !id.is_nil()
            && id == reply.id
            && self.device_id == reply.device_id
            && self.access_grant == reply.access_grant
            && self.session_generation == reply.session_generation
            && reply.result.is_object()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeFamilyAuthority {
    pub account_id: Uuid,
    pub client_id_digest: [u8; 32],
    pub oauth_family_id: Uuid,
}
impl RuntimeFamilyAuthority {
    pub fn valid(&self) -> bool {
        !self.account_id.is_nil()
            && !self.oauth_family_id.is_nil()
            && self.client_id_digest != [0; 32]
    }
    pub fn client_digest(client_id: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"aic-runtime-family-client-v1\0");
        h.update(client_id.as_bytes());
        h.finalize().into()
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyLeaseBinding {
    pub stamp: FamilyStamp,
    pub authority: RuntimeFamilyAuthority,
    pub lease_id: Uuid,
    pub retention_nonce: String,
}
impl fmt::Debug for FamilyLeaseBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FamilyLeaseBinding")
            .field("stamp", &self.stamp)
            .field("authority", &self.authority)
            .field("lease_id", &self.lease_id)
            .field("retention_nonce", &"[redacted]")
            .finish()
    }
}
impl FamilyLeaseBinding {
    pub fn valid(&self) -> bool {
        self.stamp.valid()
            && self.authority.valid()
            && !self.lease_id.is_nil()
            && canonical_device_secret(&self.retention_nonce)
    }
    pub fn matches(&self, stamp: &FullRuntimeStamp) -> bool {
        self.valid() && self.stamp.matches(stamp)
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyResumeOffer {
    pub previous: FamilyLeaseBinding,
    pub next_nonce: String,
    pub last_job_sequence: u64,
    pub last_renewal_sequence: u64,
}
impl fmt::Debug for FamilyResumeOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FamilyResumeOffer")
            .field("previous", &self.previous)
            .field("next_nonce", &"[redacted]")
            .field("last_job_sequence", &self.last_job_sequence)
            .field("last_renewal_sequence", &self.last_renewal_sequence)
            .finish()
    }
}
impl FamilyResumeOffer {
    pub fn valid_for(&self, current: &FamilyStamp) -> bool {
        self.previous.valid()
            && self.previous.stamp.same_device_grant(current)
            && self.previous.stamp.session_generation != current.session_generation
            && canonical_device_secret(&self.next_nonce)
            && self.next_nonce != self.previous.retention_nonce
    }
    pub fn rebound(&self, current: &FamilyStamp) -> Option<FamilyLeaseBinding> {
        self.valid_for(current).then(|| FamilyLeaseBinding {
            stamp: current.clone(),
            authority: self.previous.authority.clone(),
            lease_id: self.previous.lease_id,
            retention_nonce: self.next_nonce.clone(),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FamilyOpenRejection {
    Capacity,
    SharedAuthorization,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FamilyOperation {
    Renew,
    Withdraw,
    Job,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum RuntimeFamilyFrame {
    #[serde(rename = "runtime_family_open_v1")]
    Open {
        stamp: FamilyStamp,
        authority: RuntimeFamilyAuthority,
        lease_id: Uuid,
        open_sequence: u64,
    },
    #[serde(rename = "runtime_family_opened_v1")]
    Opened {
        lease: FamilyLeaseBinding,
        open_sequence: u64,
    },
    #[serde(rename = "runtime_family_open_rejected_v1")]
    OpenRejected {
        stamp: FamilyStamp,
        authority: RuntimeFamilyAuthority,
        lease_id: Uuid,
        open_sequence: u64,
        reason: FamilyOpenRejection,
    },
    #[serde(rename = "runtime_family_renew_v1")]
    Renew {
        lease: FamilyLeaseBinding,
        renewal_sequence: u64,
    },
    #[serde(rename = "runtime_family_renewed_v1")]
    Renewed {
        lease: FamilyLeaseBinding,
        renewal_sequence: u64,
    },
    #[serde(rename = "runtime_family_withdraw_v1")]
    Withdraw { lease: FamilyLeaseBinding },
    #[serde(rename = "runtime_family_withdrawn_v1")]
    Withdrawn { lease: FamilyLeaseBinding },
    #[serde(rename = "runtime_family_unavailable_v1")]
    Unavailable {
        lease: FamilyLeaseBinding,
        operation: FamilyOperation,
        sequence: Option<u64>,
    },
    #[serde(rename = "runtime_family_job_v1")]
    Job {
        lease: FamilyLeaseBinding,
        job_sequence: u64,
        job: FullRuntimeJob,
    },
    #[serde(rename = "runtime_family_reply_v1")]
    Reply {
        lease: FamilyLeaseBinding,
        job_sequence: u64,
        reply: FullRuntimeReply,
    },
    #[serde(rename = "runtime_family_resume_offer_v1")]
    ResumeOffer {
        stamp: FamilyStamp,
        batch_sequence: u64,
        last: bool,
        offers: Vec<FamilyResumeOffer>,
    },
    #[serde(rename = "runtime_family_resume_decision_v1")]
    ResumeDecision {
        stamp: FamilyStamp,
        batch_sequence: u64,
        last: bool,
        accepted: Vec<FamilyResumeOffer>,
    },
    #[serde(rename = "runtime_family_resume_ready_v1")]
    ResumeReady {
        stamp: FamilyStamp,
        batch_sequence: u64,
        last: bool,
        accepted: Vec<FamilyResumeOffer>,
    },
}

fn valid_batch(stamp: &FamilyStamp, sequence: u64, items: &[FamilyResumeOffer]) -> bool {
    if !stamp.valid() || sequence == 0 || items.len() > FAMILY_RESUME_BATCH {
        return false;
    }
    let mut leases = HashSet::with_capacity(items.len());
    let mut authorities = HashSet::with_capacity(items.len());
    let mut nonces = HashSet::with_capacity(items.len());
    items.iter().all(|x| {
        x.valid_for(stamp)
            && leases.insert(x.previous.lease_id)
            && authorities.insert(&x.previous.authority)
            && nonces.insert(&x.next_nonce)
    })
}

impl RuntimeFamilyFrame {
    pub fn valid(&self) -> bool {
        match self {
            Self::Open {
                stamp,
                authority,
                lease_id,
                open_sequence,
            }
            | Self::OpenRejected {
                stamp,
                authority,
                lease_id,
                open_sequence,
                ..
            } => stamp.valid() && authority.valid() && !lease_id.is_nil() && *open_sequence > 0,
            Self::Opened {
                lease,
                open_sequence,
            } => lease.valid() && *open_sequence > 0,
            Self::Renew {
                lease,
                renewal_sequence,
            }
            | Self::Renewed {
                lease,
                renewal_sequence,
            } => lease.valid() && *renewal_sequence > 0,
            Self::Withdraw { lease } | Self::Withdrawn { lease } => lease.valid(),
            Self::Unavailable {
                lease,
                operation,
                sequence,
            } => {
                lease.valid()
                    && match operation {
                        FamilyOperation::Withdraw => sequence.is_none(),
                        FamilyOperation::Renew | FamilyOperation::Job => {
                            sequence.is_some_and(|v| v > 0)
                        }
                    }
            }
            Self::Job {
                lease,
                job_sequence,
                job,
            } => lease.valid() && *job_sequence > 0 && lease.stamp.matches_job(job),
            Self::Reply {
                lease,
                job_sequence,
                reply,
            } => lease.valid() && *job_sequence > 0 && lease.stamp.matches_reply(reply.id, reply),
            Self::ResumeOffer {
                stamp,
                batch_sequence,
                last,
                offers,
            } => (*last || !offers.is_empty()) && valid_batch(stamp, *batch_sequence, offers),
            Self::ResumeDecision {
                stamp,
                batch_sequence,
                accepted,
                ..
            }
            | Self::ResumeReady {
                stamp,
                batch_sequence,
                accepted,
                ..
            } => valid_batch(stamp, *batch_sequence, accepted),
        }
    }
    pub fn is_control(&self) -> bool {
        !matches!(self, Self::Job { .. } | Self::Reply { .. })
    }
}

/// Shape validation only. Consumers must still authenticate, match the exact
/// retained/current transcript, enforce monotonic sequences and local expiry.
pub fn parse_runtime_family_frame(raw: &[u8]) -> Result<RuntimeFamilyFrame, &'static str> {
    if raw.len() > FAMILY_DATA_MAX_FRAME {
        return Err("runtime family frame too large");
    }
    let f: RuntimeFamilyFrame =
        serde_json::from_slice(raw).map_err(|_| "invalid runtime family frame")?;
    if (f.is_control() && raw.len() > FAMILY_CONTROL_MAX_FRAME) || !f.valid() {
        return Err("invalid runtime family binding");
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{AccessMode, secret};
    use serde_json::json;

    fn stamp() -> FamilyStamp {
        FamilyStamp {
            device_id: Uuid::new_v4(),
            access_grant: AccessGrant::new(
                AccessMode::FullCurrentAccountV1,
                Uuid::new_v4(),
                1,
                "ab".repeat(32),
            )
            .unwrap(),
            session_generation: Uuid::new_v4(),
        }
    }
    fn lease() -> FamilyLeaseBinding {
        FamilyLeaseBinding {
            stamp: stamp(),
            authority: RuntimeFamilyAuthority {
                account_id: Uuid::new_v4(),
                client_id_digest: RuntimeFamilyAuthority::client_digest("example"),
                oauth_family_id: Uuid::new_v4(),
            },
            lease_id: Uuid::new_v4(),
            retention_nonce: secret(),
        }
    }
    fn offer(previous: FamilyLeaseBinding) -> FamilyResumeOffer {
        FamilyResumeOffer {
            previous,
            next_nonce: secret(),
            last_job_sequence: 7,
            last_renewal_sequence: 3,
        }
    }
    #[test]
    fn strict_exact_binding_sequences_and_resume_shape() {
        let l = lease();
        let valid = RuntimeFamilyFrame::Renew {
            lease: l.clone(),
            renewal_sequence: 1,
        };
        let raw = serde_json::to_vec(&valid).unwrap();
        assert!(parse_runtime_family_frame(&raw).is_ok());
        assert!(
            RuntimeFamilyFrame::Renew {
                lease: l.clone(),
                renewal_sequence: 0
            }
            .valid()
                == false
        );
        assert!(!format!("{l:?}").contains(&l.retention_nonce));
        let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        value["unexpected"] = json!(true);
        assert!(parse_runtime_family_frame(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut bad = l.clone();
        bad.retention_nonce.push('=');
        assert!(!bad.valid());
        let mut current = l.stamp.clone();
        current.session_generation = Uuid::new_v4();
        let o = offer(l.clone());
        assert!(o.valid_for(&current));
        assert!(!o.valid_for(&l.stamp));
        let mut other = current.clone();
        other.device_id = Uuid::new_v4();
        assert!(!o.valid_for(&other));
        let rebound = o.rebound(&current).unwrap();
        assert_eq!(rebound.authority, l.authority);
        assert_eq!(rebound.lease_id, l.lease_id);
        assert_ne!(rebound.retention_nonce, l.retention_nonce);
        assert!(
            RuntimeFamilyFrame::ResumeOffer {
                stamp: current.clone(),
                batch_sequence: 1,
                last: true,
                offers: vec![o.clone()]
            }
            .valid()
        );
        assert!(
            !RuntimeFamilyFrame::ResumeOffer {
                stamp: current.clone(),
                batch_sequence: 1,
                last: true,
                offers: vec![o.clone(), o.clone()]
            }
            .valid()
        );
        assert!(
            !RuntimeFamilyFrame::ResumeOffer {
                stamp: current.clone(),
                batch_sequence: 1,
                last: false,
                offers: vec![]
            }
            .valid()
        );
        assert!(
            RuntimeFamilyFrame::ResumeDecision {
                stamp: current,
                batch_sequence: 1,
                last: false,
                accepted: vec![]
            }
            .valid()
        );
    }
    #[test]
    fn job_cannot_claim_other_device_generation_or_grant() {
        let l = lease();
        let job = |stamp: &FamilyStamp| FullRuntimeJob {
            device_id: stamp.device_id,
            access_grant: stamp.access_grant.clone(),
            session_generation: stamp.session_generation,
            id: Uuid::new_v4(),
            tool: "read_file".into(),
            args: json!({"path":"example"}),
        };
        assert!(
            RuntimeFamilyFrame::Job {
                lease: l.clone(),
                job_sequence: 2,
                job: job(&l.stamp)
            }
            .valid()
        );
        let mut other = l.stamp.clone();
        other.session_generation = Uuid::new_v4();
        assert!(
            !RuntimeFamilyFrame::Job {
                lease: l.clone(),
                job_sequence: 2,
                job: job(&other)
            }
            .valid()
        );
        assert!(
            !RuntimeFamilyFrame::Job {
                lease: l.clone(),
                job_sequence: 0,
                job: job(&l.stamp)
            }
            .valid()
        );
        assert!(
            !RuntimeFamilyFrame::Unavailable {
                lease: l,
                operation: FamilyOperation::Withdraw,
                sequence: Some(1)
            }
            .valid()
        );
    }
}
