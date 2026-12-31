//! Additive shared-space wire contract. Structural validity never proves
//! consent. A native local receipt and fresh Cloud authorization are both
//! mandatory; older Agent/Cloud versions must never fall back to owner access.
use crate::{
    runtime_family::{FamilyStamp, RuntimeFamilyAuthority},
    wire::AccessGrant,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const SHARED_SPACE_HEADER: &str = "x-aic-shared-space";
pub const SHARED_SPACE_VERSION: &str = "shared_space_v1";

// Additive negotiation on the authenticated full-runtime WSS. A request
// advertises the Agent capability; the Cloud's response carries the actual
// tenant owner of the device credential. A body, client claim, legacy
// connection or ambiguous/malformed response cannot negotiate this mode.
pub const OWNER_MANAGED_SHARING_HEADER: &str = "x-aic-owner-managed-sharing";
pub const OWNER_MANAGED_SHARING_VERSION: &str = "owner_managed_sharing_v1";

pub fn owner_managed_sharing_echo(owner: Uuid) -> Option<String> {
    (!owner.is_nil()).then(|| format!("{OWNER_MANAGED_SHARING_VERSION}/{owner}"))
}

pub fn parse_owner_managed_sharing_echo(value: &str) -> Option<Uuid> {
    let (version, owner) = value.split_once('/')?;
    if version != OWNER_MANAGED_SHARING_VERSION {
        return None;
    }
    let parsed = Uuid::parse_str(owner).ok()?;
    (!parsed.is_nil() && owner == parsed.to_string()).then_some(parsed)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedDeviceConsent {
    pub device_id: Uuid,
    pub owner_account_id: Uuid,
    pub space_id: Uuid,
    pub share_epoch: Uuid,
    pub local_consent_id: Uuid,
    pub access_grant: AccessGrant,
}
impl SharedDeviceConsent {
    pub fn valid(&self) -> bool {
        !self.device_id.is_nil()
            && !self.owner_account_id.is_nil()
            && !self.space_id.is_nil()
            && !self.share_epoch.is_nil()
            && !self.local_consent_id.is_nil()
    }

    pub fn matches_device(&self, stamp: &FamilyStamp) -> bool {
        self.valid()
            && stamp.valid()
            && self.device_id == stamp.device_id
            && self.access_grant == stamp.access_grant
    }
}

/// The Cloud may request a one-time local decision, never manufacture it.
/// The native UI displays the exact space name and existing OS privilege scope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedSpaceConsentRequest {
    pub request_id: Uuid,
    pub owner_account_id: Uuid,
    pub space_id: Uuid,
    pub space_name: String,
    pub share_epoch: Uuid,
    pub stamp: FamilyStamp,
}

impl SharedSpaceConsentRequest {
    pub fn valid(&self) -> bool {
        !self.request_id.is_nil()
            && !self.owner_account_id.is_nil()
            && !self.space_id.is_nil()
            && !self.share_epoch.is_nil()
            && self.stamp.valid()
            && !self.space_name.trim().is_empty()
            && self.space_name.chars().count() <= 80
            && !self.space_name.chars().any(char::is_control)
    }

    pub fn matches_consent(&self, consent: &SharedDeviceConsent) -> bool {
        self.valid()
            && consent.matches_device(&self.stamp)
            && consent.owner_account_id == self.owner_account_id
            && consent.space_id == self.space_id
            && consent.share_epoch == self.share_epoch
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum SharedSpaceConsentDecision {
    #[serde(rename = "shared_space_consent_approved_v1")]
    Approved {
        request_id: Uuid,
        consent: SharedDeviceConsent,
    },
    #[serde(rename = "shared_space_consent_declined_v1")]
    Declined { request_id: Uuid },
    #[serde(rename = "shared_space_consent_revoked_v1")]
    Revoked { consent: SharedDeviceConsent },
}

impl SharedSpaceConsentDecision {
    pub fn matches_request(&self, request: &SharedSpaceConsentRequest) -> bool {
        request.valid()
            && match self {
                Self::Approved {
                    request_id,
                    consent,
                } => *request_id == request.request_id && request.matches_consent(consent),
                Self::Declined { request_id } => *request_id == request.request_id,
                Self::Revoked { .. } => false,
            }
    }
}

// A delegated actor always retains their original identity/family. The owner
// identity is only part of the share binding, never a substitute credential.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedFamilyBinding {
    pub stamp: FamilyStamp,
    pub consent: SharedDeviceConsent,
    pub actor: RuntimeFamilyAuthority,
    pub member_epoch: Uuid,
    pub lease_id: Uuid,
}
impl SharedFamilyBinding {
    pub fn valid(&self) -> bool {
        self.consent.matches_device(&self.stamp)
            && self.actor.valid()
            && self.actor.account_id != self.consent.owner_account_id
            && !self.member_epoch.is_nil()
            && !self.lease_id.is_nil()
    }

    // Native callers compare the locally persisted receipt and current
    // authenticated session, not a receipt merely echoed from the relay.
    pub fn matches_local(&self, local: &SharedDeviceConsent, current: &FamilyStamp) -> bool {
        self.valid() && self.consent == *local && self.stamp == *current
    }

    // Revocation of one member/space must not invalidate unrelated leases.
    // An owner can invalidate a complete share by exact share epoch separately.
    pub fn matches_member_revocation(
        &self,
        space_id: Uuid,
        share_epoch: Uuid,
        actor_account: Uuid,
        member_epoch: Uuid,
    ) -> bool {
        self.valid()
            && self.consent.space_id == space_id
            && self.consent.share_epoch == share_epoch
            && self.actor.account_id == actor_account
            && self.member_epoch == member_epoch
    }

    pub fn matches_share_revocation(&self, space_id: Uuid, share_epoch: Uuid) -> bool {
        self.valid() && self.consent.space_id == space_id && self.consent.share_epoch == share_epoch
    }
}

// Deliberately separate from the existing runtime family Open. A receiver
// which has not negotiated and implemented this protocol cannot admit it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum SharedSpaceFrame {
    #[serde(rename = "shared_space_open_v1")]
    Open {
        binding: SharedFamilyBinding,
        sequence: u64,
    },
    #[serde(rename = "shared_space_withdraw_v1")]
    Withdraw { binding: SharedFamilyBinding },
    #[serde(rename = "shared_space_revoke_member_v1")]
    RevokeMember {
        consent: SharedDeviceConsent,
        stamp: FamilyStamp,
        account_id: Uuid,
        member_epoch: Uuid,
    },
}
impl SharedSpaceFrame {
    pub fn valid(&self) -> bool {
        match self {
            Self::Open { binding, sequence } => binding.valid() && *sequence > 0,
            Self::Withdraw { binding } => binding.valid(),
            Self::RevokeMember {
                consent,
                stamp,
                account_id,
                member_epoch,
            } => {
                consent.matches_device(stamp)
                    && !account_id.is_nil()
                    && *account_id != consent.owner_account_id
                    && !member_epoch.is_nil()
            }
        }
    }
}

/// Authenticated device-local consent control. The Cloud polls only exact
/// durable share requests, never sends a command to fake local confirmation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum SharedConsentFrame {
    #[serde(rename = "shared_consent_probe_v1")]
    Probe {
        request: SharedSpaceConsentRequest,
        expected: Option<SharedDeviceConsent>,
    },
    #[serde(rename = "shared_consent_status_v1")]
    Status {
        request_id: Uuid,
        decision: Option<SharedSpaceConsentDecision>,
    },
    #[serde(rename = "shared_consent_cancel_v1")]
    Cancel { request: SharedSpaceConsentRequest },
    #[serde(rename = "shared_consent_cancelled_v1")]
    Cancelled {
        request_id: Uuid,
        stamp: FamilyStamp,
    },
    #[serde(rename = "shared_consent_revoke_member_v1")]
    RevokeMember {
        consent: SharedDeviceConsent,
        stamp: FamilyStamp,
        account_id: Uuid,
        member_epoch: Uuid,
    },
    #[serde(rename = "shared_consent_member_revoked_v1")]
    MemberRevoked {
        consent: SharedDeviceConsent,
        stamp: FamilyStamp,
        account_id: Uuid,
        member_epoch: Uuid,
    },
    #[serde(rename = "shared_consent_revoke_v1")]
    Revoke {
        consent: SharedDeviceConsent,
        stamp: FamilyStamp,
    },
    #[serde(rename = "shared_consent_revoked_v1")]
    Revoked { consent: SharedDeviceConsent },
    #[serde(rename = "shared_consent_local_revoke_poll_v1")]
    LocalRevokePoll { stamp: FamilyStamp },
    #[serde(rename = "shared_consent_local_revoke_none_v1")]
    LocalRevokeNone { stamp: FamilyStamp },
    #[serde(rename = "shared_consent_local_revoke_v1")]
    LocalRevoke {
        consent: SharedDeviceConsent,
        stamp: FamilyStamp,
    },
    #[serde(rename = "shared_consent_local_revoke_ack_v1")]
    LocalRevokeAck {
        consent: SharedDeviceConsent,
        stamp: FamilyStamp,
    },
}

impl SharedConsentFrame {
    pub fn valid(&self) -> bool {
        match self {
            Self::Probe { request, expected } => {
                request.valid()
                    && expected
                        .as_ref()
                        .is_none_or(|receipt| request.matches_consent(receipt))
            }
            Self::Status {
                request_id,
                decision,
            } => {
                !request_id.is_nil()
                    && decision.as_ref().is_none_or(|d| match d {
                        SharedSpaceConsentDecision::Approved {
                            request_id: echoed,
                            consent,
                        } => echoed == request_id && consent.valid(),
                        SharedSpaceConsentDecision::Declined { request_id: echoed } => {
                            echoed == request_id
                        }
                        SharedSpaceConsentDecision::Revoked { consent } => consent.valid(),
                    })
            }
            Self::Cancel { request } => request.valid(),
            Self::Cancelled { request_id, stamp } => !request_id.is_nil() && stamp.valid(),
            Self::RevokeMember {
                consent,
                stamp,
                account_id,
                member_epoch,
            }
            | Self::MemberRevoked {
                consent,
                stamp,
                account_id,
                member_epoch,
            } => {
                consent.matches_device(stamp)
                    && !account_id.is_nil()
                    && *account_id != consent.owner_account_id
                    && !member_epoch.is_nil()
            }
            Self::LocalRevokePoll { stamp } | Self::LocalRevokeNone { stamp } => stamp.valid(),
            Self::Revoke { consent, stamp }
            | Self::LocalRevoke { consent, stamp }
            | Self::LocalRevokeAck { consent, stamp } => consent.matches_device(stamp),
            Self::Revoked { consent } => consent.valid(),
        }
    }
}

pub fn parse_shared_consent(raw: &[u8]) -> Result<SharedConsentFrame, &'static str> {
    if raw.len() > crate::runtime_family::FAMILY_CONTROL_MAX_FRAME {
        return Err("shared consent frame too large");
    }
    let frame: SharedConsentFrame =
        serde_json::from_slice(raw).map_err(|_| "invalid shared consent frame")?;
    if !frame.valid() {
        return Err("invalid shared consent frame");
    }
    Ok(frame)
}

/// Retain existing family job/lease semantics, with a mandatory distinct
/// envelope carrying the member's actual authorization and local receipt.
/// A naked owner RuntimeFamilyFrame is never a delegated frame.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedRuntimeEnvelope {
    pub shared: SharedFamilyBinding,
    pub frame: crate::runtime_family::RuntimeFamilyFrame,
}

impl SharedRuntimeEnvelope {
    pub fn valid(&self) -> bool {
        use crate::runtime_family::RuntimeFamilyFrame as Frame;
        if !self.shared.valid() || !self.frame.valid() {
            return false;
        }
        let matches = |lease: &crate::runtime_family::FamilyLeaseBinding| {
            lease.stamp == self.shared.stamp
                && lease.authority == self.shared.actor
                && lease.lease_id == self.shared.lease_id
        };
        match &self.frame {
            Frame::Open {
                stamp,
                authority,
                lease_id,
                ..
            }
            | Frame::OpenRejected {
                stamp,
                authority,
                lease_id,
                ..
            } => {
                stamp == &self.shared.stamp
                    && authority == &self.shared.actor
                    && *lease_id == self.shared.lease_id
            }
            Frame::Opened { lease, .. }
            | Frame::Renew { lease, .. }
            | Frame::Renewed { lease, .. }
            | Frame::Withdraw { lease }
            | Frame::Withdrawn { lease }
            | Frame::Unavailable { lease, .. }
            | Frame::Job { lease, .. }
            | Frame::Reply { lease, .. } => matches(lease),
            // No shared-family offline retention or implicit owner resume.
            Frame::ResumeOffer { .. }
            | Frame::ResumeDecision { .. }
            | Frame::ResumeReady { .. } => false,
        }
    }
}

pub fn parse_shared_runtime(raw: &[u8]) -> Result<SharedRuntimeEnvelope, &'static str> {
    // Identical logical job/reply limit; wrapper only adds bounded metadata.
    use crate::runtime_family::{FAMILY_CONTROL_MAX_FRAME, FAMILY_DATA_MAX_FRAME};
    if raw.len() > FAMILY_DATA_MAX_FRAME + 4096 {
        return Err("shared runtime frame too large");
    }
    let frame: SharedRuntimeEnvelope =
        serde_json::from_slice(raw).map_err(|_| "invalid shared runtime frame")?;
    if (frame.frame.is_control() && raw.len() > FAMILY_CONTROL_MAX_FRAME) || !frame.valid() {
        return Err("invalid shared runtime frame");
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::AccessMode;

    fn fixture() -> (SharedDeviceConsent, FamilyStamp, SharedFamilyBinding) {
        let grant = AccessGrant::new(
            AccessMode::FullCurrentAccountV1,
            Uuid::new_v4(),
            1,
            "a".repeat(64),
        )
        .unwrap();
        let consent = SharedDeviceConsent {
            device_id: Uuid::new_v4(),
            owner_account_id: Uuid::new_v4(),
            space_id: Uuid::new_v4(),
            share_epoch: Uuid::new_v4(),
            local_consent_id: Uuid::new_v4(),
            access_grant: grant.clone(),
        };
        let stamp = FamilyStamp {
            device_id: consent.device_id,
            access_grant: grant,
            session_generation: Uuid::new_v4(),
        };
        let binding = SharedFamilyBinding {
            stamp: stamp.clone(),
            consent: consent.clone(),
            actor: RuntimeFamilyAuthority {
                account_id: Uuid::new_v4(),
                client_id_digest: [5; 32],
                oauth_family_id: Uuid::new_v4(),
            },
            member_epoch: Uuid::new_v4(),
            lease_id: Uuid::new_v4(),
        };
        (consent, stamp, binding)
    }

    #[test]
    fn owner_managed_echo_is_exact_canonical_and_nonnil() {
        let owner = Uuid::new_v4();
        let valid = owner_managed_sharing_echo(owner).unwrap();
        assert_eq!(parse_owner_managed_sharing_echo(&valid), Some(owner));
        assert!(owner_managed_sharing_echo(Uuid::nil()).is_none());
        for invalid in [
            OWNER_MANAGED_SHARING_VERSION.to_owned(),
            format!("{OWNER_MANAGED_SHARING_VERSION}/{}", Uuid::nil()),
            format!("wrong/{owner}"),
            valid.to_ascii_uppercase(),
            format!("{valid}/suffix"),
            format!(" {valid}"),
            format!("{valid}, {valid}"),
        ] {
            assert_eq!(parse_owner_managed_sharing_echo(&invalid), None);
        }
    }

    #[test]
    fn local_revoke_frames_bind_exact_device_and_generation() {
        let (consent, stamp, _) = fixture();
        let poll = SharedConsentFrame::LocalRevokePoll {
            stamp: stamp.clone(),
        };
        let none = SharedConsentFrame::LocalRevokeNone {
            stamp: stamp.clone(),
        };
        assert!(parse_shared_consent(&serde_json::to_vec(&poll).unwrap()).is_ok());
        assert!(parse_shared_consent(&serde_json::to_vec(&none).unwrap()).is_ok());
        let frame = SharedConsentFrame::LocalRevoke {
            consent: consent.clone(),
            stamp: stamp.clone(),
        };
        let raw = serde_json::to_vec(&frame).unwrap();
        assert!(matches!(
            parse_shared_consent(&raw).unwrap(),
            SharedConsentFrame::LocalRevoke { consent: c, stamp: s } if c == consent && s == stamp
        ));
        let mut wrong = stamp.clone();
        wrong.device_id = Uuid::new_v4();
        let ack = SharedConsentFrame::LocalRevokeAck {
            consent: consent.clone(),
            stamp: wrong,
        };
        assert!(!ack.valid());
        let ack = SharedConsentFrame::LocalRevokeAck { consent, stamp };
        assert!(parse_shared_consent(&serde_json::to_vec(&ack).unwrap()).is_ok());
    }

    #[test]
    fn requires_exact_local_consent_actor_and_session() {
        let (local, stamp, binding) = fixture();
        assert!(binding.matches_local(&local, &stamp));
        let mut altered = binding.clone();
        altered.consent.local_consent_id = Uuid::new_v4();
        assert!(!altered.matches_local(&local, &stamp));
        altered = binding.clone();
        altered.actor.account_id = local.owner_account_id;
        assert!(!altered.valid());
        altered = binding.clone();
        altered.stamp.session_generation = Uuid::new_v4();
        assert!(!altered.matches_local(&local, &stamp));
        altered = binding.clone();
        altered.consent.share_epoch = Uuid::new_v4();
        assert!(!altered.matches_local(&local, &stamp));
    }

    #[test]
    fn revoke_exact_member_or_share_without_affecting_sibling() {
        let (local, _, binding) = fixture();
        assert!(binding.matches_member_revocation(
            local.space_id,
            local.share_epoch,
            binding.actor.account_id,
            binding.member_epoch
        ));
        assert!(!binding.matches_member_revocation(
            local.space_id,
            local.share_epoch,
            binding.actor.account_id,
            Uuid::new_v4()
        ));
        assert!(binding.matches_share_revocation(local.space_id, local.share_epoch));
        assert!(!binding.matches_share_revocation(Uuid::new_v4(), local.share_epoch));
        assert!(!binding.matches_share_revocation(local.space_id, Uuid::new_v4()));
    }

    #[test]
    fn delegated_envelope_cannot_be_downgraded_or_change_actor() {
        use crate::runtime_family::RuntimeFamilyFrame;
        let (_, _, binding) = fixture();
        let envelope = SharedRuntimeEnvelope {
            frame: RuntimeFamilyFrame::Open {
                stamp: binding.stamp.clone(),
                authority: binding.actor.clone(),
                lease_id: binding.lease_id,
                open_sequence: 1,
            },
            shared: binding,
        };
        let raw = serde_json::to_vec(&envelope).unwrap();
        assert!(parse_shared_runtime(&raw).is_ok());
        assert!(crate::runtime_family::parse_runtime_family_frame(&raw).is_err());
        let mut wrong = serde_json::to_value(envelope).unwrap();
        wrong["shared"]["actor"]["account_id"] = serde_json::json!(Uuid::new_v4());
        assert!(parse_shared_runtime(&serde_json::to_vec(&wrong).unwrap()).is_err());
    }

    #[test]
    fn separate_frame_cannot_be_parsed_as_owned_runtime_open() {
        let (_, _, binding) = fixture();
        let frame = SharedSpaceFrame::Open {
            binding,
            sequence: 1,
        };
        assert!(frame.valid());
        let wire = serde_json::to_value(&frame).unwrap();
        assert!(
            serde_json::from_value::<crate::runtime_family::RuntimeFamilyFrame>(wire.clone())
                .is_err()
        );
        let mut extra = wire;
        extra["owner_credential"] = serde_json::json!("not accepted");
        assert!(serde_json::from_value::<SharedSpaceFrame>(extra).is_err());
    }
}
