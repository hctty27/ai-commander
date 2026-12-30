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
