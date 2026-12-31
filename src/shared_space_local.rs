//! Native shared-device consent and lease admission state machine. This is
//! intentionally not registered as a remote tool. The local UI/CLI and
//! authenticated runtime must integrate it before advertising the capability.
use crate::agent_state::OsUserPairRecord;
use ai_commander_protocol::{
    runtime_family::FamilyStamp,
    shared_space::{
        SharedDeviceConsent, SharedFamilyBinding, SharedSpaceConsentDecision,
        SharedSpaceConsentRequest,
    },
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalShareReceipt {
    version: u32,
    pairing_commitment: [u8; 32],
    space_name: String,
    consent: SharedDeviceConsent,
}
impl LocalShareReceipt {
    pub fn consent(&self) -> &SharedDeviceConsent {
        &self.consent
    }
    pub fn space_name(&self) -> &str {
        &self.space_name
    }

    pub(crate) fn valid_for(&self, pair: &OsUserPairRecord) -> bool {
        self.version == 1
            && !self.space_name.trim().is_empty()
            && self.space_name.chars().count() <= 80
            && !self.space_name.chars().any(char::is_control)
            && self.consent.valid()
            && self.consent.device_id == pair.device_id()
            && &self.consent.access_grant == pair.access_grant()
            && pair
                .shared_space_pairing_commitment()
                .is_ok_and(|v| v == self.pairing_commitment)
    }
}

type ShareKey = (Uuid, Uuid);
type MemberKey = (Uuid, Uuid, Uuid, Uuid);

/// State must be scoped to one exact authenticated generation. Persist receipts
/// through the private native install state only, before returning consent.
/// Do not persist or carry delegated leases across disconnection.
#[derive(Default)]
pub struct NativeShareState {
    receipts: HashMap<ShareKey, LocalShareReceipt>,
    revoked: HashSet<ShareKey>,
    closed_members: HashSet<MemberKey>,
    active: HashMap<Uuid, SharedFamilyBinding>,
    seen: HashSet<Uuid>,
    last_sequence: u64,
    stamp: Option<FamilyStamp>,
}

pub struct LocalRevocation {
    pub cancel: Vec<Uuid>,
    pub persisted: bool,
}

impl NativeShareState {
    pub fn start(&mut self, current: FamilyStamp) -> Result<Vec<Uuid>> {
        ensure!(current.valid(), "invalid active session");
        if self.stamp.as_ref() == Some(&current) {
            return Ok(Vec::new());
        }
        let cancel = self.active.drain().map(|(id, _)| id).collect();
        self.closed_members.clear();
        self.seen.clear();
        self.last_sequence = 0;
        self.stamp = Some(current);
        Ok(cancel)
    }

    /// Old peers still require explicit per-space local confirmation.
    pub fn approve_locally(
        &mut self,
        pair: &OsUserPairRecord,
        request: &SharedSpaceConsentRequest,
        persist: impl FnOnce(&[LocalShareReceipt]) -> Result<()>,
    ) -> Result<SharedSpaceConsentDecision> {
        self.issue_receipt(pair, request, persist)
    }

    /// New peers can authorize sharing on behalf of the existing device
    /// owner. The owner comes solely from authenticated WSS negotiation,
    /// not request content. Persist the same native per-space receipt before
    /// acknowledging; this is never a direct remote invocation.
    pub(crate) fn approve_owner_managed(
        &mut self,
        pair: &OsUserPairRecord,
        owner: Uuid,
        request: &SharedSpaceConsentRequest,
        persist: impl FnOnce(&[LocalShareReceipt]) -> Result<()>,
    ) -> Result<SharedSpaceConsentDecision> {
        ensure!(
            !owner.is_nil()
                && request.owner_account_id == owner
                && request.request_id == request.share_epoch,
            "invalid owner-managed shared request"
        );
        self.issue_receipt(pair, request, persist)
    }

    fn issue_receipt(
        &mut self,
        pair: &OsUserPairRecord,
        request: &SharedSpaceConsentRequest,
        persist: impl FnOnce(&[LocalShareReceipt]) -> Result<()>,
    ) -> Result<SharedSpaceConsentDecision> {
        ensure!(
            request.valid()
                && self.stamp.as_ref() == Some(&request.stamp)
                && pair.device_id() == request.stamp.device_id
                && pair.access_grant() == &request.stamp.access_grant,
            "request does not match the current paired local device"
        );
        let key = (request.space_id, request.share_epoch);
        ensure!(!self.revoked.contains(&key), "revoked share epoch");
        if let Some(existing) = self.receipts.get(&key) {
            ensure!(
                existing.valid_for(pair) && request.matches_consent(&existing.consent),
                "share request identity changed"
            );
            return Ok(SharedSpaceConsentDecision::Approved {
                request_id: request.request_id,
                consent: existing.consent.clone(),
            });
        }
        let consent = SharedDeviceConsent {
            device_id: pair.device_id(),
            owner_account_id: request.owner_account_id,
            space_id: request.space_id,
            share_epoch: request.share_epoch,
            local_consent_id: Uuid::new_v4(),
            access_grant: pair.access_grant().clone(),
        };
        let receipt = LocalShareReceipt {
            version: 1,
            pairing_commitment: pair.shared_space_pairing_commitment()?,
            space_name: request.space_name.clone(),
            consent: consent.clone(),
        };
        let mut next = self.local_receipts();
        next.push(receipt.clone());
        persist(&next)?;
        self.receipts.insert(key, receipt);
        Ok(SharedSpaceConsentDecision::Approved {
            request_id: request.request_id,
            consent,
        })
    }

    pub fn existing_decision(
        &self,
        pair: &OsUserPairRecord,
        request: &SharedSpaceConsentRequest,
    ) -> Option<SharedSpaceConsentDecision> {
        let key = (request.space_id, request.share_epoch);
        let receipt = self.receipts.get(&key)?;
        if self.stamp.as_ref() != Some(&request.stamp)
            || !receipt.valid_for(pair)
            || !request.matches_consent(&receipt.consent)
        {
            return None;
        }
        Some(SharedSpaceConsentDecision::Approved {
            request_id: request.request_id,
            consent: receipt.consent.clone(),
        })
    }

    /// Exports private state for a protected native state writer (not wire).
    pub fn local_receipts(&self) -> Vec<LocalShareReceipt> {
        self.receipts.values().cloned().collect()
    }

    /// Restoring a receipt is not an activation or a lease. A future fresh
    /// Cloud authorization and exact-generation binding are still mandatory.
    pub fn restore_local(
        &mut self,
        pair: &OsUserPairRecord,
        receipt: LocalShareReceipt,
    ) -> Result<()> {
        let key = (receipt.consent.space_id, receipt.consent.share_epoch);
        ensure!(
            receipt.valid_for(pair)
                && !self.revoked.contains(&key)
                && !self.receipts.contains_key(&key),
            "invalid, stale or duplicate local shared-device receipt"
        );
        self.receipts.insert(key, receipt);
        Ok(())
    }

    /// Restore the durable user-local denial before accepting fresh shared
    /// leases; this is not an authorization and never affects owner work.
    pub fn restore_withdrawal(
        &mut self,
        pair: &OsUserPairRecord,
        receipt: &LocalShareReceipt,
    ) -> Result<()> {
        ensure!(receipt.valid_for(pair), "stale local share withdrawal");
        let key = (receipt.consent.space_id, receipt.consent.share_epoch);
        ensure!(
            self.receipts
                .get(&key)
                .is_none_or(|existing| existing == receipt),
            "conflicting local share withdrawal"
        );
        self.receipts.remove(&key);
        self.revoked.insert(key);
        Ok(())
    }

    pub fn has_receipts(&self) -> bool {
        !self.receipts.is_empty()
    }

    pub fn deny_all_active(&mut self) -> Vec<Uuid> {
        self.active.drain().map(|(id, _)| id).collect()
    }

    /// This is the native admission gate for a *fresh, authenticated* Cloud
    /// Open. It never substitutes the owner's account/client for the actor.
    pub fn open(
        &mut self,
        pair: &OsUserPairRecord,
        binding: SharedFamilyBinding,
        sequence: u64,
    ) -> Result<()> {
        let key = (binding.consent.space_id, binding.consent.share_epoch);
        let member = (key.0, key.1, binding.actor.account_id, binding.member_epoch);
        let current = self
            .stamp
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no active session"))?;
        let receipt = self
            .receipts
            .get(&key)
            .ok_or_else(|| anyhow::anyhow!("no local share consent"))?;
        ensure!(
            receipt.valid_for(pair)
                && binding.matches_local(&receipt.consent, current)
                && !self.revoked.contains(&key)
                && !self.closed_members.contains(&member)
                && sequence > self.last_sequence
                && !self.seen.contains(&binding.lease_id),
            "invalid, revoked or replayed delegated authorization"
        );
        self.last_sequence = sequence;
        self.seen.insert(binding.lease_id);
        self.active.insert(binding.lease_id, binding);
        Ok(())
    }

    /// Transfer handles use the same exact local receipt and current member
    /// epoch as delegated families, but own their separate native transfer
    /// identity and lifecycle. A receipt alone is never a runnable handle.
    pub fn permits_transfer(
        &self,
        pair: &OsUserPairRecord,
        binding: &ai_commander_protocol::shared_file_transfer::SharedTransferBinding,
    ) -> bool {
        let key = (binding.consent.space_id, binding.consent.share_epoch);
        let member = (key.0, key.1, binding.actor.account_id, binding.member_epoch);
        self.stamp.as_ref().is_some_and(|current| {
            self.receipts.get(&key).is_some_and(|receipt| {
                receipt.valid_for(pair)
                    && binding.matches_local(&receipt.consent, current)
                    && !self.revoked.contains(&key)
                    && !self.closed_members.contains(&member)
            })
        })
    }

    pub fn permits(&self, binding: &SharedFamilyBinding) -> bool {
        self.active.get(&binding.lease_id) == Some(binding)
    }

    pub fn withdraw(&mut self, binding: &SharedFamilyBinding) -> bool {
        if !self.permits(binding) {
            return false;
        }
        self.active.remove(&binding.lease_id);
        true
    }

    pub fn revoke_member(
        &mut self,
        consent: &SharedDeviceConsent,
        stamp: &FamilyStamp,
        account: Uuid,
        epoch: Uuid,
    ) -> Result<Vec<Uuid>> {
        let key = (consent.space_id, consent.share_epoch);
        ensure!(
            self.stamp.as_ref() == Some(stamp)
                && consent.matches_device(stamp)
                && self
                    .receipts
                    .get(&key)
                    .is_none_or(|receipt| &receipt.consent == consent)
                && !account.is_nil()
                && account != consent.owner_account_id
                && !epoch.is_nil(),
            "member revocation does not match local receipt"
        );
        self.closed_members.insert((key.0, key.1, account, epoch));
        let ids: Vec<_> = self
            .active
            .iter()
            .filter(|(_, binding)| binding.matches_member_revocation(key.0, key.1, account, epoch))
            .map(|(id, _)| *id)
            .collect();
        for id in &ids {
            self.active.remove(id);
        }
        Ok(ids)
    }

    /// Deny new work immediately, even if private state persistence fails.
    /// Cancel all returned work handles before acknowledging. When persistence
    /// fails, the integration must not acknowledge and must stay fail-closed.
    pub fn revoke_space(
        &mut self,
        consent: &SharedDeviceConsent,
        persist: impl FnOnce(&[LocalShareReceipt]) -> Result<()>,
    ) -> Result<LocalRevocation> {
        let key = (consent.space_id, consent.share_epoch);
        ensure!(
            self.stamp
                .as_ref()
                .is_some_and(|stamp| consent.matches_device(stamp))
                && self
                    .receipts
                    .get(&key)
                    .is_none_or(|receipt| &receipt.consent == consent),
            "space revocation does not match local receipt"
        );
        self.receipts.remove(&key);
        self.revoked.insert(key);
        let ids: Vec<_> = self
            .active
            .iter()
            .filter(|(_, binding)| binding.matches_share_revocation(key.0, key.1))
            .map(|(id, _)| *id)
            .collect();
        for id in &ids {
            self.active.remove(id);
        }
        let persisted = persist(&self.local_receipts()).is_ok();
        Ok(LocalRevocation {
            cancel: ids,
            persisted,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_commander_protocol::runtime_family::RuntimeFamilyAuthority;

    fn pair() -> OsUserPairRecord {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        serde_json::from_value(serde_json::json!({
            "version":1,
            "local_receipt":{"access_mode":"os-user","consent_version":1,
                "consent_subject":"uid:1000","cwd":"/tmp","relay_origin":"https://example.invalid"},
            "device_id":Uuid::new_v4(),
            "device_token":URL_SAFE_NO_PAD.encode([7;32]),
            "access_grant":{"mode":"full_current_account_v1","grant_id":Uuid::new_v4(),
                "epoch":1,"client_id_digest":"a".repeat(64)}
        }))
        .unwrap()
    }

    #[test]
    fn current_existing_pair_can_delegate_exact_owner_without_local_prompt() -> Result<()> {
        // Same v1 pairing structure as deployed old installations; no
        // receipt field migration/re-pairing is required.
        let different_pair = pair();
        let pair = pair();
        let mut state = NativeShareState::default();
        let stamp = FamilyStamp {
            device_id: pair.device_id(),
            access_grant: pair.access_grant().clone(),
            session_generation: Uuid::new_v4(),
        };
        state.start(stamp.clone())?;
        let owner = Uuid::new_v4();
        let first_epoch = Uuid::new_v4();
        let first = SharedSpaceConsentRequest {
            request_id: first_epoch,
            owner_account_id: owner,
            space_id: Uuid::new_v4(),
            space_name: "First space".into(),
            share_epoch: first_epoch,
            stamp: stamp.clone(),
        };
        let mut wrong = first.clone();
        wrong.owner_account_id = Uuid::new_v4();
        assert!(
            state
                .approve_owner_managed(&pair, owner, &wrong, |_| panic!("must not persist"))
                .is_err()
        );
        wrong = first.clone();
        wrong.stamp.session_generation = Uuid::new_v4();
        assert!(
            state
                .approve_owner_managed(&pair, owner, &wrong, |_| panic!("must not persist"))
                .is_err()
        );
        wrong = first.clone();
        wrong.request_id = Uuid::new_v4();
        assert!(
            state
                .approve_owner_managed(&pair, owner, &wrong, |_| panic!("must not persist"))
                .is_err()
        );
        assert!(
            state
                .approve_owner_managed(&different_pair, owner, &first, |_| panic!(
                    "must not persist"
                ))
                .is_err()
        );
        assert!(
            state
                .approve_owner_managed(&pair, owner, &first, |_| anyhow::bail!("write failed"))
                .is_err()
        );
        assert!(state.local_receipts().is_empty());

        let decision = state.approve_owner_managed(&pair, owner, &first, |receipts| {
            assert_eq!(receipts.len(), 1);
            assert!(receipts[0].valid_for(&pair));
            Ok(())
        })?;
        assert!(decision.matches_request(&first));
        let SharedSpaceConsentDecision::Approved { consent, .. } = decision.clone() else {
            unreachable!();
        };
        assert_eq!(
            state.approve_owner_managed(&pair, owner, &first, |_| panic!(
                "existing receipt must not rewrite"
            ))?,
            decision
        );

        let second_epoch = Uuid::new_v4();
        let second = SharedSpaceConsentRequest {
            request_id: second_epoch,
            share_epoch: second_epoch,
            space_id: Uuid::new_v4(),
            space_name: "Second space".into(),
            ..first.clone()
        };
        let approved = state.approve_owner_managed(&pair, owner, &second, |receipts| {
            assert_eq!(receipts.len(), 2);
            Ok(())
        })?;
        assert!(approved.matches_request(&second));
        let revoked = state.revoke_space(&consent, |receipts| {
            assert_eq!(receipts.len(), 1);
            Ok(())
        })?;
        assert!(revoked.persisted);
        assert!(
            state
                .approve_owner_managed(&pair, owner, &first, |_| panic!(
                    "revoked epoch cannot recreate"
                ))
                .is_err()
        );
        assert_eq!(state.existing_decision(&pair, &second), Some(approved));
        Ok(())
    }

    #[test]
    fn shared_state_requires_local_consent_and_exact_member_revocation() -> Result<()> {
        let pair = pair();
        let mut state = NativeShareState::default();
        let stamp = FamilyStamp {
            device_id: pair.device_id(),
            access_grant: pair.access_grant().clone(),
            session_generation: Uuid::new_v4(),
        };
        state.start(stamp.clone())?;
        let request = SharedSpaceConsentRequest {
            request_id: Uuid::new_v4(),
            owner_account_id: Uuid::new_v4(),
            space_id: Uuid::new_v4(),
            space_name: "Synthetic space".into(),
            share_epoch: Uuid::new_v4(),
            stamp: stamp.clone(),
        };
        let forged = SharedDeviceConsent {
            device_id: pair.device_id(),
            owner_account_id: request.owner_account_id,
            space_id: request.space_id,
            share_epoch: request.share_epoch,
            local_consent_id: Uuid::new_v4(),
            access_grant: pair.access_grant().clone(),
        };
        let mut binding = SharedFamilyBinding {
            stamp: stamp.clone(),
            consent: forged,
            actor: RuntimeFamilyAuthority {
                account_id: Uuid::new_v4(),
                client_id_digest: [8; 32],
                oauth_family_id: Uuid::new_v4(),
            },
            member_epoch: Uuid::new_v4(),
            lease_id: Uuid::new_v4(),
        };
        assert!(state.open(&pair, binding.clone(), 1).is_err());
        assert!(
            state
                .approve_locally(&pair, &request, |_| anyhow::bail!("write failed"))
                .is_err()
        );
        assert!(state.local_receipts().is_empty());
        let decision = state.approve_locally(&pair, &request, |_| Ok(()))?;
        assert!(decision.matches_request(&request));
        assert!(state.open(&pair, binding.clone(), 1).is_err());
        let SharedSpaceConsentDecision::Approved { consent, .. } = decision else {
            unreachable!()
        };
        binding.consent = consent.clone();
        state.open(&pair, binding.clone(), 1)?;
        assert!(state.permits(&binding));
        let mut sibling = binding.clone();
        sibling.actor.account_id = Uuid::new_v4();
        sibling.member_epoch = Uuid::new_v4();
        sibling.lease_id = Uuid::new_v4();
        state.open(&pair, sibling.clone(), 2)?;
        assert_eq!(
            state.revoke_member(
                &consent,
                &stamp,
                binding.actor.account_id,
                binding.member_epoch
            )?,
            vec![binding.lease_id]
        );
        assert!(!state.permits(&binding));
        assert!(state.permits(&sibling));
        binding.lease_id = Uuid::new_v4();
        assert!(state.open(&pair, binding.clone(), 3).is_err());
        let revoked = state.revoke_space(&consent, |_| anyhow::bail!("write failed"))?;
        assert_eq!(revoked.cancel, vec![sibling.lease_id]);
        assert!(!revoked.persisted);
        assert!(!state.permits(&sibling));
        assert!(state.approve_locally(&pair, &request, |_| Ok(())).is_err());
        Ok(())
    }
    #[test]
    fn delegated_transfer_requires_exact_current_receipt_and_member_epoch() -> Result<()> {
        use ai_commander_protocol::{
            shared_file_transfer::SharedTransferBinding, wire::FileTransferRole,
        };
        let pair = pair();
        let mut state = NativeShareState::default();
        let stamp = FamilyStamp {
            device_id: pair.device_id(),
            access_grant: pair.access_grant().clone(),
            session_generation: Uuid::new_v4(),
        };
        state.start(stamp.clone())?;
        let owner = Uuid::new_v4();
        let actor = RuntimeFamilyAuthority {
            account_id: Uuid::new_v4(),
            client_id_digest: [3; 32],
            oauth_family_id: Uuid::new_v4(),
        };
        let mut create = || -> Result<SharedTransferBinding> {
            let request = SharedSpaceConsentRequest {
                request_id: Uuid::new_v4(),
                owner_account_id: owner,
                space_id: Uuid::new_v4(),
                space_name: "Synthetic transfer".into(),
                share_epoch: Uuid::new_v4(),
                stamp: stamp.clone(),
            };
            let forged = SharedTransferBinding {
                stamp: stamp.clone(),
                consent: SharedDeviceConsent {
                    device_id: pair.device_id(),
                    owner_account_id: owner,
                    space_id: request.space_id,
                    share_epoch: request.share_epoch,
                    local_consent_id: Uuid::new_v4(),
                    access_grant: pair.access_grant().clone(),
                },
                actor: actor.clone(),
                member_epoch: Uuid::new_v4(),
                transfer_id: Uuid::from_u128(1),
                role: FileTransferRole::Source,
                binding_id: Uuid::new_v4(),
            };
            assert!(!state.permits_transfer(&pair, &forged));
            let SharedSpaceConsentDecision::Approved { consent, .. } =
                state.approve_locally(&pair, &request, |_| Ok(()))?
            else {
                anyhow::bail!("expected explicit fixture approval");
            };
            assert!(!state.permits_transfer(&pair, &forged));
            Ok(SharedTransferBinding { consent, ..forged })
        };
        let first = create()?;
        let second = create()?;
        assert!(state.permits_transfer(&pair, &first));
        assert!(state.permits_transfer(&pair, &second));
        state.revoke_member(&first.consent, &stamp, actor.account_id, first.member_epoch)?;
        assert!(!state.permits_transfer(&pair, &first));
        assert!(state.permits_transfer(&pair, &second));
        state.revoke_space(&second.consent, |_| Ok(()))?;
        assert!(!state.permits_transfer(&pair, &second));
        let mut next = stamp.clone();
        next.session_generation = Uuid::new_v4();
        state.start(next)?;
        assert!(!state.permits_transfer(&pair, &first));
        Ok(())
    }
}
