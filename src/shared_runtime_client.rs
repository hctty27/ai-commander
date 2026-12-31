//! Explicit shared-space native WSS consent/lease proof. Sharing requires
//! authenticated HTTPS, exact capability negotiation and current local consent.
use super::*;
use crate::{
    shared_space_local::NativeShareState,
    shared_space_prompt::{LocalTicket, PromptMailbox},
};
use ai_commander_protocol::{
    runtime_family::{FamilyOpenRejection, FamilyOperation},
    shared_space::{
        SharedConsentFrame, SharedDeviceConsent, SharedFamilyBinding, SharedRuntimeEnvelope,
        SharedSpaceConsentDecision, SharedSpaceConsentRequest,
    },
};
use std::collections::HashSet;

pub(super) struct SharedNativeClient {
    mailbox: PromptMailbox,
    state: NativeShareState,
    pending: Option<(SharedSpaceConsentRequest, LocalTicket)>,
    declined: HashSet<Uuid>,
    applied_withdrawals: HashSet<Uuid>,
    pending_sync: Vec<SharedDeviceConsent>,
    sync_cursor: usize,
    local_blocked: bool,
    // Set only from the exact authenticated WSS owner echo. This does
    // not outlive the connection or replace the paired grant/receipt.
    owner_managed: Option<Uuid>,
}
impl SharedNativeClient {
    pub(super) fn open(local: &ValidatedOsUserLaunch, paired: &OsUserPairRecord) -> Result<Self> {
        let prefix = local
            .protected_paths()
            .first()
            .context("private install prefix unavailable")?;
        let mailbox = PromptMailbox::open(prefix)?;
        let (receipts, withdrawals) = mailbox.load_startup_state()?;
        let mut state = NativeShareState::default();
        for receipt in receipts {
            // A stale receipt from an older pairing is not authorization.
            // Never auto-activate it or manufacture a replacement.
            let _ = state.restore_local(paired, receipt);
        }
        let mut declined = HashSet::new();
        let mut applied_withdrawals = HashSet::new();
        let mut pending_sync = Vec::new();
        for withdrawal in withdrawals {
            if !withdrawal.receipt.valid_for(paired) {
                continue;
            }
            state.restore_withdrawal(paired, &withdrawal.receipt)?;
            let consent = withdrawal.receipt.consent();
            declined.insert(consent.share_epoch);
            applied_withdrawals.insert(consent.local_consent_id);
            if withdrawal.pending {
                pending_sync.push(consent.clone());
            }
        }
        Ok(Self {
            mailbox,
            state,
            pending: None,
            declined,
            applied_withdrawals,
            pending_sync,
            sync_cursor: 0,
            local_blocked: false,
            owner_managed: None,
        })
    }

    pub(super) fn negotiate_owner(&mut self, owner: Uuid) -> Result<()> {
        ensure!(
            !owner.is_nil() && self.owner_managed.is_none(),
            "invalid owner-managed sharing negotiation"
        );
        self.owner_managed = Some(owner);
        Ok(())
    }

    pub(super) fn start(
        &mut self,
        stamp: &FullRuntimeStamp,
        families: &RuntimeFamilies,
    ) -> Result<()> {
        let revoked = self.state.start(FamilyStamp::from_stamp(stamp))?;
        families.revoke_shared(&revoked)
    }

    // A local owner may be deciding an explicit consent request. The
    // serialized admission loop must not discard that prompt during handoff.
    // Durable withdrawal tombstones can survive a generation change and
    // are retransmitted from the next exact authenticated connection.
    pub(super) fn busy_for_handoff(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn needs_local_poll(&self) -> bool {
        !self.local_blocked && self.state.has_receipts()
    }

    /// Called before every shared admission and periodically while receipts
    /// exist. A local state failure blocks only delegated work in this session.
    pub(super) fn refresh_local_withdrawals(
        &mut self,
        paired: &OsUserPairRecord,
        families: &RuntimeFamilies,
    ) -> Result<()> {
        if self.local_blocked {
            return Ok(());
        }
        let applied = (|| -> Result<()> {
            let mut pending_sync = Vec::new();
            for withdrawal in self.mailbox.load_withdrawals()? {
                if !withdrawal.receipt.valid_for(paired) {
                    continue;
                }
                let consent = withdrawal.receipt.consent();
                if !self.applied_withdrawals.contains(&consent.local_consent_id) {
                    // The exact durable tombstone was written before this
                    // cancellation. Keep it even when the receipt is removed.
                    let revoked = self.state.revoke_space(consent, |_| Ok(()))?;
                    families.revoke_shared(&revoked.cancel)?;
                    self.applied_withdrawals.insert(consent.local_consent_id);
                    self.declined.insert(consent.share_epoch);
                }
                if withdrawal.pending {
                    pending_sync.push(consent.clone());
                }
            }
            self.pending_sync = pending_sync;
            Ok(())
        })();
        if applied.is_err() {
            self.local_blocked = true;
            families.revoke_shared(&self.state.deny_all_active())?;
        }
        Ok(())
    }

    fn local_revoke_poll(&mut self, stamp: &FamilyStamp) -> SharedConsentFrame {
        if self.local_blocked || self.pending_sync.is_empty() {
            return SharedConsentFrame::LocalRevokeNone {
                stamp: stamp.clone(),
            };
        }
        let consent = self.pending_sync[self.sync_cursor % self.pending_sync.len()].clone();
        self.sync_cursor = self.sync_cursor.wrapping_add(1);
        SharedConsentFrame::LocalRevoke {
            consent,
            stamp: stamp.clone(),
        }
    }

    pub(super) fn local_revoke_ack(
        &mut self,
        consent: &SharedDeviceConsent,
        offered: &FamilyStamp,
        paired: &OsUserPairRecord,
        stamp: &FullRuntimeStamp,
    ) -> Result<()> {
        ensure!(
            offered == &FamilyStamp::from_stamp(stamp),
            "local share withdrawal acknowledgement generation changed"
        );
        // If durable acknowledgement cannot be recorded, keep the exact
        // pending tombstone and retry; never restore access or interrupt owner work.
        if self.mailbox.acknowledge_withdrawal(paired, consent).is_ok() {
            self.pending_sync.retain(|pending| pending != consent);
        }
        Ok(())
    }

    pub(super) fn control(
        &mut self,
        frame: SharedConsentFrame,
        paired: &OsUserPairRecord,
        stamp: &FullRuntimeStamp,
        families: &RuntimeFamilies,
    ) -> Result<SharedConsentFrame> {
        let current = FamilyStamp::from_stamp(stamp);
        match frame {
            SharedConsentFrame::LocalRevokePoll { stamp: offered } => {
                ensure!(
                    offered == current,
                    "local withdrawal poll generation changed"
                );
                Ok(self.local_revoke_poll(&current))
            }
            SharedConsentFrame::Probe { request, expected } => {
                ensure!(
                    request.stamp == current
                        && self
                            .owner_managed
                            .is_none_or(|owner| owner == request.owner_account_id),
                    "shared consent request owner or generation changed"
                );
                let request_id = request.request_id;
                let decision = if self.local_blocked {
                    None
                } else if let Some(decision) = self.state.existing_decision(paired, &request) {
                    match (&expected, &decision) {
                        (Some(expected), SharedSpaceConsentDecision::Approved { consent, .. })
                            if expected != consent =>
                        {
                            None
                        }
                        _ => Some(decision),
                    }
                } else if expected.is_some() {
                    // Missing/replaced local receipt never recreates a prior
                    // approval. The owner must explicitly request a new epoch.
                    None
                } else if self.declined.contains(&request.share_epoch) {
                    Some(SharedSpaceConsentDecision::Declined { request_id })
                } else if let Some(owner) = self.owner_managed {
                    // A valid current pairing has delegated sharing to its
                    // authenticated Cloud owner. Keep the per-space native
                    // receipt, persistence and epoch/revocation gates; only
                    // the repeat local confirmation is removed.
                    Some(
                        self.state
                            .approve_owner_managed(paired, owner, &request, |receipts| {
                                self.mailbox.save_receipts(receipts)
                            })?,
                    )
                } else {
                    if self
                        .pending
                        .as_ref()
                        .is_some_and(|(old, _)| old != &request)
                    {
                        let (_, mut ticket) = self.pending.take().unwrap();
                        self.mailbox.cancel(&mut ticket)?;
                    }
                    if self.pending.is_none() {
                        let ticket = self.mailbox.publish(&request)?;
                        self.pending = Some((request.clone(), ticket));
                    }
                    let poll = {
                        let (_, ticket) = self.pending.as_mut().unwrap();
                        self.mailbox.poll(&request, ticket)
                    };
                    match poll {
                        Ok(None) => None,
                        Ok(Some(true)) => {
                            self.pending.take();
                            Some(self.state.approve_locally(paired, &request, |receipts| {
                                self.mailbox.save_receipts(receipts)
                            })?)
                        }
                        Err(ref e)
                            if e.chain().any(|cause| {
                                cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                                    matches!(
                                        io.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::Interrupted
                                    ) || cfg!(windows) && matches!(io.raw_os_error(), Some(32 | 33))
                                })
                            }) =>
                        {
                            None
                        }
                        Ok(Some(false)) | Err(_) => {
                            // No automatic retry after a declined/stale/expired
                            // prompt. A new owner-request epoch is necessary.
                            if let Some((_, mut ticket)) = self.pending.take() {
                                let _ = self.mailbox.cancel(&mut ticket);
                            }
                            self.declined.insert(request.share_epoch);
                            Some(SharedSpaceConsentDecision::Declined { request_id })
                        }
                    }
                };
                Ok(SharedConsentFrame::Status {
                    request_id,
                    decision,
                })
            }
            SharedConsentFrame::Cancel { request } => {
                ensure!(request.stamp == current, "shared cancel generation changed");
                if self.pending.as_ref().is_some_and(|(old, _)| {
                    old.space_id == request.space_id && old.share_epoch == request.share_epoch
                }) {
                    let (_, mut ticket) = self.pending.take().unwrap();
                    self.mailbox.cancel(&mut ticket)?;
                }
                if let Some(SharedSpaceConsentDecision::Approved { consent, .. }) =
                    self.state.existing_decision(paired, &request)
                {
                    let revoked = self
                        .state
                        .revoke_space(&consent, |receipts| self.mailbox.save_receipts(receipts))?;
                    families.revoke_shared(&revoked.cancel)?;
                    ensure!(
                        revoked.persisted,
                        "local share cancellation persistence failed"
                    );
                }
                self.declined.insert(request.share_epoch);
                Ok(SharedConsentFrame::Cancelled {
                    request_id: request.request_id,
                    stamp: current,
                })
            }
            SharedConsentFrame::RevokeMember {
                consent,
                stamp: offered,
                account_id,
                member_epoch,
            } => {
                ensure!(
                    offered == current,
                    "shared member revoke generation changed"
                );
                let ids = self
                    .state
                    .revoke_member(&consent, &current, account_id, member_epoch)?;
                families.revoke_shared(&ids)?;
                Ok(SharedConsentFrame::MemberRevoked {
                    consent,
                    stamp: current,
                    account_id,
                    member_epoch,
                })
            }
            SharedConsentFrame::Revoke {
                consent,
                stamp: offered,
            } => {
                ensure!(offered == current, "shared revoke generation changed");
                let revoked = self
                    .state
                    .revoke_space(&consent, |receipts| self.mailbox.save_receipts(receipts))?;
                families.revoke_shared(&revoked.cancel)?;
                ensure!(
                    revoked.persisted,
                    "local share revocation persistence failed"
                );
                Ok(SharedConsentFrame::Revoked { consent })
            }
            _ => anyhow::bail!("unexpected native shared consent frame"),
        }
    }

    pub(super) fn open_family(
        &mut self,
        shared: SharedFamilyBinding,
        open_sequence: u64,
        paired: &OsUserPairRecord,
        binding: &VerifiedCurrentAccessGrant,
        local: &ValidatedOsUserLaunch,
        resource_streaming: bool,
        families: &RuntimeFamilies,
    ) -> Result<RuntimeFamilyFrame> {
        if self.local_blocked
            || self
                .state
                .open(paired, shared.clone(), open_sequence)
                .is_err()
        {
            return Ok(RuntimeFamilyFrame::OpenRejected {
                stamp: shared.stamp.clone(),
                authority: shared.actor.clone(),
                lease_id: shared.lease_id,
                open_sequence,
                reason: FamilyOpenRejection::SharedAuthorization,
            });
        }
        let response = families.open_shared(
            shared.clone(),
            open_sequence,
            binding,
            local,
            resource_streaming,
        );
        if !matches!(&response, Ok(RuntimeFamilyFrame::Opened { .. })) {
            self.state.withdraw(&shared);
        }
        response
    }

    pub(super) fn existing_control(
        &mut self,
        env: SharedRuntimeEnvelope,
        stamp: &FullRuntimeStamp,
        families: &RuntimeFamilies,
    ) -> Result<SharedRuntimeEnvelope> {
        let shared = env.shared;
        let frame = match env.frame {
            RuntimeFamilyFrame::Renew {
                lease,
                renewal_sequence,
            } => {
                if !self.local_blocked && self.state.permits(&shared) {
                    families.renew_shared(lease, renewal_sequence, stamp, &shared)?
                } else {
                    RuntimeFamilyFrame::Unavailable {
                        lease,
                        operation: FamilyOperation::Renew,
                        sequence: Some(renewal_sequence),
                    }
                }
            }
            RuntimeFamilyFrame::Withdraw { lease } => {
                self.state.withdraw(&shared);
                families.withdraw_shared(lease, stamp, &shared)?
            }
            _ => anyhow::bail!("unexpected delegated control frame"),
        };
        Ok(SharedRuntimeEnvelope { shared, frame })
    }

    pub(super) fn permits_transfer(
        &self,
        paired: &OsUserPairRecord,
        binding: &ai_commander_protocol::shared_file_transfer::SharedTransferBinding,
    ) -> bool {
        !self.local_blocked && self.state.permits_transfer(paired, binding)
    }

    pub(super) fn authorized_job(
        &self,
        shared: &SharedFamilyBinding,
        job: &FullRuntimeJob,
    ) -> bool {
        !self.local_blocked
            && self.state.permits(shared)
            && ai_commander_protocol::shared_tools::shared_runtime_tool(&job.tool, &job.args)
    }
}

impl Drop for SharedNativeClient {
    fn drop(&mut self) {
        if let Some((_, mut ticket)) = self.pending.take() {
            let _ = self.mailbox.cancel(&mut ticket);
        }
    }
}
