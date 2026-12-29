//! Explicit opt-in enterprise workspace extension of the authenticated
//! full-account runtime. Legacy personal frames and grants remain unchanged.
//! These types validate structure and exact bindings; they do not authenticate
//! OAuth principals, authorize Cloud membership, or create native permission.
use super::{AccessGrant, FullRuntimeJob, FullRuntimeReply, FullRuntimeStamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

pub const WORKSPACE_RUNTIME_HEADER: &str = "x-aic-workspace-runtime";
pub const WORKSPACE_RUNTIME_VERSION: &str = "workspace_runtime_v1";
pub const OWNER_SHARING_RUNTIME_VERSION: &str = "owner_managed_workspace_runtime_v2";
pub const WORKSPACE_MAX_PROJECTIONS: usize = 16;
pub const WORKSPACE_STATUS: u8 = 1;
pub const WORKSPACE_READ: u8 = 2;
pub const WORKSPACE_WRITE: u8 = 4;
pub const WORKSPACE_TERMINAL: u8 = 8;
pub const WORKSPACE_MANAGE: u8 = 16;
pub const WORKSPACE_ALL: u8 = 31;
pub const WORKSPACE_JOB_MAX_LIFETIME_SECS: u64 = 60;
pub const WORKSPACE_MAX_CONSENT_SECS: u64 = 90 * 24 * 60 * 60;
pub const WORKSPACE_MAX_SCOPED_CORES: usize = 16;

pub fn workspace_permission_mask(value: u8) -> bool {
    value != 0
        && value & !WORKSPACE_ALL == 0
        && (value & WORKSPACE_TERMINAL == 0
            || value & (WORKSPACE_READ | WORKSPACE_WRITE) == WORKSPACE_READ | WORKSPACE_WRITE)
}

fn valid_origin(origin: &str) -> bool {
    !origin.is_empty()
        && origin.len() <= 512
        && (origin.starts_with("https://") || origin.starts_with("http://"))
        && !origin.chars().any(char::is_control)
}

// STATUS and MANAGE are control-plane permissions, not native execution
// capabilities. No global PID inspection/kill, configuration mutation,
// remote shutdown, update or pairing may be inferred from them. Terminal
// operations only act on the current scoped core's owned sessions.
pub fn workspace_native_permission(tool: &str, args: &Value) -> Option<u8> {
    if !args.is_object() {
        return None;
    }
    match tool {
        "read_file" if args.get("isUrl").is_some_and(|v| v != &Value::Bool(false)) => None,
        "read_file"
        | "read_multiple_files"
        | "get_file_info"
        | "list_directory"
        | "start_search"
        | "get_more_search_results"
        | "list_searches"
        | "stop_search" => Some(WORKSPACE_READ),
        "write_file" | "write_pdf" | "edit_block" | "create_directory" | "move_file" => {
            Some(WORKSPACE_WRITE)
        }
        "start_process"
        | "read_process_output"
        | "interact_with_process"
        | "list_sessions"
        | "force_terminate" => Some(WORKSPACE_READ | WORKSPACE_WRITE | WORKSPACE_TERMINAL),
        _ => None,
    }
}

/// Local standing permission is a cap, not a projection, membership or tool
/// authorization. An absent absolute expiry means the standing permission is
/// locally revocable; each explicit owner web grant still expires separately.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerSharingPolicy {
    pub policy_id: Uuid,
    pub policy_epoch: u64,
    pub physical_owner_account_id: Uuid,
    pub relay_origin: String,
    pub permission_mask: u8,
    pub max_lease_seconds: u64,
    pub expires_at: Option<u64>,
}
impl OwnerSharingPolicy {
    pub fn valid(&self, now: u64) -> bool {
        !self.policy_id.is_nil()
            && (1..=i64::MAX as u64).contains(&self.policy_epoch)
            && !self.physical_owner_account_id.is_nil()
            && valid_origin(&self.relay_origin)
            && workspace_permission_mask(self.permission_mask)
            && (1..=WORKSPACE_MAX_CONSENT_SECS).contains(&self.max_lease_seconds)
            && self
                .expires_at
                .is_none_or(|expiry| expiry > now && expiry <= i64::MAX as u64)
    }
    pub fn accepts(&self, consent: &WorkspaceConsent, now: u64) -> bool {
        self.valid(now)
            && consent.valid(now)
            && consent.physical_owner_account_id == self.physical_owner_account_id
            && consent.relay_origin == self.relay_origin
            && consent.permission_mask & !self.permission_mask == 0
            && consent.expires_at.saturating_sub(now) <= self.max_lease_seconds
            && self
                .expires_at
                .is_none_or(|expiry| consent.expires_at <= expiry)
    }
}

/// Enrollment uses the *existing* authenticated, durable pairing, never an
/// owner UUID supplied from a CLI or unverified browser input. This response
/// cannot itself enable sharing; explicit local confirmation is independent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharingPolicyOwnerRequest {
    pub device_id: Uuid,
    pub access_grant: AccessGrant,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharingPolicyOwnerResponse {
    pub device_id: Uuid,
    pub access_grant: AccessGrant,
    pub physical_owner_account_id: Uuid,
    pub relay_origin: String,
}
impl SharingPolicyOwnerResponse {
    pub fn matches(&self, request: &SharingPolicyOwnerRequest, relay_origin: &str) -> bool {
        !request.device_id.is_nil()
            && self.device_id == request.device_id
            && self.access_grant == request.access_grant
            && !self.physical_owner_account_id.is_nil()
            && valid_origin(&self.relay_origin)
            && self.relay_origin == relay_origin
    }
}

/// Only the exact v2 negotiation permits the policy-first handshake and
/// subsequent Cloud->Agent per-projection consent proposals. Legacy runtime
/// frames are unchanged; no v2 policy can be inferred from an old receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum OwnerSharingPolicyFrame {
    #[serde(rename = "owner_sharing_policy_none_v2")]
    NoPolicy {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
    },
    #[serde(rename = "owner_sharing_policy_none_ack_v2")]
    NoPolicyAck {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
    },
    #[serde(rename = "owner_sharing_policy_offer_v2")]
    Offer {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
        policy: OwnerSharingPolicy,
    },
    #[serde(rename = "owner_sharing_policy_ack_v2")]
    Ack {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
        policy: OwnerSharingPolicy,
        accepted: bool,
    },
}
impl OwnerSharingPolicyFrame {
    pub fn no_policy(stamp: &FullRuntimeStamp) -> Self {
        Self::NoPolicy {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
        }
    }
    pub fn no_policy_ack(stamp: &FullRuntimeStamp) -> Self {
        Self::NoPolicyAck {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
        }
    }
    pub fn matches_no_policy(&self, stamp: &FullRuntimeStamp) -> bool {
        self == &Self::no_policy(stamp)
    }
    pub fn matches_no_policy_ack(&self, stamp: &FullRuntimeStamp) -> bool {
        self == &Self::no_policy_ack(stamp)
    }
    pub fn offer(stamp: &FullRuntimeStamp, policy: OwnerSharingPolicy) -> Self {
        Self::Offer {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            policy,
        }
    }
    pub fn ack(stamp: &FullRuntimeStamp, policy: OwnerSharingPolicy, accepted: bool) -> Self {
        Self::Ack {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            policy,
            accepted,
        }
    }
    pub fn matches_offer(&self, stamp: &FullRuntimeStamp, now: u64) -> bool {
        matches!(self,Self::Offer{device_id,access_grant,session_generation,policy} if *device_id==stamp.device_id() && access_grant==stamp.access_grant() && *session_generation==stamp.session_generation() && policy.valid(now))
    }
    pub fn matches_ack(
        &self,
        stamp: &FullRuntimeStamp,
        expected: &OwnerSharingPolicy,
        now: u64,
    ) -> bool {
        expected.valid(now)
            && matches!(self,Self::Ack{device_id,access_grant,session_generation,policy,..} if *device_id==stamp.device_id() && access_grant==stamp.access_grant() && *session_generation==stamp.session_generation() && policy==expected)
    }
}

/// Explicit local consent, pinned to the Cloud's exact mapping generation.
/// Moving the same physical device away and back rotates device_epoch; the
/// old installed consent must not become valid again.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConsent {
    pub workspace_id: Uuid,
    pub physical_owner_account_id: Uuid,
    pub device_epoch: Uuid,
    pub relay_origin: String,
    pub consent_id: Uuid,
    pub consent_epoch: u64,
    pub permission_mask: u8,
    pub expires_at: u64,
}

impl WorkspaceConsent {
    pub fn valid(&self, now: u64) -> bool {
        !self.workspace_id.is_nil()
            && !self.physical_owner_account_id.is_nil()
            && self.workspace_id != self.physical_owner_account_id
            && !self.device_epoch.is_nil()
            && !self.consent_id.is_nil()
            && (1..=i64::MAX as u64).contains(&self.consent_epoch)
            && valid_origin(&self.relay_origin)
            && workspace_permission_mask(self.permission_mask)
            && self.expires_at > now
            && self.expires_at.saturating_sub(now) <= WORKSPACE_MAX_CONSENT_SECS
    }
}

/// Only offered after the existing authenticated ReadyAck. A matching
/// accepted acknowledgment is required for enterprise routing; no offer/ack
/// is read or sent without the exact optional negotiation header.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum WorkspaceConsentFrame {
    #[serde(rename = "workspace_consent_none_v1")]
    NoConsent {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
    },
    #[serde(rename = "workspace_consent_none_ack_v1")]
    NoConsentAck {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
    },
    #[serde(rename = "workspace_consent_offer_v1")]
    Offer {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
        consent: WorkspaceConsent,
    },
    #[serde(rename = "workspace_consent_ack_v1")]
    Ack {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
        consent: WorkspaceConsent,
        accepted: bool,
    },
}

impl WorkspaceConsentFrame {
    pub fn no_consent(stamp: &FullRuntimeStamp) -> Self {
        Self::NoConsent {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
        }
    }

    pub fn no_consent_ack(stamp: &FullRuntimeStamp) -> Self {
        Self::NoConsentAck {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
        }
    }

    pub fn matches_no_consent(&self, stamp: &FullRuntimeStamp) -> bool {
        self == &Self::no_consent(stamp)
    }

    pub fn matches_no_consent_ack(&self, stamp: &FullRuntimeStamp) -> bool {
        self == &Self::no_consent_ack(stamp)
    }

    pub fn offer(stamp: &FullRuntimeStamp, consent: WorkspaceConsent) -> Self {
        Self::Offer {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            consent,
        }
    }

    pub fn ack(stamp: &FullRuntimeStamp, consent: WorkspaceConsent, accepted: bool) -> Self {
        Self::Ack {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            consent,
            accepted,
        }
    }

    pub fn matches_offer(&self, stamp: &FullRuntimeStamp, now: u64) -> bool {
        match self {
            Self::Offer {
                device_id,
                access_grant,
                session_generation,
                consent,
            } => {
                *device_id == stamp.device_id()
                    && access_grant == stamp.access_grant()
                    && *session_generation == stamp.session_generation()
                    && consent.valid(now)
            }
            _ => false,
        }
    }

    pub fn matches_ack(
        &self,
        stamp: &FullRuntimeStamp,
        expected: &WorkspaceConsent,
        now: u64,
    ) -> bool {
        expected.valid(now)
            && match self {
                Self::Ack {
                    device_id,
                    access_grant,
                    session_generation,
                    consent,
                    ..
                } => {
                    *device_id == stamp.device_id()
                        && access_grant == stamp.access_grant()
                        && *session_generation == stamp.session_generation()
                        && consent == expected
                }
                _ => false,
            }
    }
}

/// A short-lived browser-approved code is claimed only by the actual
/// canonical device credential. The code itself is not an access grant.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConsentClaimRequest {
    pub device_id: Uuid,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "claim_code"
    )]
    pub code: Option<String>,
}
fn claim_code<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
impl WorkspaceConsentClaimRequest {
    pub fn valid(&self) -> bool {
        !self.device_id.is_nil()
            && self.code.as_ref().is_none_or(|code| {
                code.len() == 12
                    && code
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
            })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConsentClaimResponse {
    pub consent: WorkspaceConsent,
    pub workspace_name: String,
}
impl WorkspaceConsentClaimResponse {
    pub fn valid(&self, now: u64) -> bool {
        self.consent.valid(now)
            && !self.workspace_name.is_empty()
            && self.workspace_name.len() <= 256
            && self.workspace_name.trim() == self.workspace_name
            && !self.workspace_name.chars().any(char::is_control)
    }
}

/// Fresh Cloud authorization assertion for one request, constructed only
/// after actual issuer token-family and DB membership/device/grant validation.
/// Authentication is the existing exact grant + TLS transport, not the
/// mere presence of these fields.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceAuthority {
    pub workspace_id: Uuid,
    pub physical_owner_account_id: Uuid,
    pub relay_origin: String,
    pub consent_id: Uuid,
    pub consent_epoch: u64,
    pub actor_account_id: Uuid,
    pub oauth_client_id: String,
    pub oauth_family_id: Uuid,
    pub membership_epoch: Uuid,
    pub device_epoch: Uuid,
    pub grant_epoch: Uuid,
    pub permission_mask: u8,
    pub expires_at: u64,
}

/// Session-local isolation key: never omit a real authorization generation
/// or OAuth family. Permission changes must rotate the Cloud grant epoch.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceActorKey {
    pub workspace_id: Uuid,
    pub physical_owner_account_id: Uuid,
    pub relay_origin: String,
    pub consent_id: Uuid,
    pub consent_epoch: u64,
    pub actor_account_id: Uuid,
    pub oauth_client_id: String,
    pub oauth_family_id: Uuid,
    pub membership_epoch: Uuid,
    pub device_epoch: Uuid,
    pub grant_epoch: Uuid,
    pub permission_mask: u8,
}

/// Authenticated scoped cleanup within a v2 session. Projection withdrawal
/// must work even after expiry; exact current cached receipt/key and stamp
/// are independently checked by the runtime. Ack is only after native cleanup.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum WorkspaceInvalidationFrame {
    #[serde(rename = "workspace_projection_withdraw_v2")]
    ProjectionWithdraw {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
        withdrawal_id: Uuid,
        consent: WorkspaceConsent,
    },
    #[serde(rename = "workspace_projection_withdraw_ack_v2")]
    ProjectionWithdrawAck {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
        withdrawal_id: Uuid,
        consent: WorkspaceConsent,
    },
    #[serde(rename = "workspace_actor_withdraw_v2")]
    ActorWithdraw {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
        withdrawal_id: Uuid,
        actor_key: WorkspaceActorKey,
    },
    #[serde(rename = "workspace_actor_withdraw_ack_v2")]
    ActorWithdrawAck {
        device_id: Uuid,
        access_grant: AccessGrant,
        session_generation: Uuid,
        withdrawal_id: Uuid,
        actor_key: WorkspaceActorKey,
    },
}
impl WorkspaceInvalidationFrame {
    pub fn projection_withdraw(
        stamp: &FullRuntimeStamp,
        id: Uuid,
        consent: WorkspaceConsent,
    ) -> Self {
        Self::ProjectionWithdraw {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            withdrawal_id: id,
            consent,
        }
    }
    pub fn projection_withdraw_ack(
        stamp: &FullRuntimeStamp,
        id: Uuid,
        consent: WorkspaceConsent,
    ) -> Self {
        Self::ProjectionWithdrawAck {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            withdrawal_id: id,
            consent,
        }
    }
    pub fn actor_withdraw(
        stamp: &FullRuntimeStamp,
        id: Uuid,
        actor_key: WorkspaceActorKey,
    ) -> Self {
        Self::ActorWithdraw {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            withdrawal_id: id,
            actor_key,
        }
    }
    pub fn actor_withdraw_ack(
        stamp: &FullRuntimeStamp,
        id: Uuid,
        actor_key: WorkspaceActorKey,
    ) -> Self {
        Self::ActorWithdrawAck {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            withdrawal_id: id,
            actor_key,
        }
    }
    pub fn matches_stamp(&self, stamp: &FullRuntimeStamp) -> bool {
        let (device, grant, generation, id) = match self {
            Self::ProjectionWithdraw {
                device_id,
                access_grant,
                session_generation,
                withdrawal_id,
                ..
            }
            | Self::ProjectionWithdrawAck {
                device_id,
                access_grant,
                session_generation,
                withdrawal_id,
                ..
            }
            | Self::ActorWithdraw {
                device_id,
                access_grant,
                session_generation,
                withdrawal_id,
                ..
            }
            | Self::ActorWithdrawAck {
                device_id,
                access_grant,
                session_generation,
                withdrawal_id,
                ..
            } => (device_id, access_grant, session_generation, withdrawal_id),
        };
        !id.is_nil()
            && *device == stamp.device_id()
            && grant == stamp.access_grant()
            && *generation == stamp.session_generation()
    }
    pub fn matches_projection_withdraw_ack(
        &self,
        stamp: &FullRuntimeStamp,
        id: Uuid,
        consent: &WorkspaceConsent,
    ) -> bool {
        self.matches_stamp(stamp)
            && self == &Self::projection_withdraw_ack(stamp, id, consent.clone())
    }
    pub fn matches_actor_withdraw_ack(
        &self,
        stamp: &FullRuntimeStamp,
        id: Uuid,
        key: &WorkspaceActorKey,
    ) -> bool {
        self.matches_stamp(stamp) && self == &Self::actor_withdraw_ack(stamp, id, key.clone())
    }
}

impl WorkspaceAuthority {
    pub fn valid_for(
        &self,
        consent: &WorkspaceConsent,
        tool: &str,
        args: &Value,
        now: u64,
    ) -> bool {
        consent.valid(now)
            && self.workspace_id == consent.workspace_id
            && self.physical_owner_account_id == consent.physical_owner_account_id
            && self.device_epoch == consent.device_epoch
            && self.relay_origin == consent.relay_origin
            && self.consent_id == consent.consent_id
            && self.consent_epoch == consent.consent_epoch
            && !self.actor_account_id.is_nil()
            && !self.oauth_family_id.is_nil()
            && !self.membership_epoch.is_nil()
            && !self.grant_epoch.is_nil()
            && (self.actor_account_id != self.physical_owner_account_id
                || self.grant_epoch == self.device_epoch)
            && !self.oauth_client_id.is_empty()
            && self.oauth_client_id != "*"
            && self.oauth_client_id.len() <= 2048
            && !self.oauth_client_id.chars().any(char::is_control)
            && workspace_permission_mask(self.permission_mask)
            && self.permission_mask & !consent.permission_mask == 0
            && self.expires_at > now
            && self.expires_at <= consent.expires_at
            && self.expires_at.saturating_sub(now) <= WORKSPACE_JOB_MAX_LIFETIME_SECS
            && workspace_native_permission(tool, args)
                .is_some_and(|p| self.permission_mask & p == p)
    }

    pub fn actor_key(&self) -> WorkspaceActorKey {
        WorkspaceActorKey {
            workspace_id: self.workspace_id,
            physical_owner_account_id: self.physical_owner_account_id,
            relay_origin: self.relay_origin.clone(),
            consent_id: self.consent_id,
            consent_epoch: self.consent_epoch,
            actor_account_id: self.actor_account_id,
            oauth_client_id: self.oauth_client_id.clone(),
            oauth_family_id: self.oauth_family_id,
            membership_epoch: self.membership_epoch,
            device_epoch: self.device_epoch,
            grant_epoch: self.grant_epoch,
            permission_mask: self.permission_mask,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
enum JobKind {
    #[serde(rename = "workspace_job_v1")]
    Workspace,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceJob {
    #[serde(rename = "type")]
    kind: JobKind,
    pub job: FullRuntimeJob,
    pub authority: WorkspaceAuthority,
}

impl WorkspaceJob {
    pub fn new(job: FullRuntimeJob, authority: WorkspaceAuthority) -> Self {
        Self {
            kind: JobKind::Workspace,
            job,
            authority,
        }
    }
    pub fn valid_for(
        &self,
        stamp: &FullRuntimeStamp,
        consent: &WorkspaceConsent,
        now: u64,
    ) -> bool {
        stamp.matches_job(&self.job)
            && self
                .authority
                .valid_for(consent, &self.job.tool, &self.job.args, now)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
enum ReplyKind {
    #[serde(rename = "workspace_reply_v1")]
    Workspace,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceReply {
    #[serde(rename = "type")]
    kind: ReplyKind,
    pub reply: FullRuntimeReply,
    pub authority: WorkspaceAuthority,
}

impl WorkspaceReply {
    pub fn new(reply: FullRuntimeReply, authority: WorkspaceAuthority) -> Self {
        Self {
            kind: ReplyKind::Workspace,
            reply,
            authority,
        }
    }
    pub fn matches(
        &self,
        stamp: &FullRuntimeStamp,
        id: Uuid,
        authority: &WorkspaceAuthority,
    ) -> bool {
        stamp.matches_reply(id, &self.reply) && &self.authority == authority
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> (WorkspaceConsent, WorkspaceAuthority) {
        let consent = WorkspaceConsent {
            workspace_id: Uuid::new_v4(),
            physical_owner_account_id: Uuid::new_v4(),
            device_epoch: Uuid::new_v4(),
            relay_origin: "https://relay.example".into(),
            consent_id: Uuid::new_v4(),
            consent_epoch: 1,
            permission_mask: WORKSPACE_STATUS
                | WORKSPACE_READ
                | WORKSPACE_WRITE
                | WORKSPACE_TERMINAL,
            expires_at: 1000,
        };
        let auth = WorkspaceAuthority {
            workspace_id: consent.workspace_id,
            physical_owner_account_id: consent.physical_owner_account_id,
            relay_origin: consent.relay_origin.clone(),
            consent_id: consent.consent_id,
            consent_epoch: consent.consent_epoch,
            actor_account_id: Uuid::new_v4(),
            oauth_client_id: "client-A".into(),
            oauth_family_id: Uuid::new_v4(),
            membership_epoch: Uuid::new_v4(),
            device_epoch: consent.device_epoch,
            grant_epoch: Uuid::new_v4(),
            permission_mask: WORKSPACE_READ,
            expires_at: 950,
        };
        (consent, auth)
    }

    #[test]
    fn standing_policy_cap_owner_issuer_and_finite_projection_lease() {
        let (consent, _) = fixture();
        let mut policy = OwnerSharingPolicy {
            policy_id: Uuid::new_v4(),
            policy_epoch: 1,
            physical_owner_account_id: consent.physical_owner_account_id,
            relay_origin: consent.relay_origin.clone(),
            permission_mask: consent.permission_mask,
            max_lease_seconds: 120,
            expires_at: None,
        };
        assert!(policy.accepts(&consent, 900));
        let mut other = consent.clone();
        other.workspace_id = Uuid::new_v4();
        other.device_epoch = Uuid::new_v4();
        assert!(policy.accepts(&other, 900));
        other.physical_owner_account_id = Uuid::new_v4();
        assert!(!policy.accepts(&other, 900));
        let mut other = consent.clone();
        other.relay_origin = "https://another.example".into();
        assert!(!policy.accepts(&other, 900));
        policy.max_lease_seconds = 99;
        assert!(!policy.accepts(&consent, 900));
        policy.max_lease_seconds = 120;
        policy.expires_at = Some(999);
        assert!(!policy.accepts(&consent, 900));
        policy.expires_at = Some(1000);
        assert!(policy.accepts(&consent, 900));
        policy.permission_mask = WORKSPACE_TERMINAL;
        assert!(!policy.valid(900));
    }
    #[test]
    fn owner_enrollment_response_binds_exact_device_pair_and_origin() {
        let request = SharingPolicyOwnerRequest {
            device_id: Uuid::new_v4(),
            access_grant: AccessGrant::new(
                super::super::AccessMode::FullCurrentAccountV1,
                Uuid::new_v4(),
                1,
                "a".repeat(64),
            )
            .unwrap(),
        };
        let mut response = SharingPolicyOwnerResponse {
            device_id: request.device_id,
            access_grant: request.access_grant.clone(),
            physical_owner_account_id: Uuid::new_v4(),
            relay_origin: "https://relay.example".into(),
        };
        assert!(response.matches(&request, "https://relay.example"));
        assert!(!response.matches(&request, "https://other.example"));
        response.device_id = Uuid::new_v4();
        assert!(!response.matches(&request, "https://relay.example"));
        response.device_id = request.device_id;
        response.physical_owner_account_id = Uuid::nil();
        assert!(!response.matches(&request, "https://relay.example"));
    }

    #[test]
    fn exact_authority_cap_epochs_and_expiry() {
        let (consent, a) = fixture();
        assert!(a.valid_for(&consent, "read_file", &json!({"path":"/a"}), 900));
        for tool in [
            "write_file",
            "start_process",
            "kill_process",
            "list_processes",
            "set_config_value",
            "get_config",
            "get_recent_tool_calls",
            "get_usage_stats",
            "shutdown",
            "update",
        ] {
            assert!(!a.valid_for(&consent, tool, &json!({}), 900), "{tool}");
        }
        assert!(!a.valid_for(&consent, "read_file", &json!({"isUrl":true}), 900));
        assert!(!a.valid_for(&consent, "read_file", &json!({}), 950));
        assert!(!a.valid_for(&consent, "read_file", &json!({}), 880));
        let mut other = a.clone();
        other.device_epoch = Uuid::new_v4();
        assert!(!other.valid_for(&consent, "read_file", &json!({}), 900));
        let mut other = a.clone();
        other.permission_mask |= WORKSPACE_MANAGE;
        assert!(!other.valid_for(&consent, "read_file", &json!({}), 900));
        let mut other = a.clone();
        other.consent_epoch += 1;
        assert!(!other.valid_for(&consent, "read_file", &json!({}), 900));
        let mut other = a.clone();
        other.oauth_client_id = "*".into();
        assert!(!other.valid_for(&consent, "read_file", &json!({}), 900));
        let mut other = a.clone();
        other.oauth_family_id = Uuid::new_v4();
        assert_ne!(other.actor_key(), a.actor_key());
        let mut other = a.clone();
        other.grant_epoch = Uuid::new_v4();
        assert_ne!(other.actor_key(), a.actor_key());
        let mut other = a.clone();
        other.workspace_id = Uuid::new_v4();
        assert!(!other.valid_for(&consent, "read_file", &json!({}), 900));
    }

    #[test]
    fn legacy_rejects_new_workspace_envelope_and_unknown_fields() {
        let (_, a) = fixture();
        let job = FullRuntimeJob {
            device_id: Uuid::new_v4(),
            access_grant: AccessGrant::new(
                super::super::AccessMode::FullCurrentAccountV1,
                Uuid::new_v4(),
                1,
                "a".repeat(64),
            )
            .unwrap(),
            session_generation: Uuid::new_v4(),
            id: Uuid::new_v4(),
            tool: "read_file".into(),
            args: json!({}),
        };
        let frame = serde_json::to_value(WorkspaceJob::new(job, a)).unwrap();
        assert!(serde_json::from_value::<FullRuntimeJob>(frame.clone()).is_err());
        assert!(serde_json::from_value::<WorkspaceJob>(frame.clone()).is_ok());
        let mut tampered = frame;
        tampered["authority"]["untrusted_grant"] = json!(true);
        assert!(serde_json::from_value::<WorkspaceJob>(tampered).is_err());
    }
}
