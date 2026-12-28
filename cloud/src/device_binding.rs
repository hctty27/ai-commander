//! Relay-side durable exact client binding and explicit typed runtime activation marker.
use crate::wire::{AccessMode, FullRuntimeContract};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub(crate) const ACCOUNT_WIDE_CLIENT_ID: &str = "*";

pub(crate) fn valid_client_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 2048 && !id.chars().any(char::is_control)
}

#[derive(Clone)]
pub(crate) struct DeviceBinding {
    client_id: String,
    grant_id: Uuid,
    epoch: u64,
    wire_pending: bool,
    runtime_activated: bool,
    access_mode: AccessMode,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BindingStamp {
    grant_id: Uuid,
    epoch: u64,
    client_id_digest: [u8; 32],
    #[serde(default = "ordinary_mode", skip_serializing_if = "is_ordinary_mode")]
    access_mode: AccessMode,
}
fn ordinary_mode() -> AccessMode {
    AccessMode::FullCurrentAccountV1
}
fn is_ordinary_mode(mode: &AccessMode) -> bool {
    *mode == ordinary_mode()
}
impl DeviceBinding {
    pub(crate) fn new(client_id: String, grant_id: Uuid, epoch: u64) -> Result<Self> {
        Self::new_mode(client_id, grant_id, epoch, ordinary_mode())
    }
    pub(crate) fn new_account_mode(
        grant_id: Uuid,
        epoch: u64,
        access_mode: AccessMode,
    ) -> Result<Self> {
        Self::new_mode(
            ACCOUNT_WIDE_CLIENT_ID.to_owned(),
            grant_id,
            epoch,
            access_mode,
        )
    }
    pub(crate) fn new_mode(
        client_id: String,
        grant_id: Uuid,
        epoch: u64,
        access_mode: AccessMode,
    ) -> Result<Self> {
        ensure!(
            valid_client_id(&client_id),
            "invalid durable client identity"
        );
        ensure!(
            !grant_id.is_nil() && epoch > 0 && epoch <= i64::MAX as u64,
            "invalid durable grant"
        );
        Ok(Self {
            client_id,
            grant_id,
            epoch,
            wire_pending: true,
            runtime_activated: false,
            access_mode,
        })
    }
    pub(crate) fn restored(
        client_id: String,
        grant_id: Uuid,
        epoch: u64,
        wire_pending: bool,
    ) -> Result<Self> {
        Self::restored_runtime(client_id, grant_id, epoch, wire_pending, None)
    }
    pub(crate) fn restored_runtime(
        client_id: String,
        grant_id: Uuid,
        epoch: u64,
        wire_pending: bool,
        contract: Option<&str>,
    ) -> Result<Self> {
        Self::restored_mode(
            client_id,
            grant_id,
            epoch,
            wire_pending,
            ordinary_mode(),
            contract,
        )
    }
    pub(crate) fn restored_mode(
        client_id: String,
        grant_id: Uuid,
        epoch: u64,
        wire_pending: bool,
        mode: AccessMode,
        contract: Option<&str>,
    ) -> Result<Self> {
        let mut binding = Self::new_mode(client_id, grant_id, epoch, mode)?;
        binding.wire_pending = wire_pending;
        binding.runtime_activated = match (mode, wire_pending, contract) {
            (AccessMode::FullCurrentAccountV1, _, None) => false,
            (AccessMode::FullLinuxRootV1, true, Some("linux_root_pending_v1")) => false,
            (_, false, Some(value)) if value == binding.runtime_contract() => true,
            _ => anyhow::bail!("invalid durable full runtime marker"),
        };
        Ok(binding)
    }
    pub(crate) fn access_mode(&self) -> AccessMode {
        self.access_mode
    }
    // A distinct non-null pending marker makes older relays reject every
    // root binding, including one not yet activated, instead of downgrading it.
    pub(crate) fn pending_contract(&self) -> Option<&'static str> {
        match self.access_mode {
            AccessMode::FullCurrentAccountV1 => None,
            AccessMode::FullLinuxRootV1 => Some("linux_root_pending_v1"),
        }
    }
    pub(crate) fn runtime_contract(&self) -> &'static str {
        FullRuntimeContract::for_access_mode(self.access_mode).as_str()
    }
    pub(crate) fn runtime_activated(&self) -> bool {
        self.runtime_activated && !self.wire_pending
    }
    pub(crate) fn mark_runtime_activated(&mut self) {
        // Caller must have committed exact durable runtime CAS first.
        self.runtime_activated = true;
        self.wire_pending = false;
    }
    pub(crate) fn wire_pending(&self) -> bool {
        self.wire_pending
    }
    pub(crate) fn exact_client_id(&self) -> &str {
        &self.client_id
    }
    pub(crate) fn grant_id(&self) -> Uuid {
        self.grant_id
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }
    pub(crate) fn access_grant(&self) -> Option<crate::wire::AccessGrant> {
        let client_id_digest: String = crate::wire::digest(&self.client_id)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        crate::wire::AccessGrant::new(
            self.access_mode,
            self.grant_id,
            self.epoch,
            client_id_digest,
        )
        .ok()
    }
    pub(crate) fn is_account_wide(&self) -> bool {
        self.client_id == ACCOUNT_WIDE_CLIENT_ID
    }
    pub(crate) fn allows(&self, client_id: Option<&str>) -> bool {
        if self.is_account_wide() {
            client_id.is_some()
        } else {
            client_id.is_some_and(|id| id == self.client_id)
        }
    }
    pub(crate) fn stamp(&self) -> BindingStamp {
        BindingStamp {
            grant_id: self.grant_id,
            epoch: self.epoch,
            client_id_digest: crate::wire::digest(&self.client_id),
            access_mode: self.access_mode,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_bound_principal_and_stamp() {
        let grant = Uuid::new_v4();
        let a = DeviceBinding::new("client-A".into(), grant, 1).unwrap();
        assert!(a.allows(Some("client-A")));
        let account =
            DeviceBinding::new_account_mode(grant, 1, AccessMode::FullCurrentAccountV1).unwrap();
        assert!(account.is_account_wide());
        assert!(account.allows(Some("client-A")));
        assert!(account.allows(Some("client-B")));
        assert!(!account.allows(None));
        let root =
            DeviceBinding::new_mode("client-A".into(), grant, 1, AccessMode::FullLinuxRootV1)
                .unwrap();
        assert_ne!(a.stamp(), root.stamp());
        let old_stamp = serde_json::to_value(a.stamp()).unwrap();
        assert!(old_stamp.get("access_mode").is_none());
        assert_eq!(
            serde_json::from_value::<BindingStamp>(old_stamp).unwrap(),
            a.stamp()
        );
        assert_eq!(
            serde_json::to_value(root.stamp()).unwrap()["access_mode"],
            "full_linux_root_v1"
        );
        assert!(root.allows(Some("client-A")));
        assert!(!root.allows(Some("client-B")));
        assert!(!a.allows(Some("client-a")));
        assert!(!a.allows(None));
        assert_ne!(
            a.stamp(),
            DeviceBinding::new("client-A".into(), grant, 2)
                .unwrap()
                .stamp()
        );
        assert_ne!(
            a.stamp(),
            DeviceBinding::new("client-B".into(), grant, 1)
                .unwrap()
                .stamp()
        );
        assert!(DeviceBinding::new("".into(), grant, 1).is_err());
        assert!(DeviceBinding::new("client\n".into(), grant, 1).is_err());
        assert!(DeviceBinding::new("client-A".into(), Uuid::nil(), 1).is_err());
        assert!(DeviceBinding::new("client-A".into(), grant, 0).is_err());
    }
}
