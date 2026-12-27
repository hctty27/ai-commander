//! Relay-side durable exact client binding and explicit typed runtime activation marker.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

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
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BindingStamp {
    grant_id: Uuid,
    epoch: u64,
    client_id_digest: [u8; 32],
}
impl DeviceBinding {
    pub(crate) fn new(client_id: String, grant_id: Uuid, epoch: u64) -> Result<Self> {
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
        let mut binding = Self::new(client_id, grant_id, epoch)?;
        binding.wire_pending = wire_pending;
        binding.runtime_activated = match contract {
            None => false,
            Some("os_user_native_v1") if !wire_pending => true,
            Some(_) => anyhow::bail!("invalid durable full runtime marker"),
        };
        Ok(binding)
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
            crate::wire::AccessMode::FullCurrentAccountV1,
            self.grant_id,
            self.epoch,
            client_id_digest,
        )
        .ok()
    }
    pub(crate) fn allows(&self, client_id: Option<&str>) -> bool {
        client_id.is_some_and(|id| id == self.client_id)
    }
    pub(crate) fn stamp(&self) -> BindingStamp {
        BindingStamp {
            grant_id: self.grant_id,
            epoch: self.epoch,
            client_id_digest: crate::wire::digest(&self.client_id),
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
