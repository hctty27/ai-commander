use super::{PrivateFiles, Record};
use crate::agent_state::{BoundInstalledExecutable, WindowsInstallPrefix};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::path::Path;

pub(super) struct Files {
    prefix: WindowsInstallPrefix,
    running: BoundInstalledExecutable,
}
#[derive(Deserialize)]
struct LaunchIdentity {
    sha256: String,
}
impl Files {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let prefix = WindowsInstallPrefix::open_existing(path)?;
        let launch: LaunchIdentity = serde_json::from_slice(&prefix.read_launch()?)?;
        let running = prefix.bind_running_executable(&launch.sha256)?;
        Ok(Self { prefix, running })
    }
}

impl PrivateFiles for Files {
    fn transaction<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        self.prefix.recheck_bound_executable(&self.running)?;
        self.prefix.transaction(operation)
    }
    fn read_transaction<T>(&self, operation: impl Fn() -> Result<T>) -> Result<T> {
        self.prefix.recheck_bound_executable(&self.running)?;
        self.prefix.read_shared_space_mailbox(operation)
    }
    fn read(&self, record: Record) -> Result<Option<Vec<u8>>> {
        self.prefix.recheck_bound_executable(&self.running)?;
        self.prefix.read(record)
    }
    fn write(&self, record: Record, bytes: &[u8]) -> Result<()> {
        self.prefix.recheck_bound_executable(&self.running)?;
        self.prefix.write(record, bytes)
    }
}

// Used only by the already verified, same-account installed tray controller.
// It cannot grant; the exact runtime consumes its own ticket once.
impl PrivateFiles for WindowsInstallPrefix {
    fn transaction<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        self.with_shared_space_mailbox_lock(operation)
    }
    fn read(&self, record: Record) -> Result<Option<Vec<u8>>> {
        self.read_shared_space_record(record.name())
    }
    fn write(&self, record: Record, bytes: &[u8]) -> Result<()> {
        ensure!(
            bytes.len() <= record.limit(),
            "shared-space record exceeds size bound"
        );
        self.write_shared_space_record(record.name(), bytes)
    }
}
