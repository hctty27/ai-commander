//! Shared held-capability path result for the dormant OS-account executor.
//! No caller-facing access mode is activated by this module.
use cap_std::fs::Dir;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
#[path = "os_user_path_unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "os_user_path_windows.rs"]
mod platform;
#[cfg(windows)]
pub(crate) use platform::WindowsOsUserTextOrigin;
pub(crate) use platform::{OsUserPathContext, TransferTemp, VerifiedTransferDestinationExists};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OsUserPathIntent {
    /// Follow existing target links subject to ordinary OS permissions and
    /// direct protected-state identity checks.
    Target,
    /// Resolve its parent, preserve final directory entry (e.g. native move).
    Entry,
    /// Read-only traversal: do not follow the final reparse/link entry,
    /// but an ordinary ancestor of protected state may still be searched.
    TraversalEntry,
}

pub(crate) struct ResolvedOsUserPath {
    /// Expanded absolute requested path used for client-visible display.
    pub(crate) requested: PathBuf,
    /// Canonical effective target/entry.
    pub(crate) effective: PathBuf,
    /// Canonical existing directory represented by the held capability.
    pub(crate) parent_path: PathBuf,
    pub(crate) parent: Dir,
    /// Validated relative leaf/tail. No filesystem prefix or parent traversal.
    pub(crate) relative: PathBuf,
    /// Platform native pins/expected identities kept alive through I/O.
    pub(crate) guard: platform::PathGuard,
}

#[cfg(windows)]
#[derive(Debug)]
pub(crate) enum TextWriteFailure {
    RolledBack,
    Indeterminate,
}

#[cfg(windows)]
impl std::fmt::Display for TextWriteFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RolledBack => f.write_str("existing text write failed; original bytes restored on held identity"),
            Self::Indeterminate => f.write_str("Do not retry automatically. The write outcome is uncertain; check the file contents first"),
        }
    }
}

#[cfg(all(windows, test))]
std::thread_local! {
    pub(crate) static FAIL_WRITE_POSTCHECKS: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    pub(crate) static WATCH_RESULTS: std::cell::RefCell<std::collections::VecDeque<u32>> = const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

impl OsUserPathContext {
    pub(crate) fn verify_write_postcondition(
        &self,
        target: &ResolvedOsUserPath,
        input: &std::path::Path,
    ) -> anyhow::Result<()> {
        self.revalidate_parent(target)?;
        #[cfg(all(windows, test))]
        if FAIL_WRITE_POSTCHECKS.get() != 0 {
            FAIL_WRITE_POSTCHECKS.set(FAIL_WRITE_POSTCHECKS.get() - 1);
            anyhow::bail!("injected final write check failure");
        }
        #[cfg(windows)]
        if target.guard.is_direct_read() {
            self.revalidate_write(target)?;
            anyhow::ensure!(
                target.parent.metadata(&target.relative)?.is_file(),
                "write postcondition failed"
            );
            return Ok(());
        }
        let after = self.resolve(input, OsUserPathIntent::Target)?;
        anyhow::ensure!(
            after.effective == target.effective
                && after.parent.metadata(&after.relative)?.is_file(),
            "write postcondition failed"
        );
        self.revalidate(&after)
    }
}
