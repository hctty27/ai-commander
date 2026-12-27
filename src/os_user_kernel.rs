//! Typed OS-account execution boundary for the verified runtime transport.
use super::*;
use crate::full_runtime_client::{
    ValidatedOsUserLaunch, VerifiedCurrentAccessGrant, VerifiedFullJob,
};
use crate::wire::FullRuntimeStamp;

// This is a supported tool capability inventory, not a command or directory
// allowlist. File writes still require the actual OS account permissions
// and held per-path checks. Do not advertise unfinished tools as ready.
const FILE_CAPABILITIES: &[&str] = &[
    "read_file",
    "read_multiple_files",
    "get_file_info",
    "list_directory",
    "write_file",
    "edit_block",
    "create_directory",
    "move_file",
];

pub(crate) struct OsUserKernel {
    local: ValidatedOsUserLaunch,
    stamp: FullRuntimeStamp,
    context: Arc<OsUserPathContext>,
    executor: Executor,
}

impl OsUserKernel {
    pub(crate) fn initialize(
        local: &ValidatedOsUserLaunch,
        binding: &VerifiedCurrentAccessGrant,
    ) -> Result<Self> {
        // Transport owns immutable locally validated launch data and the
        // exact authenticated current grant. Neither can be caller-provided
        // JSON. Re-derive actual current ordinary token before readiness.
        local.validate_current()?;
        local.receipt().validate_launch(
            local.receipt().launch_version(),
            local.subject(),
            local.cwd(),
            local.relay_origin(),
            crate::local_policy::os_user::LegacyScope::default(),
        )?;
        ensure!(
            !local.protected_paths().is_empty(),
            "OS-account private control paths missing"
        );
        ensure!(
            binding.stamp().access_grant().mode() == local.receipt().wire_access_mode(),
            "local access profile and authenticated grant mismatch"
        );
        #[cfg(target_os = "linux")]
        let context = if local.receipt().is_linux_root() {
            OsUserPathContext::new_linux_root(local.cwd(), local.home(), local.protected_paths())
        } else {
            OsUserPathContext::new(local.cwd(), local.home(), local.protected_paths())
        };
        #[cfg(windows)]
        let context = OsUserPathContext::new(local.cwd(), local.home(), local.protected_paths());
        let context =
            Arc::new(context.context("initialize actual held OS-user filesystem context")?);
        let cwd = context.resolve(local.cwd(), OsUserPathIntent::Target)?;
        context.revalidate(&cwd)?;
        ensure!(
            cwd.effective == context.cwd() && cwd.parent.metadata(&cwd.relative)?.is_dir(),
            "OS-account cwd identity not ready"
        );
        let executor = Executor::new(context.cwd())?;
        Ok(Self {
            local: local.clone(),
            stamp: binding.stamp().clone(),
            context,
            executor,
        })
    }

    pub(crate) fn capabilities(&self) -> &'static [&'static str] {
        &crate::wire::FULL_RUNTIME_CAPABILITIES_V1
    }

    pub(crate) fn invoke(&self, job: &VerifiedFullJob) -> Value {
        let checked = (|| -> Result<()> {
            ensure!(
                job.stamp() == &self.stamp,
                "OS-account job generation or grant mismatch"
            );
            self.local.validate_current()?;
            ensure!(
                self.capabilities().contains(&job.tool()),
                "OS-account tool not yet supported by the verified native kernel"
            );
            // Root and control-state identity must still be held before
            // dispatching any operand. Files get separate native guards.
            let cwd = self
                .context
                .resolve(self.local.cwd(), OsUserPathIntent::Target)?;
            self.context.revalidate(&cwd)?;
            Ok(())
        })();
        match checked {
            Ok(()) => {
                if FILE_CAPABILITIES.contains(&job.tool()) {
                    return self.executor.invoke_held_os_user_file(
                        &self.context,
                        job.tool(),
                        job.arguments(),
                    );
                }
                if SEARCH_TOOLS.contains(&job.tool()) {
                    return self.executor.invoke_held_os_user_search(
                        Arc::clone(&self.context),
                        job.tool(),
                        job.arguments(),
                    );
                }
                self.executor
                    .processes
                    .invoke_os_user_verified(job, self.executor.config.read_limit())
            }
            Err(error) => fail(format!("{error:#}")),
        }
    }

    pub(crate) fn disconnect(&self) -> Result<()> {
        self.executor.disconnect()
    }
}
