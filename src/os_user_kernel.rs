//! Typed native execution boundary shared by remote and local stdio modes.
//! Remote transport must still prove the exact current access grant and job
//! stamp; the independent local launcher has a process-lifetime OS-account
//! consent, never a synthetic cloud stamp.
use super::*;
use crate::full_runtime_client::{
    ValidatedOsUserLaunch, VerifiedCurrentAccessGrant, VerifiedFullJob,
};
use crate::local_execution_authority::LocalExecutionAuthority;
use crate::wire::FullRuntimeStamp;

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

/// Only this module can construct an execution call, after one of the
/// two distinct authorities has been checked. Process dispatch receives
/// the same parser/owned-session policy without constructing remote grants.
pub(crate) struct CheckedNativeCall<'a> {
    tool: &'a str,
    arguments: &'a Value,
}
impl CheckedNativeCall<'_> {
    pub(crate) fn tool(&self) -> &str {
        self.tool
    }
    pub(crate) fn arguments(&self) -> &Value {
        self.arguments
    }
}

struct NativeExecutionCore {
    context: Arc<OsUserPathContext>,
    executor: Executor,
}
impl NativeExecutionCore {
    fn initialize(
        cwd: &Path,
        home: &Path,
        protected: &[PathBuf],
        linux_root: bool,
    ) -> Result<Self> {
        ensure!(
            !protected.is_empty(),
            "OS-account private control paths missing"
        );
        #[cfg(target_os = "linux")]
        let context = if linux_root {
            OsUserPathContext::new_linux_root(cwd, home, protected)
        } else {
            OsUserPathContext::new(cwd, home, protected)
        };
        #[cfg(windows)]
        let context = {
            ensure!(!linux_root, "Linux-root mode unsupported on this platform");
            OsUserPathContext::new(cwd, home, protected)
        };
        let context =
            Arc::new(context.context("initialize actual held OS-user filesystem context")?);
        let current = context.resolve(cwd, OsUserPathIntent::Target)?;
        context.revalidate(&current)?;
        ensure!(
            current.effective == context.cwd()
                && current.parent.metadata(&current.relative)?.is_dir(),
            "OS-account cwd identity not ready"
        );
        let executor = Executor::new(context.cwd())?;
        Ok(Self { context, executor })
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &crate::wire::FULL_RUNTIME_CAPABILITIES_V1
    }

    fn invoke(&self, call: &CheckedNativeCall<'_>) -> Value {
        let checked = (|| -> Result<()> {
            ensure!(
                self.capabilities().contains(&call.tool()),
                "OS-account tool not yet supported by the verified native kernel"
            );
            let cwd = self
                .context
                .resolve(self.context.cwd(), OsUserPathIntent::Target)?;
            self.context.revalidate(&cwd)?;
            Ok(())
        })();
        match checked {
            Ok(()) => {
                if FILE_CAPABILITIES.contains(&call.tool()) {
                    return self.executor.invoke_held_os_user_file(
                        &self.context,
                        call.tool(),
                        call.arguments(),
                    );
                }
                if SEARCH_TOOLS.contains(&call.tool()) {
                    return self.executor.invoke_held_os_user_search(
                        Arc::clone(&self.context),
                        call.tool(),
                        call.arguments(),
                    );
                }
                self.executor
                    .processes
                    .invoke_os_user_core(call, self.executor.config.read_limit())
            }
            Err(error) => fail(format!("{error:#}")),
        }
    }

    fn disconnect(&self) -> Result<()> {
        self.executor.disconnect()
    }
}

pub(crate) struct OsUserKernel {
    local: ValidatedOsUserLaunch,
    stamp: FullRuntimeStamp,
    core: NativeExecutionCore,
}
impl OsUserKernel {
    pub(crate) fn initialize(
        local: &ValidatedOsUserLaunch,
        binding: &VerifiedCurrentAccessGrant,
    ) -> Result<Self> {
        // Unchanged remote authority boundary: actual current token and
        // locally validated receipt plus exact authenticated grant.
        local.validate_current()?;
        local.receipt().validate_launch(
            local.receipt().launch_version(),
            local.subject(),
            local.cwd(),
            local.relay_origin(),
            crate::local_policy::os_user::LegacyScope::default(),
        )?;
        ensure!(
            binding.stamp().access_grant().mode() == local.receipt().wire_access_mode(),
            "local access profile and authenticated grant mismatch"
        );
        let core = NativeExecutionCore::initialize(
            local.cwd(),
            local.home(),
            local.protected_paths(),
            local.receipt().is_linux_root(),
        )?;
        Ok(Self {
            local: local.clone(),
            stamp: binding.stamp().clone(),
            core,
        })
    }

    pub(crate) fn capabilities(&self) -> &'static [&'static str] {
        self.core.capabilities()
    }

    pub(crate) fn invoke(&self, job: &VerifiedFullJob) -> Value {
        let checked = (|| -> Result<()> {
            ensure!(
                job.stamp() == &self.stamp,
                "OS-account job generation or grant mismatch"
            );
            self.local.validate_current()?;
            Ok(())
        })();
        match checked {
            Ok(()) => self.core.invoke(&CheckedNativeCall {
                tool: job.tool(),
                arguments: job.arguments(),
            }),
            Err(error) => fail(format!("{error:#}")),
        }
    }

    pub(crate) fn disconnect(&self) -> Result<()> {
        self.core.disconnect()
    }
}

/// Independent local caller: authority originates in the local configured
/// subprocess, not relay credentials, device routing or a wire transcript.
pub(crate) struct LocalOsUserKernel {
    local: LocalExecutionAuthority,
    core: NativeExecutionCore,
}
impl LocalOsUserKernel {
    pub(crate) fn initialize(local: LocalExecutionAuthority) -> Result<Self> {
        local.validate_current()?;
        let core = NativeExecutionCore::initialize(
            local.cwd(),
            local.home(),
            local.protected_paths(),
            local.linux_root(),
        )?;
        Ok(Self { local, core })
    }
    pub(crate) fn capabilities(&self) -> &'static [&'static str] {
        self.core.capabilities()
    }
    pub(crate) fn invoke(&self, tool: &str, args: &Value) -> Value {
        let checked = (|| -> Result<()> {
            self.local.validate_current()?;
            ensure!(
                args.is_object() && args.get("deviceId").is_none(),
                "no cloud device routing in local stdio"
            );
            ensure!(
                tool != "read_file" || args.get("isUrl").is_none_or(|v| v == &json!(false)),
                "local stdio does not fetch network URLs"
            );
            ensure!(
                tool != "edit_block"
                    || ["range", "content", "options"]
                        .iter()
                        .all(|k| args.get(*k).is_none()),
                "structured document editing not available in this local profile"
            );
            Ok(())
        })();
        match checked {
            Ok(()) => self.core.invoke(&CheckedNativeCall {
                tool,
                arguments: args,
            }),
            Err(error) => fail(format!("{error:#}")),
        }
    }
    pub(crate) fn disconnect(&self) -> Result<()> {
        self.core.disconnect()
    }
}
