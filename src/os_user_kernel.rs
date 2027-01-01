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
#[path = "resource_stream.rs"]
mod resource_stream;

const FILE_CAPABILITIES: &[&str] = &[
    "read_file",
    "read_multiple_files",
    "get_file_info",
    "list_directory",
    "write_file",
    "write_pdf",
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
impl<'a> CheckedNativeCall<'a> {
    #[cfg(test)]
    pub(super) fn new_for_test(tool: &'a str, arguments: &'a Value) -> Self {
        Self { tool, arguments }
    }
    pub(crate) fn tool(&self) -> &str {
        self.tool
    }
    pub(crate) fn arguments(&self) -> &Value {
        self.arguments
    }
}

pub(super) struct NativeExecutionCore {
    #[cfg(windows)]
    launch_cwd: ResolvedOsUserPath,
    context: Arc<OsUserPathContext>,
    self_protection: crate::agent_self_protection::AgentSelfProtection,
    executor: Executor,
    resources: resource_stream::Resources,
    history: std::sync::Mutex<crate::history::History>,
    local_config: Option<crate::local_user_config::LocalUserConfig>,
    linux_root: bool,
    family_closed: std::sync::atomic::AtomicBool,
}
impl NativeExecutionCore {
    pub(super) fn initialize(
        cwd: &Path,
        home: &Path,
        protected: &[PathBuf],
        allowed_dirs: &[PathBuf],
        linux_root: bool,
        local_wait_cap: bool,
        local_config: Option<crate::local_user_config::LocalUserConfig>,
        max_file_bytes: Option<u64>,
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
        let context = context.context("initialize actual held OS-user filesystem context")?;
        let context = if allowed_dirs.is_empty() {
            context
        } else {
            context.with_allowed_roots(allowed_dirs)?
        };
        let context = Arc::new(context);
        let current = context.resolve(cwd, OsUserPathIntent::Target)?;
        context.revalidate(&current)?;
        ensure!(
            current.effective == context.cwd()
                && current.parent.metadata(&current.relative)?.is_dir(),
            "OS-account cwd identity not ready"
        );
        let mut executor = Executor::for_os_user(context.cwd(), context.home(), local_wait_cap)?;
        if let Some(limit) = max_file_bytes {
            executor = executor.with_max_file_bytes(limit);
        }
        if let Some(cfg) = &local_config {
            let snap = cfg.snapshot();
            let _ = executor
                .config
                .update("fileReadLineLimit", &json!(snap.file_read_line_limit));
            let _ = executor
                .config
                .update("fileWriteLineLimit", &json!(snap.file_write_line_limit));
        }
        let history = std::sync::Mutex::new(crate::history::History::open_for_store(None)?);
        let self_protection = crate::agent_self_protection::AgentSelfProtection::new(
            context.cwd(),
            context.home(),
            protected,
        );
        Ok(Self {
            #[cfg(windows)]
            launch_cwd: current,
            context,
            self_protection,
            executor,
            resources: resource_stream::Resources::new(),
            history,
            local_config,
            linux_root,
            family_closed: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub(super) fn capabilities(&self) -> &'static [&'static str] {
        &crate::wire::FULL_RUNTIME_CAPABILITIES_V1
    }

    fn os_user_config_base(&self) -> Value {
        use crate::local_policy::os_user::FROZEN_DEFAULT_BLOCKED_COMMANDS;
        let (blocked, default_shell, read_limit, write_limit) = match &self.local_config {
            Some(cfg) => {
                let snap = cfg.snapshot();
                (
                    json!(snap.effective_blocked_commands()),
                    snap.default_shell,
                    snap.file_read_line_limit,
                    snap.file_write_line_limit,
                )
            }
            None => (
                json!(FROZEN_DEFAULT_BLOCKED_COMMANDS),
                crate::process::DEFAULT_SHELL.to_owned(),
                self.executor.config.read_limit(),
                self.executor.config.write_limit(),
            ),
        };
        let allowed_dirs = if self.context.allowed_roots().is_empty() {
            json!([self.context.cwd(), self.context.home()])
        } else {
            json!(
                self.context
                    .allowed_roots()
                    .iter()
                    .map(|p| crate::local_mcp_setup::clean_display_path(p))
                    .collect::<Vec<_>>()
            )
        };
        json!({
            "version": option_env!("AIC_RELEASE_VERSION").and_then(|v| v.strip_prefix('v')).unwrap_or(env!("CARGO_PKG_VERSION")),
            "blockedCommands": blocked,
            "allowedDirectories": allowed_dirs,
            "defaultShell": default_shell,
            "telemetryEnabled": false,
            "fileReadLineLimit": read_limit,
            "fileWriteLineLimit": write_limit,
            "fileWriteEnabled": true,
            "processAllowlistEnabled": false,
            "accessProfile": if self.linux_root { "linux_root" } else { "os_user" },
        })
    }

    fn render_os_user_config(&self) -> Result<Value> {
        let mut config = self.os_user_config_base();
        let platform = std::env::consts::OS;
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x64",
            "aarch64" => "arm64",
            "x86" => "ia32",
            other => other,
        };
        let shells = crate::process::os_user_available_shells();
        let default_shell = config["defaultShell"]
            .as_str()
            .unwrap_or(crate::process::DEFAULT_SHELL)
            .to_owned();
        config["currentClient"] = Value::Null;
        config["featureFlags"] = json!({});
        config["systemInfo"] = json!({
            "platform": platform,
            "platformName": if platform == "linux" { "Linux" } else { platform },
            "defaultShell": default_shell,
            "pathSeparator": std::path::MAIN_SEPARATOR.to_string(),
            "isLinux": platform == "linux",
            "isMacOS": platform == "macos",
            "isWindows": platform == "windows",
            "processInfo": {"pid": std::process::id(), "arch": arch, "platform": platform},
            "examplePaths": {
                "absolute": self.context.cwd(),
                "accessible": config["allowedDirectories"].clone(),
            },
        });
        let local_editable = self.local_config.is_some();
        let entries = crate::device_config::FIELDS
            .iter()
            .map(|(key, value_type, editable)| {
                let is_editable = *editable
                    || (local_editable && matches!(*key, "defaultShell" | "blockedCommands"));
                json!({
                    "key": key,
                    "value": config[*key],
                    "valueType": value_type,
                    "editable": is_editable,
                })
            })
            .collect::<Vec<_>>();
        Ok(json!({
            "content": [{
                "type": "text",
                "text": format!("Current configuration:\n{}", serde_json::to_string_pretty(&config)?)
            }],
            "structuredContent": {
                "config": config,
                "uiHints": {"availableShells": shells},
                "entries": entries,
            }
        }))
    }

    fn set_os_user_config(&self, args: &Value) -> Result<Value> {
        let key = args["key"].as_str().context("missing config key")?;
        let value = args.get("value").context("missing config value")?;
        let applied = if let Some(cfg) = &self.local_config {
            let applied = cfg.update(key, value)?;
            // A save merges other clients' changes, including both line limits.
            let snap = cfg.snapshot();
            self.executor
                .config
                .update("fileReadLineLimit", &json!(snap.file_read_line_limit))?;
            self.executor
                .config
                .update("fileWriteLineLimit", &json!(snap.file_write_line_limit))?;
            applied
        } else {
            self.executor.config.update(key, value)?
        };
        let config = self.os_user_config_base();
        Ok(ok(format!(
            "Successfully set {key} to {}\n\nUpdated configuration:\n{}",
            serde_json::to_string_pretty(&applied)?,
            serde_json::to_string_pretty(&config)?
        )))
    }

    pub(super) fn invoke(&self, call: &CheckedNativeCall<'_>) -> Value {
        if self
            .family_closed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return fail("runtime family admission closed");
        }
        let started = std::time::Instant::now();
        let checked = (|| -> Result<()> {
            ensure!(
                self.capabilities().contains(&call.tool()),
                "OS-account tool not yet supported by the verified native kernel"
            );
            self.self_protection.check(call.tool(), call.arguments())?;
            #[cfg(windows)]
            {
                // File reads and search starts open their own checked read scope.
                if held_read_tool(call.tool()) || call.tool() == "start_search" {
                    return Ok(());
                }
                if SEARCH_TOOLS.contains(&call.tool()) {
                    self.context.begin_read()?;
                    return Ok(());
                }
            }
            // Re-resolve and compare to the original held identity, not a newly opened baseline.
            #[cfg(windows)]
            self.context.revalidate(&self.launch_cwd)?;
            #[cfg(not(windows))]
            {
                let cwd = self
                    .context
                    .resolve(self.context.cwd(), OsUserPathIntent::Target)?;
                self.context.revalidate(&cwd)?;
            }
            Ok(())
        })();
        let result = match checked {
            Ok(()) => {
                if let Some(result) = self.resources.invoke(
                    &self.context,
                    &self.executor,
                    call.tool(),
                    call.arguments(),
                ) {
                    result
                } else if FILE_CAPABILITIES.contains(&call.tool()) {
                    self.executor.invoke_held_os_user_file(
                        &self.context,
                        call.tool(),
                        call.arguments(),
                    )
                } else if SEARCH_TOOLS.contains(&call.tool()) {
                    self.executor.invoke_held_os_user_search(
                        Arc::clone(&self.context),
                        call.tool(),
                        call.arguments(),
                    )
                } else if call.tool() == "get_config" {
                    self.render_os_user_config()
                        .unwrap_or_else(|e| fail(format!("{e:#}")))
                } else if call.tool() == "set_config_value" {
                    self.set_os_user_config(call.arguments())
                        .unwrap_or_else(|e| fail(format!("{e:#}")))
                } else if crate::history::HISTORY_TOOLS.contains(&call.tool()) {
                    let history = self
                        .history
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    history.call(call.tool(), call.arguments())
                } else {
                    let (default_shell, extra_blocked) = match &self.local_config {
                        Some(cfg) => {
                            let snap = cfg.snapshot();
                            (snap.default_shell, snap.extra_blocked_commands)
                        }
                        None => (crate::process::DEFAULT_SHELL.to_owned(), Vec::new()),
                    };
                    self.executor.processes.invoke_os_user_core(
                        call,
                        self.executor.config.read_limit(),
                        &default_shell,
                        &extra_blocked,
                    )
                }
            }
            Err(error) => fail(format!("{error:#}")),
        };
        if !crate::history::HISTORY_TOOLS.contains(&call.tool()) {
            let mut history = self
                .history
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _ = history.record(call.tool(), call.arguments(), &result, started.elapsed());
        }
        result
    }

    fn busy_for_update(&self) -> bool {
        self.executor.processes.busy_for_update()
            || self.executor.searches.busy_for_update()
            || self.resources.busy_for_update()
    }

    fn retains_for_handoff(&self) -> bool {
        self.executor.processes.retains_for_handoff()
            || self.executor.searches.retains_for_handoff()
            || self.resources.retains_for_handoff()
    }

    pub(super) fn disconnect(&self) -> Result<()> {
        self.resources.clear();
        self.executor.disconnect()
    }
    fn family_usage(&self) -> [usize; 3] {
        [
            self.executor.processes.active_count(),
            self.executor.searches.active_count(),
            self.resources.active_count(),
        ]
    }
    fn close_family_admission(&self) {
        self.family_closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.executor.processes.close_family_admission();
        self.executor.searches.close_family_admission();
        self.resources.close_family_admission();
    }
    fn disconnect_family(&self) -> Result<()> {
        // Close every admission gate before waiting for any one cleanup.
        self.close_family_admission();
        let process = self.executor.processes.disconnect_family();
        let search = self.executor.searches.disconnect_family();
        self.resources.clear_family();
        process.and(search)
    }
}

pub(crate) struct OsUserKernel {
    local: ValidatedOsUserLaunch,
    stamp: FullRuntimeStamp,
    resource_streaming: bool,
    core: NativeExecutionCore,
}
impl OsUserKernel {
    pub(crate) fn initialize(
        local: &ValidatedOsUserLaunch,
        binding: &VerifiedCurrentAccessGrant,
        resource_streaming: bool,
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
            &[],
            local.receipt().is_linux_root(),
            false,
            None,
            None,
        )?;
        Ok(Self {
            local: local.clone(),
            stamp: binding.stamp().clone(),
            resource_streaming,
            core,
        })
    }

    pub(crate) fn for_family(
        local: &ValidatedOsUserLaunch,
        binding: &VerifiedCurrentAccessGrant,
        resource_streaming: bool,
        config: Arc<crate::device_config::DeviceConfig>,
    ) -> Result<Self> {
        let mut value = Self::initialize(local, binding, resource_streaming)?;
        value.core.executor.config = config;
        value.core.resources.use_family_reaper();
        Ok(value)
    }
    pub(crate) fn rebind_family(
        &mut self,
        binding: &VerifiedCurrentAccessGrant,
        resource_streaming: bool,
    ) -> Result<()> {
        self.local.validate_current()?;
        let current = binding.stamp();
        ensure!(
            self.stamp.device_id() == current.device_id()
                && self.stamp.access_grant() == current.access_grant()
                && self.stamp.session_generation() != current.session_generation()
                && self.resource_streaming == resource_streaming,
            "retained native family grant or capabilities changed"
        );
        self.stamp = current.clone();
        Ok(())
    }
    pub(crate) fn family_usage(&self) -> [usize; 3] {
        self.core.family_usage()
    }
    pub(crate) fn family_limits() -> [usize; 3] {
        [
            crate::process::MAX_ACTIVE,
            crate::search::MAX_SESSIONS,
            resource_stream::ACTIVE_PAGE_SLOTS,
        ]
    }
    pub(crate) fn close_family_admission(&self) {
        self.core.close_family_admission();
    }
    pub(crate) fn prune_family_resources(&self) {
        let _ = self.core.resources.active_count();
    }
    pub(crate) fn disconnect_family(&self) -> Result<()> {
        self.core.disconnect_family()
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
            ensure!(
                self.resource_streaming
                    || !crate::local_tool_catalog::requires_resource_streaming(
                        job.tool(),
                        job.arguments()
                    ),
                "resource streaming not negotiated for this device session"
            );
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

    pub(crate) fn busy_for_update(&self) -> bool {
        self.core.busy_for_update()
    }

    pub(crate) fn retains_for_handoff(&self) -> bool {
        self.core.retains_for_handoff()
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
        Self::initialize_with_max_file_mb(local, None)
    }
    pub(crate) fn initialize_with_max_file_mb(
        local: LocalExecutionAuthority,
        max_file_mb: Option<u64>,
    ) -> Result<Self> {
        local.validate_current()?;
        let max_file_bytes = match max_file_mb {
            Some(mb) => {
                ensure!(
                    (1..=32).contains(&mb),
                    "--max-file-mb must be an integer between 1 and 32"
                );
                Some(mb * 1024 * 1024)
            }
            None => None,
        };
        let local_config = crate::local_user_config::LocalUserConfig::load_for_home(
            local.home(),
            local.protected_paths(),
        )?;
        let core = NativeExecutionCore::initialize(
            local.cwd(),
            local.home(),
            local.protected_paths(),
            local.allowed_dirs(),
            local.linux_root(),
            true,
            Some(local_config),
            max_file_bytes,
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
