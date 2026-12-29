//! Actual local MCP entrypoint: explicit current OS-account consent, same
//! native held kernel as remote, no pairing, TLS or cloud token construction.
use crate::{
    agent_platform::LocalStop,
    local_execution_authority::LocalExecutionAuthority,
    local_mcp_stdio::{LocalEngine, LocalStdioOptions, serve_local_stdio_with_options},
    tools::LocalOsUserKernel,
};
use anyhow::Result;
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

pub use crate::local_execution_authority::LocalAccessMode;

#[derive(Clone, Debug)]
pub struct LocalMcpOptions {
    pub mode: LocalAccessMode,
    pub cwd: Option<PathBuf>,
    pub allowed_dirs: Vec<PathBuf>,
    pub allow_url_read: bool,
    pub max_file_mb: Option<u64>,
}

impl LocalEngine for LocalOsUserKernel {
    fn capabilities(&self) -> &[&str] {
        LocalOsUserKernel::capabilities(self)
    }
    fn invoke(&self, tool: &str, args: &Value) -> Value {
        LocalOsUserKernel::invoke(self, tool, args)
    }
    fn disconnect(&self) -> Result<()> {
        LocalOsUserKernel::disconnect(self)
    }
}

/// Called only by the explicit local Agent command. The CLI flags are
/// local consent; stdin is reserved exclusively for MCP protocol messages.
pub fn run_local_mcp(
    mode: LocalAccessMode,
    cwd: Option<&Path>,
    allow_url_read: bool,
) -> Result<()> {
    run_local_mcp_with_options(LocalMcpOptions {
        mode,
        cwd: cwd.map(Path::to_path_buf),
        allowed_dirs: Vec::new(),
        allow_url_read,
        max_file_mb: None,
    })
}

#[tokio::main]
pub async fn run_local_mcp_with_options(options: LocalMcpOptions) -> Result<()> {
    let authority = LocalExecutionAuthority::from_confirmed_launcher_with_dirs(
        options.mode,
        options.cwd.as_deref(),
        &options.allowed_dirs,
    )?;
    let kernel = Arc::new(LocalOsUserKernel::initialize_with_max_file_mb(
        authority,
        options.max_file_mb,
    )?);
    #[cfg(target_os = "linux")]
    let mut stop = Some(LocalStop::new()?);
    // Windows GUI-launched MCP subprocesses may not have an attached
    // console. EOF still performs owned cleanup; do not consume stdin
    // with the remote service's separate STOP pipe mechanism.
    #[cfg(windows)]
    let mut stop = LocalStop::new().ok();
    let stop_signal = async {
        if let Some(handler) = stop.as_mut() {
            handler.wait().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    if options.mode == LocalAccessMode::LinuxRoot {
        eprintln!(
            "AI Commander local MCP: explicitly confirmed actual Linux root account; machine-wide OS privileges. No cloud pairing."
        );
    } else {
        eprintln!(
            "AI Commander local MCP: explicitly confirmed current ordinary OS account. No cloud pairing."
        );
    }
    if !options.allowed_dirs.is_empty() {
        eprintln!(
            "AI Commander local MCP: filesystem/search narrowed to {} --allow-dir director{}.",
            options.allowed_dirs.len(),
            if options.allowed_dirs.len() == 1 {
                "y"
            } else {
                "ies"
            }
        );
    }
    if let Some(mb) = options.max_file_mb {
        eprintln!(
            "AI Commander local MCP: opt-in --max-file-mb {mb} MiB active for document reads and content search."
        );
    }
    if options.allow_url_read {
        eprintln!(
            "AI Commander local MCP: public HTTP(S) URL reads enabled (SSRF-protected, no private/loopback targets)."
        );
    }
    serve_local_stdio_with_options(
        kernel,
        stop_signal,
        LocalStdioOptions {
            allow_url_read: options.allow_url_read,
        },
    )
    .await
}
