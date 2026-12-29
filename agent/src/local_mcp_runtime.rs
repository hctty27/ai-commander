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
use std::{path::Path, sync::Arc};

pub use crate::local_execution_authority::LocalAccessMode;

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
#[tokio::main]
pub async fn run_local_mcp(
    mode: LocalAccessMode,
    cwd: Option<&Path>,
    allow_url_read: bool,
) -> Result<()> {
    let authority = LocalExecutionAuthority::from_confirmed_launcher(mode, cwd)?;
    let kernel = Arc::new(LocalOsUserKernel::initialize(authority)?);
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
    if mode == LocalAccessMode::LinuxRoot {
        eprintln!(
            "AI Commander local MCP: explicitly confirmed actual Linux root account; machine-wide OS privileges. No cloud pairing."
        );
    } else {
        eprintln!(
            "AI Commander local MCP: explicitly confirmed current ordinary OS account. No cloud pairing."
        );
    }
    if allow_url_read {
        eprintln!(
            "AI Commander local MCP: public HTTP(S) URL reads enabled (SSRF-protected, no private/loopback targets)."
        );
    }
    serve_local_stdio_with_options(kernel, stop_signal, LocalStdioOptions { allow_url_read }).await
}
