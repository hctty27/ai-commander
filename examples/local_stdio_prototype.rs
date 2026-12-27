//! TEST-only stdio prototype. This executable is deliberately not part of
//! the product Agent command or release assets. Actual native Executor is
//! scoped to an explicitly selected synthetic fixture root; full-account
//! local authority/kernel integration is still a separate task.
#[path = "../src/bin/agent/platform.rs"]
mod agent_platform;
#[path = "../src/local_mcp_stdio.rs"]
mod local_mcp_stdio;
#[path = "../src/local_tool_catalog.rs"]
mod local_tool_catalog;

use ai_commander::tools::Executor;
use anyhow::{Result, ensure};
use local_mcp_stdio::LocalEngine;
use serde_json::Value;
use std::{io, path::PathBuf};

struct FixtureEngine(Executor);
impl LocalEngine for FixtureEngine {
    fn capabilities(&self) -> &[&str] {
        &[
            "read_file",
            "read_multiple_files",
            "get_file_info",
            "list_directory",
            "write_file",
            "edit_block",
            "create_directory",
            "move_file",
        ]
    }
    fn invoke(&mut self, name: &str, args: &Value) -> Value {
        self.0.invoke(name, args)
    }
    fn disconnect(&mut self) -> Result<()> {
        self.0.disconnect()
    }
}
fn main() -> Result<()> {
    ensure!(
        matches!(
            std::env::var("AIC_TEST_LOCAL_STDIO_PROTOTYPE").as_deref(),
            Ok("1")
        ),
        "unregistered local stdio fixture only"
    );
    agent_platform::require_unprivileged(
        "local stdio fixture requires the actual ordinary OS account",
    )?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 3 && args[0] == "--fixture-root" && args[2] == "--confirm-fixture-scope",
        "expected explicit synthetic fixture directory and local consent"
    );
    let root = PathBuf::from(&args[1]);
    ensure!(root.is_absolute(), "fixture root must be absolute");
    let root = root.canonicalize()?;
    ensure!(
        root.is_dir() && root.parent().is_some(),
        "synthetic fixture directory required"
    );
    let mut engine = FixtureEngine(Executor::new(&root)?.with_write(true));
    let stdin = io::stdin();
    let stdout = io::stdout();
    local_mcp_stdio::serve(stdin.lock(), stdout.lock(), &mut engine)
}

#[cfg(test)]
#[test]
fn catalog_matches_actual_current_verified_native_inventory() {
    let specs = local_tool_catalog::native_tool_catalog();
    let mut names = specs.iter().map(|s| s.name).collect::<Vec<_>>();
    let mut expected = ai_commander::wire::FULL_RUNTIME_CAPABILITIES_V1.to_vec();
    names.sort_unstable();
    expected.sort_unstable();
    assert_eq!(names, expected);
}
