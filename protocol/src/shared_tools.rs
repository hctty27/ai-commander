//! Explicit delegated native tool policy. Cloud and native admission must
//! use the same positive list; adding a new owner tool never implicitly
//! grants it to a shared-space member.
use crate::wire::FULL_RUNTIME_CAPABILITIES_V1;
use serde_json::Value;

/// Only independently authorized, ordinary-account native tools whose
/// family-scoped resources have a defined lease lifecycle. Streaming and
/// continuation arguments still require the exact device session's
/// negotiated resource-streaming flag at Cloud and native admission.
/// URL reads and owner control/configuration remain outside this policy.
pub const SHARED_RUNTIME_TOOLS: &[&str] = &[
    "read_file",
    "read_multiple_files",
    "get_file_info",
    "list_directory",
    "write_file",
    "write_pdf",
    "edit_block",
    "create_directory",
    "move_file",
    "start_process",
    "read_process_output",
    "interact_with_process",
    "list_sessions",
    "list_processes",
    "force_terminate",
    "kill_process",
    "start_search",
    "get_more_search_results",
    "list_searches",
    "stop_search",
    "get_recent_tool_calls",
    "get_usage_stats",
];

pub fn shared_runtime_tool(tool: &str, args: &Value) -> bool {
    args.is_object()
        && SHARED_RUNTIME_TOOLS.contains(&tool)
        && FULL_RUNTIME_CAPABILITIES_V1.contains(&tool)
        && !(tool == "read_file" && args.get("isUrl").is_some_and(|v| v != &Value::Bool(false)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashSet;

    #[test]
    fn shared_tools_are_an_explicit_unique_subset_of_native_contract() {
        let unique: HashSet<_> = SHARED_RUNTIME_TOOLS.iter().copied().collect();
        assert_eq!(unique.len(), SHARED_RUNTIME_TOOLS.len());
        for name in SHARED_RUNTIME_TOOLS {
            assert!(FULL_RUNTIME_CAPABILITIES_V1.contains(name));
            assert!(shared_runtime_tool(name, &json!({})));
        }
        for tool in FULL_RUNTIME_CAPABILITIES_V1 {
            assert_eq!(
                shared_runtime_tool(tool, &json!({})),
                !matches!(*tool, "get_config" | "set_config_value")
            );
        }
        for name in [
            "ping",
            "shutdown",
            "get_config",
            "set_config_value",
            "device_update",
            "unpair",
            "pair",
            "upload_file",
            "unknown_future_tool",
        ] {
            assert!(!shared_runtime_tool(name, &json!({})));
        }
    }

    #[test]
    fn rejects_url_but_allows_family_scoped_negotiated_resource_arguments() {
        use crate::local_tool_catalog::requires_resource_streaming;
        assert!(shared_runtime_tool("read_file", &json!({"isUrl": false})));
        for url in [json!(true), json!(null), json!("false"), json!(1)] {
            assert!(!shared_runtime_tool("read_file", &json!({"isUrl": url})));
        }
        for (tool, args) in [
            ("read_file", json!({"streaming": true})),
            ("read_file", json!({"cursor": "foreign"})),
            ("read_file", json!({"byteOffset": 3})),
            ("list_directory", json!({"cursor": "foreign"})),
            ("read_multiple_files", json!({"offset": 0})),
            ("start_search", json!({"streaming": false})),
            ("get_more_search_results", json!({"ackOffset": 1})),
            ("read_process_output", json!({"absoluteOffset": 0})),
        ] {
            // Positive tool policy does not negotiate capability or
            // authorize a handle; both runtime entry points retain that check.
            assert!(requires_resource_streaming(tool, &args));
            assert!(shared_runtime_tool(tool, &args));
        }
        let url_stream = json!({"isUrl": true, "streaming": true});
        let owner_stream = json!({"streaming": true});
        assert!(!shared_runtime_tool("read_file", &url_stream));
        assert!(!shared_runtime_tool("set_config_value", &owner_stream));
        assert!(!shared_runtime_tool("start_process", &json!("bad")));
    }
}
