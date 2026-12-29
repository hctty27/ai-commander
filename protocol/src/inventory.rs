//! Stable legacy tool name inventory shared by Agent and Cloud adapters.
//! These lists describe existing tool families, not authorization grants.

pub const READ_ONLY: &[&str] = &[
    "read_file",
    "read_multiple_files",
    "list_directory",
    "get_file_info",
    "get_config",
];

pub const WRITE_TOOLS: &[&str] = &[
    "write_file",
    "write_pdf",
    "edit_block",
    "create_directory",
    "move_file",
];

pub const ALL_LOCAL: &[&str] = &[
    "read_file",
    "read_multiple_files",
    "list_directory",
    "get_file_info",
    "get_config",
    "set_config_value",
    "write_file",
    "write_pdf",
    "edit_block",
    "create_directory",
    "move_file",
];

pub const PROCESS_TOOLS: &[&str] = &[
    "start_process",
    "read_process_output",
    "interact_with_process",
    "force_terminate",
    "list_sessions",
    "list_processes",
    "kill_process",
];

pub const SEARCH_TOOLS: &[&str] = &[
    "start_search",
    "get_more_search_results",
    "stop_search",
    "list_searches",
];

pub const HISTORY_TOOLS: &[&str] = &["get_recent_tool_calls", "get_usage_stats"];
