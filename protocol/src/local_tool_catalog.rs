//! Transport-neutral tool catalog for the currently verified native OS-account
//! kernel. Does not parse grants, execute calls or depend on rmcp/HTTP.
//! A future cloud adapter adds deviceId; local stdio never exposes it.
use serde_json::{Value, json};

pub const MAX_NATIVE_BATCH_FILES: usize = 32;

#[derive(Clone, Debug)]
pub struct ToolSpec {
    pub name: &'static str,
    pub local_description: &'static str,
    pub remote_description: &'static str,
    pub properties: Value,
    pub required: &'static [&'static str],
    pub read_only: bool,
    pub destructive: bool,
    pub open_world_remote: bool,
}

impl ToolSpec {
    pub fn local_json(&self) -> Value {
        self.local_json_with_url_read(false)
    }

    pub fn local_json_with_url_read(&self, allow_url_read: bool) -> Value {
        let mut properties = self.properties.clone();
        if self.name == "read_multiple_files" {
            properties["paths"]["maxItems"] = json!(MAX_NATIVE_BATCH_FILES);
        }
        let mut description = self.local_description;
        let mut open_world = matches!(self.name, "start_process" | "interact_with_process");
        // Local file-server transport refuses agent-side URL fetches unless the
        // operator explicitly enables `--allow-url-read`.
        if self.name == "read_file" {
            if allow_url_read {
                properties["isUrl"] = json!({"type":"boolean"});
                description = "Read an authorized local file or fetch a public HTTP(S) URL when isUrl is true";
                open_world = true;
            } else {
                properties["isUrl"] = json!({"type":"boolean","const":false});
            }
        }
        json!({
            "name": self.name,
            "description": description,
            "inputSchema": {"type":"object","properties":properties,"required":self.required},
            "annotations": {
                "readOnlyHint":self.read_only,
                "destructiveHint":self.destructive,
                "openWorldHint": open_world
            }
        })
    }

    /// Exact argument shape for existing device-routed relay tools. The
    /// cloud adapter owns routing/authorization and presentation, not this
    /// schema. Adding deviceId is never a grant or an execution capability.
    pub fn remote_properties(&self) -> Value {
        let mut properties = self.properties.clone();
        let id = match self.name {
            "read_file" | "list_directory" | "get_file_info" | "write_file"
            | "create_directory" | "start_search" => json!({"type":"string"}),
            "kill_process" => json!({"type":"string"}),
            _ => json!({"type":"string","description":"ID from list_devices"}),
        };
        properties["deviceId"] = id;
        properties
    }
}

fn spec(
    name: &'static str,
    local: &'static str,
    remote: &'static str,
    properties: Value,
    required: &'static [&'static str],
    read_only: bool,
    destructive: bool,
    open_world_remote: bool,
) -> ToolSpec {
    ToolSpec {
        name,
        local_description: local,
        remote_description: remote,
        properties,
        required,
        read_only,
        destructive,
        open_world_remote,
    }
}

pub fn native_tool_catalog() -> Vec<ToolSpec> {
    let path = json!({"path":{"type":"string"}});
    let empty = json!({});
    let pid = json!({"pid":{"type":"integer","minimum":1}});
    let mut read = path.clone();
    read["offset"] = json!({"type":"integer"});
    read["length"] = json!({"type":"integer","minimum":0});
    read["isUrl"] = json!({"type":"boolean"});
    read["sheet"] = json!({"type":"string"});
    read["range"] = json!({"type":"string"});
    read["options"] = json!({"type":"object"});
    read["origin"] = json!({"type":"string","enum":["ui","llm"]});
    let mut list = path.clone();
    list["depth"] = json!({"type":"integer","minimum":0});
    list["origin"] = json!({"type":"string","enum":["ui","llm"]});
    let multi = json!({"paths":{"type":"array","items":{"type":"string"}}});
    let mut write = path.clone();
    write["content"] = json!({"type":"string"});
    write["mode"] = json!({"type":"string","enum":["rewrite","append"]});
    write["origin"] = json!({"type":"string","enum":["ui","llm"]});
    let mut edit = empty.clone();
    edit["file_path"] = json!({"type":"string"});
    edit["old_string"] = json!({"type":"string"});
    edit["new_string"] = json!({"type":"string"});
    edit["expected_replacements"] = json!({"type":"integer","minimum":1});
    edit["range"] = json!({"type":"string"});
    edit["content"] = json!({});
    edit["options"] = json!({"type":"object"});
    edit["origin"] = json!({"type":"string","enum":["ui","llm"]});
    let move_file = json!({"source":{"type":"string"},"destination":{"type":"string"}});
    let start = json!({
        "command":{"type":"string"},
        "timeout_ms":{"type":"integer","minimum":0},
        "shell":{"type":"string"},
        "verbose_timing":{"type":"boolean"}
    });
    let mut output = pid.clone();
    output["offset"] = json!({"type":"integer"});
    output["length"] = json!({"type":"integer"});
    output["timeout_ms"] = json!({"type":"integer","minimum":0});
    output["verbose_timing"] = json!({"type":"boolean"});
    let mut interact = pid.clone();
    interact["input"] = json!({"type":"string"});
    interact["timeout_ms"] = json!({"type":"integer","minimum":0});
    interact["wait_for_prompt"] = json!({"type":"boolean"});
    interact["verbose_timing"] = json!({"type":"boolean"});
    let mut search = path.clone();
    search["pattern"] = json!({"type":"string"});
    search["searchType"] = json!({"type":"string","enum":["files","content"]});
    search["filePattern"] = json!({"type":"string"});
    for key in [
        "ignoreCase",
        "includeHidden",
        "literalSearch",
        "earlyTermination",
    ] {
        search[key] = json!({"type":"boolean"});
    }
    for key in ["maxResults", "contextLines", "timeout_ms"] {
        search[key] = json!({"type":"integer","minimum":0});
    }
    let session = json!({"sessionId":{"type":"string"}});
    let mut page = session.clone();
    page["offset"] = json!({"type":"integer"});
    page["length"] = json!({"type":"integer","minimum":1});
    vec![
        spec(
            "start_search",
            "Start bounded local filename or text content search",
            "Start bounded filename or text content search",
            search,
            &["path", "pattern"],
            false,
            false,
            false,
        ),
        spec(
            "get_more_search_results",
            "Read a local search result page",
            "Read search result page",
            page,
            &["sessionId"],
            true,
            false,
            false,
        ),
        spec(
            "stop_search",
            "Stop a local search session",
            "Stop search session",
            session,
            &["sessionId"],
            false,
            true,
            false,
        ),
        spec(
            "list_searches",
            "List local search sessions",
            "List agent search sessions",
            empty.clone(),
            &[],
            true,
            false,
            false,
        ),
        spec(
            "start_process",
            "Start a permitted command under this locally authorized OS identity",
            "Start a locally preapproved command; some exact commands may require owner review",
            start,
            &["command"],
            false,
            true,
            true,
        ),
        spec(
            "read_process_output",
            "Read output from an owned local session",
            "Read owned session output",
            output,
            &["pid"],
            true,
            false,
            false,
        ),
        spec(
            "interact_with_process",
            "Send permitted input to an owned local session",
            "Send input to owned session",
            interact,
            &["pid", "input"],
            false,
            true,
            true,
        ),
        spec(
            "force_terminate",
            "Terminate an owned local session",
            "Terminate an owned session",
            pid.clone(),
            &["pid"],
            false,
            true,
            false,
        ),
        spec(
            "kill_process",
            "Terminate an owned local process session only",
            "Terminate an owned process session only in this preview",
            pid,
            &["pid"],
            false,
            true,
            false,
        ),
        spec(
            "list_sessions",
            "List local process sessions",
            "List agent process sessions",
            empty.clone(),
            &[],
            true,
            false,
            false,
        ),
        spec(
            "list_processes",
            "List visible processes belonging to the current OS user",
            "List visible processes belonging to the isolated agent OS user",
            empty.clone(),
            &[],
            true,
            false,
            false,
        ),
        spec(
            "write_file",
            "Write or append UTF-8 text or XLSX data, or rewrite DOCX, PDF, or images if permitted by this OS account",
            "Write or append UTF-8 text or XLSX data, or rewrite DOCX, if locally enabled",
            write,
            &["path", "content"],
            false,
            true,
            false,
        ),
        spec(
            "write_pdf",
            "Render native Markdown PDF or modify PDF pages with insert/delete operations",
            "Render native Markdown PDF or modify PDF pages with insert/delete operations, if local writes enabled",
            json!({
                "path":{"type":"string"},
                "content":{"oneOf":[{"type":"string"},{"type":"array","maxItems":100,"items":{"oneOf":[{"type":"object","properties":{"type":{"const":"insert"},"pageIndex":{"type":"integer"},"markdown":{"type":"string"},"sourcePdfPath":{"type":"string"},"pdfOptions":{"type":"object"}},"required":["type","pageIndex"],"oneOf":[{"required":["markdown"]},{"required":["sourcePdfPath"]}]},{"type":"object","properties":{"type":{"const":"delete"},"pageIndexes":{"type":"array","items":{"type":"integer"}}},"required":["type","pageIndexes"]}]}}]},
                "outputPath":{"type":"string"},
                "options":{"type":"object"}
            }),
            &["path", "content"],
            false,
            true,
            false,
        ),
        spec(
            "edit_block",
            "Replace exact text or DOCX content, or edit XLSX cell ranges or PDF pages",
            "Exact text or DOCX replacement, XLSX cell range or PDF page editing if locally enabled",
            edit,
            &["file_path"],
            false,
            true,
            false,
        ),
        spec(
            "create_directory",
            "Create a local directory if permitted by this OS account",
            "Create an authorized directory if locally enabled",
            path.clone(),
            &["path"],
            false,
            false,
            false,
        ),
        spec(
            "move_file",
            "Move or rename a local file or directory without overwriting an existing destination",
            "Move or rename an authorized file if locally enabled",
            move_file,
            &["source", "destination"],
            false,
            true,
            false,
        ),
        spec(
            "read_file",
            "Read an authorized local file; remote URL fetches are unavailable",
            "Read allowed local files or public HTTP(S) URL content when isUrl is true",
            read,
            &["path"],
            true,
            false,
            true,
        ),
        spec(
            "read_multiple_files",
            "Read multiple authorized local files",
            "Read multiple text files",
            multi,
            &["paths"],
            true,
            false,
            false,
        ),
        spec(
            "list_directory",
            "List authorized local directory entries",
            "List directory entries",
            list,
            &["path"],
            true,
            false,
            false,
        ),
        spec(
            "get_file_info",
            "Get authorized local file metadata",
            "Get file metadata",
            path,
            &["path"],
            true,
            false,
            false,
        ),
        spec(
            "get_config",
            "Get current native agent configuration and limits",
            "Get local agent limits",
            empty.clone(),
            &[],
            true,
            false,
            false,
        ),
        spec(
            "set_config_value",
            "Update supported local settings (defaultShell, blockedCommands, fileReadLineLimit, fileWriteLineLimit); cannot weaken the default blockedCommands floor or widen authorization",
            "Update supported non-security local settings; cannot widen agent authorization",
            json!({"key":{"type":"string"},"value":{}}),
            &["key", "value"],
            false,
            true,
            false,
        ),
        spec(
            "get_recent_tool_calls",
            "Get recent session tool call history",
            "Get recent local tool history",
            json!({"maxResults":{"type":"integer","minimum":1,"maximum":1000},"toolName":{"type":"string"},"since":{"type":"string"}}),
            &[],
            true,
            false,
            false,
        ),
        spec(
            "get_usage_stats",
            "Get session tool usage and outcome statistics",
            "Get local tool use and outcome statistics",
            empty,
            &[],
            true,
            false,
            false,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn local_catalog_has_no_remote_routing_or_unimplemented_tools() {
        let list = native_tool_catalog();
        let names = list.iter().map(|s| s.name).collect::<HashSet<_>>();
        assert_eq!(names.len(), 24);
        assert!(names.contains("write_pdf") && names.contains("set_config_value"));
        assert!(names.contains("get_config") && names.contains("list_processes"));
        assert!(names.contains("get_recent_tool_calls") && names.contains("get_usage_stats"));
        for tool in &list {
            assert!(
                tool.local_json()["inputSchema"]["properties"]
                    .get("deviceId")
                    .is_none()
            );
            assert!(tool.remote_properties().get("deviceId").is_some());
        }
        let batch = list
            .iter()
            .find(|t| t.name == "read_multiple_files")
            .unwrap();
        assert_eq!(
            batch.local_json()["inputSchema"]["properties"]["paths"]["maxItems"],
            MAX_NATIVE_BATCH_FILES
        );
        assert!(batch.remote_properties()["paths"].get("maxItems").is_none());
        let read = list.iter().find(|t| t.name == "read_file").unwrap();
        assert_eq!(
            read.local_json()["inputSchema"]["properties"]["isUrl"]["const"],
            false
        );
        assert_eq!(read.local_json()["annotations"]["openWorldHint"], false);
        let read_url_enabled = read.local_json_with_url_read(true);
        assert_eq!(
            read_url_enabled["inputSchema"]["properties"]["isUrl"]["type"],
            "boolean"
        );
        assert!(
            read_url_enabled["inputSchema"]["properties"]["isUrl"]
                .get("const")
                .is_none()
        );
        assert_eq!(read_url_enabled["annotations"]["openWorldHint"], true);
        assert!(read.remote_properties()["isUrl"].get("const").is_none());
        let set_cfg = list.iter().find(|t| t.name == "set_config_value").unwrap();
        let set_cfg_json = set_cfg.local_json();
        let set_cfg_desc = set_cfg_json["description"].as_str().unwrap();
        assert!(set_cfg_desc.contains("defaultShell") && set_cfg_desc.contains("blockedCommands"));
        let edit = list.iter().find(|t| t.name == "edit_block").unwrap();
        assert!(
            edit.local_json()["inputSchema"]["properties"]
                .get("range")
                .is_some()
        );
    }
}
