//! Non-authorizing local preview of the frozen original command policy.
//! This intentionally does not evaluate arbitrary unverified syntax or run it.
use serde_json::{Value, json};
use std::collections::BTreeSet;

const FROZEN_ORACLE: &str = include_str!("../../fixtures/upstream_command_decisions_linux.json");
const REVISION: &str = "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4";
const MODE: &str = "upstream-blocklist-preview";
const DEFAULT_BLOCKED: &[&str] = &[
    "mkfs", "format", "mount", "umount", "fdisk", "dd", "parted", "diskpart",
    "sudo", "su", "passwd", "adduser", "useradd", "usermod", "groupadd",
    "chsh", "visudo", "shutdown", "reboot", "halt", "poweroff", "init",
    "iptables", "firewall", "netsh", "sfc", "bcdedit", "reg", "net", "sc",
    "runas", "cipher", "takeown",
];

fn rule_list(value: &Value, label: &str) -> Result<Vec<String>, String> {
    let items = value.as_array().ok_or_else(|| format!("{label} must be an array"))?;
    // The frozen original filters non-string entries before matching.
    Ok(items.iter().filter_map(Value::as_str).map(String::from).collect())
}

pub fn preview(input: &Value) -> Result<Value, String> {
    let config = input.as_object().ok_or("preview config must be an object")?;
    const FIELDS: &[&str] = &["mode", "command", "shell", "blockedCommands", "hypotheticalReviewedRules"];
    if config.keys().any(|k| !FIELDS.contains(&k.as_str())) {
        return Err("unrecognized preview config field".into());
    }
    if input["mode"] != MODE {
        return Err(format!("mode must be {MODE}; execution is not available"));
    }
    let command = input["command"].as_str().ok_or("command must be a string")?;
    let shell = input["shell"].as_str().ok_or("shell must be a string")?;
    let blocked = match config.get("blockedCommands") {
        Some(value) => rule_list(value, "blockedCommands")?,
        None => DEFAULT_BLOCKED.iter().map(|v| (*v).to_owned()).collect(),
    };
    // A hypothetical review is a comparison input only. It is not an owner
    // decision, a bearer credential, or transferable runtime authorization.
    let reviewed: BTreeSet<_> = match config.get("hypotheticalReviewedRules") {
        Some(value) => rule_list(value, "hypotheticalReviewedRules")?.into_iter().collect(),
        None => BTreeSet::new(),
    };
    let oracle: Value = serde_json::from_str(FROZEN_ORACLE).map_err(|e| e.to_string())?;
    if oracle["upstream"] != REVISION || oracle["platform"] != "linux" {
        return Err("unexpected compiled original reference".into());
    }
    let rows = oracle["results"].as_array().ok_or("missing original reference results")?;
    let matched = rows.iter().find(|row| {
        // CMD/PowerShell observations on Linux do not verify Windows policy.
        row.get("platform").is_none() &&
        row["shell"] == shell &&
        row["command"] == command &&
        rule_list(&row["blocked"], "reference blockedCommands").ok().as_ref() == Some(&blocked) &&
        rule_list(&row["reviewed"], "reference reviewed").ok()
            .map(|rules| rules.into_iter().collect::<BTreeSet<_>>()).as_ref() == Some(&reviewed)
    });
    let common = json!({
        "mode": MODE,
        "upstream_revision": REVISION,
        "reference_platform": "linux",
        "blockedCommands": blocked,
        "hypotheticalReviewedRules": reviewed,
        "execution_authorized": false,
        "production_policy_changed": false,
    });
    let mut response = common;
    if let Some(row) = matched {
        // Verify the independent Rust semantic computation against the exact
        // reference row, not just the existence of a fixture.
        let mut parser = brush_parser::Parser::new(
            std::io::Cursor::new(command.as_bytes()),
            &brush_parser::ParserOptions::default()
        );
        let ast = parser.parse_program().ok().and_then(|ast| serde_json::to_value(ast).ok());
        let candidate = crate::semantic::compare(row, ast.as_ref());
        if candidate.as_deref() != Some(crate::semantic::oracle_decision(row).as_str()) {
            response["status"] = json!("not_verified");
            response["reason"] = json!("experimental Rust reader does not match the frozen reference decision");
        } else {
            response["status"] = json!("verified_reference_only");
            response["reference_id"] = row["id"].clone();
            response["original_decision"] = row["decision"].clone();
            response["original_would_refuse"] = json!(matches!(
                row["decision"]["verdict"].as_str(), Some("blocked" | "failed")
            ));
        }
    } else {
        response["status"] = json!("not_verified");
        response["reason"] = json!("this exact command/shell/rule configuration is outside the verified original Linux POSIX corpus");
        // A non-authorizing diagnostic for arbitrary input, limited to the
        // same two observed POSIX endpoints. Incomplete grammar and a
        // speculative "allowed" result never become a decision.
        if matches!(shell, "/bin/sh" | "/bin/bash") {
            let mut parser = brush_parser::Parser::new(
                std::io::Cursor::new(command.as_bytes()),
                &brush_parser::ParserOptions::default()
            );
            let diagnostic = match parser.parse_program() {
                Ok(ast) => {
                    let ast = serde_json::to_value(ast).map_err(|e| e.to_string())?;
                    let hypothetical = json!({
                        "shell":shell, "command":command, "blocked":blocked, "reviewed":reviewed
                    });
                    match crate::semantic::compare(&hypothetical, Some(&ast)) {
                        None => json!({"syntax":"parsed", "semantic":"unsupported_or_incomplete"}),
                        Some(result) if result.starts_with("blocked:") =>
                            json!({"syntax":"parsed","semantic":"unverified_match_candidate","candidate_detail":result}),
                        Some(_) =>
                            json!({"syntax":"parsed","semantic":"unverified_no_conclusion"}),
                    }
                }
                Err(_) => json!({"syntax":"parse_error","semantic":"not_verified"}),
            };
            response["candidate_diagnostic"] = diagnostic;
        }
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn input(command: &str) -> Value {
        json!({"mode":MODE, "command":command, "shell":"/bin/sh"})
    }
    fn run(value: &Value) -> Value {
        let result = preview(value).unwrap();
        assert_eq!(result["execution_authorized"], false);
        assert_eq!(result["production_policy_changed"], false);
        result
    }
    #[test]
    fn default_rules_are_original_and_refuse_known_program() {
        let result = run(&input("dd --synthetic-matrix-only"));
        assert_eq!(result["status"], "verified_reference_only");
        assert_eq!(result["blockedCommands"], json!(DEFAULT_BLOCKED));
        assert_eq!(result["original_decision"]["name"], "dd");
        assert_eq!(result["original_would_refuse"], true);
        assert_eq!(result["reference_id"], "default:dd");
    }
    #[test]
    fn ordinary_allowed_reference_is_not_an_execution_grant() {
        let result = run(&input("printf '%s' 'sudo mkfs shutdown'"));
        assert_eq!(result["status"], "verified_reference_only");
        assert_eq!(result["original_decision"]["verdict"], "allowed");
        assert_eq!(result["original_would_refuse"], false);
    }
    #[test]
    fn unseen_is_original_warning_not_a_refusal_or_grant() {
        let result = run(&input("eval \"$COMMAND\""));
        assert_eq!(result["status"], "verified_reference_only");
        assert_eq!(result["original_decision"]["verdict"], "unseen");
        assert_eq!(result["original_decision"]["unseen"], json!([
            {"what":"eval","inFile":false}, {"what":"$COMMAND","inFile":false}
        ]));
        assert_eq!(result["original_would_refuse"], false);
    }
    #[test]
    fn exact_hypothetical_review_does_not_waive_other_rule() {
        let mut config = input("sudo --synthetic; dd");
        config["hypotheticalReviewedRules"] = json!(["sudo"]);
        let result = run(&config);
        assert_eq!(result["status"], "verified_reference_only");
        assert_eq!(result["original_decision"]["name"], "dd");
        assert_eq!(result["original_would_refuse"], true);
    }
    #[test]
    fn custom_case_preserved_and_non_strings_filtered_like_original() {
        let mut config = input("/tmp/synthetic/printf ok");
        config["blockedCommands"] = json!([7, "PrintF", null]);
        let result = run(&config);
        assert_eq!(result["status"], "verified_reference_only");
        assert_eq!(result["original_decision"]["name"], "PrintF");
        assert_eq!(result["original_decision"]["detectedExecutable"], "printf");
        assert_eq!(result["blockedCommands"], json!(["PrintF"]));
    }
    #[test]
    fn empty_custom_list_is_distinct_from_default() {
        let mut config = input("sudo --synthetic");
        config["blockedCommands"] = json!([]);
        let result = run(&config);
        assert_eq!(result["status"], "verified_reference_only");
        assert_eq!(result["original_decision"]["verdict"], "allowed");
        assert_eq!(result["blockedCommands"], json!([]));
    }
    #[test]
    fn nonreference_input_never_emits_an_allow() {
        let result = run(&input("printf arbitrary-new-text"));
        assert_eq!(result["status"], "not_verified");
        assert!(result.get("original_decision").is_none());
        let mut config = input("dd --synthetic-matrix-only");
        config["blockedCommands"] = json!(["dd", "sudo"]);
        let result = run(&config);
        assert_eq!(result["status"], "not_verified");
        assert!(result.get("original_decision").is_none());
    }
    #[test]
    fn unknown_wrapper_mode_is_not_an_allowed_decision() {
        let result = run(&input("env -S 'name\\_argument'"));
        assert_eq!(result["status"], "not_verified");
        assert_eq!(result["candidate_diagnostic"]["semantic"], "unsupported_or_incomplete");
        assert!(result.get("original_decision").is_none());
    }
    #[test]
    fn unknown_known_match_is_only_a_non_authorizing_candidate() {
        let result = run(&input("dd arbitrary-new-text"));
        assert_eq!(result["status"], "not_verified");
        assert_eq!(result["candidate_diagnostic"]["semantic"], "unverified_match_candidate");
        assert!(result.get("original_decision").is_none());
    }
    #[test]
    fn linux_windows_looking_rows_cannot_claim_native_verification() {
        let mut config = input("echo sudo");
        config["shell"] = json!("cmd.exe");
        let result = run(&config);
        assert_eq!(result["status"], "not_verified");
        assert!(result.get("original_decision").is_none());
    }
    #[test]
    fn no_runtime_configuration_or_forged_provenance_fields() {
        let mut config = input("dd --synthetic-matrix-only");
        config["execution_authorized"] = json!(true);
        assert!(preview(&config).is_err());
        let mut config = input("dd --synthetic-matrix-only");
        config["mode"] = json!("upstream-blocklist");
        assert!(preview(&config).is_err());
        let mut config = input("dd --synthetic-matrix-only");
        config["blockedCommands"] = json!("dd");
        assert!(preview(&config).is_err());
    }
}
