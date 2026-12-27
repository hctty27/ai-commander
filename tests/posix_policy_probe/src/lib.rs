// Isolated actual AST proof. No code is linked to the product agent.
#[path = "../../../src/command_policy/posix.rs"]
pub mod posix;

#[cfg(test)]
mod tests {
    use super::posix::{SPECIALIZED_PROGRAMS, UnseenProgram, Verdict, inspect_posix};
    use serde_json::{Value, json};

    const GOLD: &str = include_str!("../original_posix_gold.json");

    // Explicit coverage gate from actual original Linux oracle. "Unsupported"
    // is distinct from original unseen/failed/allowed; it never counts as parity.
    const REQUIRED_SUPPORTED: &[&str] = &[
        "ordinary",
        "blocked-word-argument",
        "quoted-substitution-literal",
        "blocked-direct",
        "blocked-path",
        "blocked-case",
        "blocked-quoted-name",
        "blocked-adjacent-quotes",
        "blocked-escaped-name",
        "escaped-separator",
        "chain-and",
        "chain-or",
        "chain-semicolon",
        "chain-newline",
        "pipeline",
        "subshell",
        "command-substitution",
        "double-quoted-substitution",
        "backtick",
        "assignment-value",
        "comment",
        "malformed-quote",
        "malformed-pipeline",
        "malformed-group",
        "no-execution-canary",
        "environment-wrapper",
        "command-wrapper",
        "exec-wrapper",
        "nice-wrapper",
        "timeout-wrapper",
        "nested-bash",
        "nested-sh",
        "nested-benign",
        "xargs-wrapper",
        "find-exec-wrapper",
    ];
    const BLOCKS: &[&str] = &[
        "mkfs", "format", "mount", "umount", "fdisk", "dd", "parted", "diskpart", "sudo", "su",
        "passwd", "adduser", "useradd", "usermod", "groupadd", "chsh", "visudo", "shutdown",
        "reboot", "halt", "poweroff", "init", "iptables", "firewall", "netsh", "sfc", "bcdedit",
        "reg", "net", "sc", "runas", "cipher", "takeown",
    ];

    #[test]
    fn original_posix_oracle_actual_supported_subset() {
        let gold: Value = serde_json::from_str(GOLD).unwrap();
        assert_eq!(
            gold["provenance"]["original_commit"],
            "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
        );
        assert_eq!(gold["provenance"]["run"], 52072614800_u64);
        assert_eq!(gold["provenance"]["job"], 161010662200_u64);
        assert_eq!(
            gold["provenance"]["artifact_zip_sha256"],
            "43e163ba6ff9521d22adfd3bf04312f717fd0c070b97424aac2f0a96e2507876"
        );
        let rows = gold["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 90);
        let mut supported = 0;
        let mut unsupported = 0;
        let mut mismatches = 0;
        let mut required = 0;
        let mut records = Vec::new();
        for row in rows {
            let id = row["id"].as_str().unwrap();
            let input = row["input"].as_str().unwrap();
            let verdict = inspect_posix(input, BLOCKS);
            let original = row["result"]["verdict"].as_str().unwrap();
            let compare = match &verdict {
                Verdict::Allowed => original == "allowed",
                Verdict::Blocked(name) => {
                    original == "blocked" && row["result"]["name"].as_str() == Some(name.as_str())
                }
                Verdict::Failed => {
                    original == "failed" && row["result"]["failureCategory"] == "parse_error"
                }
                Verdict::Unseen(items) => {
                    original == "unseen"
                        && row["result"]["unseen"]
                            == json!(
                                items
                                    .iter()
                                    .map(|x| json!({"what":x.what,"inFile":x.in_file}))
                                    .collect::<Vec<_>>()
                            )
                }
                Verdict::Unsupported => false,
            };
            let mandatory = REQUIRED_SUPPORTED.contains(&id);
            if mandatory {
                required += 1;
            }
            let outcome = if verdict == Verdict::Unsupported {
                unsupported += 1;
                if mandatory {
                    mismatches += 1;
                    "required_unsupported"
                } else {
                    "unsupported"
                }
            } else if compare {
                supported += 1;
                "matched"
            } else {
                mismatches += 1;
                "mismatch"
            };
            let record = json!({"grammar":row["grammar"],"id":id,"input":input,"original":row["result"],"native":format!("{verdict:?}"),"result":outcome});
            println!("NATIVE_POSIX_VERDICT {record}");
            records.push(record);
        }
        assert_eq!(required, REQUIRED_SUPPORTED.len() * 2);
        println!(
            "NATIVE_POSIX_SUMMARY {}",
            json!({"total":rows.len(),"required":required,"supported_matched":supported,"unsupported":unsupported,"mismatches":mismatches})
        );
        if let Ok(path) = std::env::var("AIC_POSIX_PROBE_REPORT") {
            std::fs::write(path, serde_json::to_vec_pretty(&records).unwrap()).unwrap();
        }
        assert_eq!(mismatches, 0);
        assert!(supported >= required);
    }

    #[test]
    fn ordinary_workload_actual_original_and_specialized_inventory() {
        let gold: Value =
            serde_json::from_str(include_str!("../original_ordinary_linux_gold.json")).unwrap();
        assert_eq!(gold["provenance"]["run"], 52075703316_u64);
        assert_eq!(gold["provenance"]["job"], 161020479503_u64);
        for values in gold["inventory"].as_object().unwrap().values() {
            for value in values.as_array().unwrap() {
                assert!(SPECIALIZED_PROGRAMS.contains(&value.as_str().unwrap()));
            }
        }
        let required_labels = &[
            "ordinary",
            "read-file",
            "read-file-path",
            "write-file",
            "append-file",
            "copy-file",
            "move-file",
            "remove-file",
            "mkdir",
            "git-status",
            "git-diff",
            "git-add",
            "docker-ps",
            "docker-compose",
            "systemctl-status",
            "systemctl-restart",
            "custom-name",
            "absolute-custom",
            "quoted-custom",
            "blocked-word-arg",
            "git-blocked-data",
            "docker-blocked-data",
            "pipe-ordinary",
            "chain-ordinary",
            "quoted-variable",
            "variable-data",
            "glob-data",
            "nested-ordinary",
            "nested-blocked",
            "blocked-direct",
            "blocked-path",
            "blocked-case",
            "wrapper-env",
            "wrapper-xargs",
            "wrapper-find",
            "inline-shell",
            "source-script",
            "script-file",
            "dynamic-command",
            "eval",
            "malformed-quote",
            "no-execution-canary",
        ];
        let mut required = 0;
        let mut matches = 0;
        let mut unsupported = 0;
        let mut mismatches = 0;
        let rows = gold["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 94);
        let mut records = Vec::new();
        for row in rows {
            let id = row["id"].as_str().unwrap();
            let input = row["input"].as_str().unwrap();
            let v = inspect_posix(input, BLOCKS);
            let expected = row["result"]["verdict"].as_str().unwrap();
            let mandatory = required_labels.contains(&id);
            required += usize::from(mandatory);
            let equal = match &v {
                Verdict::Allowed => expected == "allowed",
                Verdict::Blocked(name) => {
                    expected == "blocked" && row["result"]["name"].as_str() == Some(name.as_str())
                }
                Verdict::Failed => {
                    expected == "failed" && row["result"]["failureCategory"] == "parse_error"
                }
                Verdict::Unseen(items) => {
                    expected == "unseen"
                        && row["result"]["unseen"]
                            == json!(
                                items
                                    .iter()
                                    .map(|x| json!({"what":x.what,"inFile":x.in_file}))
                                    .collect::<Vec<_>>()
                            )
                }
                Verdict::Unsupported => false,
            };
            let outcome = if v == Verdict::Unsupported {
                unsupported += 1;
                if mandatory {
                    mismatches += 1;
                    "required_unsupported"
                } else {
                    "unsupported"
                }
            } else if equal {
                matches += 1;
                "matched"
            } else {
                mismatches += 1;
                "mismatch"
            };
            let record = json!({"id":id,"grammar":row["grammar"],"input":input,"original":row["result"],"native":format!("{v:?}"),"result":outcome});
            println!("NATIVE_ORDINARY_POSIX_VERDICT {record}");
            records.push(record);
        }
        println!(
            "NATIVE_ORDINARY_POSIX_SUMMARY {}",
            json!({"required":required,"matches":matches,"unsupported":unsupported,"mismatches":mismatches,"total":rows.len()})
        );
        if let Ok(path) = std::env::var("AIC_ORDINARY_POSIX_REPORT") {
            std::fs::write(path, serde_json::to_vec_pretty(&records).unwrap()).unwrap();
        }
        assert_eq!(required, required_labels.len() * 2);
        assert_eq!(mismatches, 0);
        assert!(matches >= required);
    }

    #[test]
    fn native_posix_probe_does_not_activate_unsupported_or_unbounded_syntax() {
        for input in [
            "",
            "env -u",
            "xargs -n 1 sudo printf sample",
            "xargs bash -c 'printf sample'",
            "find . -name sudo",
            "find . -name sample -exec sudo printf sample",
            "find . -name sample -execdir sudo printf sample \\;",
            "find . -name sample -exec bash -c 'printf sample' \\;",
            "find . -name sample -exec sudo printf sample \\; -print",
            "bash -c 'printf sample' extra",
            "bash --rcfile ./deploy.sh -i",
            "bash -s",
            "env -S 'sudo printf sample'",
            "env -u sudo printf sample",
            "env $OPTS sudo printf sample",
            "command -v sudo",
            "exec -a sample sudo",
            "nice -n sudo printf sample",
            "timeout sudo printf sample",
            "timeout -X 1 sudo printf sample",
            "{sudo,printf} sample",
            "sudo() { printf sample; }; sudo",
        ] {
            assert_eq!(
                inspect_posix(input, BLOCKS),
                Verdict::Unsupported,
                "{input}"
            );
        }
        assert_eq!(
            inspect_posix(&"x".repeat(513), BLOCKS),
            Verdict::Unsupported
        );
        assert_eq!(
            inspect_posix(&format!("printf {}", "(".repeat(65)), BLOCKS),
            Verdict::Unsupported
        );
        assert_eq!(inspect_posix("printf \0", BLOCKS), Verdict::Unsupported);
        assert_eq!(
            inspect_posix("printf ok; /usr/bin/sudo printf ok", BLOCKS),
            Verdict::Blocked("sudo".to_owned())
        );
        assert_eq!(inspect_posix("printf '%s' sudo", BLOCKS), Verdict::Allowed);
        assert_eq!(inspect_posix("echo $VAR", BLOCKS), Verdict::Allowed);
        assert_eq!(
            inspect_posix("$TOOL", BLOCKS),
            Verdict::Unseen(vec![UnseenProgram {
                what: "$TOOL".to_owned(),
                in_file: false
            }])
        );
        assert_eq!(
            inspect_posix("bash ./deploy.sh", BLOCKS),
            Verdict::Unseen(vec![UnseenProgram {
                what: "./deploy.sh".to_owned(),
                in_file: true
            }])
        );
        assert_eq!(
            inspect_posix("sudo sample", &["/usr/bin/SUDO"]),
            Verdict::Blocked("/usr/bin/SUDO".to_owned())
        );
        // Native-only supplementary boundary tests. These are not counted
        // as additional upstream parity rows without an actual oracle.
        assert_eq!(
            inspect_posix("bash -c 'printf sample'", BLOCKS),
            Verdict::Allowed
        );
        assert_eq!(
            inspect_posix("env VALUE=sudo printf sample", BLOCKS),
            Verdict::Allowed
        );
        assert_eq!(
            inspect_posix("command printf sudo", BLOCKS),
            Verdict::Allowed
        );
        assert_eq!(
            inspect_posix(
                "env VALUE=sample command exec nice -n 1 timeout 1 bash -c 'sudo printf sample'",
                BLOCKS
            ),
            Verdict::Blocked("sudo".to_owned())
        );
        assert_eq!(
            inspect_posix("printf sample | xargs printf sudo", BLOCKS),
            Verdict::Allowed
        );
        assert_eq!(
            inspect_posix("find . -name sudo -exec printf sample \\;", BLOCKS),
            Verdict::Allowed
        );
        assert_eq!(
            inspect_posix("find . -name sample -exec sudo printf sample \\;", BLOCKS),
            Verdict::Blocked("sudo".to_owned())
        );
        // Never classify an unrelated, qualified, earlier, or differently
        // scoped known blocked executable as a shadowed function call.
        for input in [
            "safe() { printf sample; }; sudo",
            "sudo() { printf sample; }; /usr/bin/sudo",
            "sudo() { printf sample; }; SUDO",
            "sudo; sudo() { printf sample; }",
            "(sudo() { printf sample; }); sudo",
            "printf '%s' $(sudo() { printf sample; }); sudo",
            "sudo() { printf sample; }; sudo; passwd",
        ] {
            let blocked = if input.ends_with("passwd") {
                "passwd"
            } else {
                "sudo"
            };
            assert_eq!(
                inspect_posix(input, BLOCKS),
                Verdict::Blocked(blocked.to_owned()),
                "{input}"
            );
        }
    }
}
