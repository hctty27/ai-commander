//! Non-activating Windows parser-only experiment, not a product feature.
use serde_json::Value;

const MAX_BYTES: usize = 512;
const MAX_NODES: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    Allowed,
    Blocked(String),
    Failed,
    Unsupported,
}

fn normalized(name: &str) -> Option<String> {
    if name.is_empty()
        || !name.is_ascii()
        || name
            .bytes()
            .any(|b| matches!(b, 0 | b'%' | b'!' | b'*' | b'?' | b'"'))
    {
        return None;
    }
    let basename = name.rsplit(['\\', '/']).next()?.to_ascii_lowercase();
    // The actual Windows oracle covers plain names and .exe (PATHEXT).
    // Other extensions/lookup variants are out of scope.
    if let Some(base) = basename.strip_suffix(".exe") {
        Some(base.to_owned())
    } else if !basename.contains('.') {
        Some(basename)
    } else {
        None
    }
}

fn blocked(name: &str, blocks: &[&str]) -> Option<Verdict> {
    let key = normalized(name)?;
    blocks
        .iter()
        .find(|&&b| b == key)
        .map(|&b| Verdict::Blocked(b.to_owned()))
}

pub fn inspect_powershell(source: &str, ast: &Value, blocks: &[&str]) -> Verdict {
    if source.is_empty()
        || source.len() > MAX_BYTES
        || !source.is_ascii()
        || source.as_bytes().contains(&0)
        || ast["errors"].as_u64() != Some(0)
    {
        // Frozen original can say Allowed on malformed PowerShell. That is
        // deliberately not a successful policy proof or approval verdict.
        return Verdict::Unsupported;
    }
    let Some(nodes) = ast["ast_types"].as_array() else {
        return Verdict::Unsupported;
    };
    let Some(commands) = ast["commands"].as_array() else {
        return Verdict::Unsupported;
    };
    if nodes.is_empty()
        || nodes.len() > MAX_NODES
        || commands.is_empty()
        || commands.len() > MAX_NODES
    {
        return Verdict::Unsupported;
    }
    if nodes
        .iter()
        .any(|node| node.as_str() == Some("FunctionDefinitionAst"))
    {
        // Name shadowing and profile aliases need an independent segment.
        return Verdict::Unsupported;
    }
    // AST command extents, including literal invocation, nested scriptblocks
    // and subexpressions, are supplied by the actual trusted PS parser.
    let mut positive = true;
    for command in commands {
        let (Some(start), Some(end)) = (command["start"].as_u64(), command["end"].as_u64()) else {
            return Verdict::Unsupported;
        };
        if start >= end || end > source.len() as u64 {
            return Verdict::Unsupported;
        }
        if let Some(name) = command["name"].as_str() {
            if let Some(verdict) = blocked(name, blocks) {
                return verdict;
            }
            if !matches!(
                normalized(name).as_deref(),
                Some("write-output" | "set-content")
            ) {
                positive = false;
            }
        } else {
            positive = false;
        }
        if !command["kinds"].as_array().is_some_and(|kinds| {
            !kinds.is_empty()
                && kinds.iter().all(|kind| {
                    matches!(
                        kind.as_str(),
                        Some(
                            "StringConstantExpressionAst"
                                | "ConstantExpressionAst"
                                | "CommandParameterAst"
                        )
                    )
                })
        }) {
            positive = false;
        }
    }
    if !nodes.iter().all(|node| {
        matches!(
            node.as_str(),
            Some(
                "ScriptBlockAst"
                    | "NamedBlockAst"
                    | "PipelineAst"
                    | "CommandAst"
                    | "StringConstantExpressionAst"
                    | "ConstantExpressionAst"
                    | "CommandParameterAst"
            )
        )
    }) {
        positive = false;
    }
    if positive {
        Verdict::Allowed
    } else {
        Verdict::Unsupported
    }
}

#[derive(Debug, PartialEq)]
enum Token {
    Word(String),
    Chain,
    Open,
    Close,
    Redirect,
}

// Bounded CMD lexical subset based on the frozen reader. No CMD process is
// ever invoked. Quotes protect operators; a caret outside quotes makes
// the next byte literal. Environment expansion is explicitly unsupported.
fn tokenize_cmd(source: &str) -> Option<Vec<Token>> {
    if source.is_empty()
        || source.len() > MAX_BYTES
        || !source.is_ascii()
        || source.bytes().any(|b| matches!(b, 0 | b'%' | b'!'))
    {
        return None;
    }
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if tokens.len() >= MAX_NODES {
            return None;
        }
        match bytes[i] {
            b' ' | b'\t' => i += 1,
            b'&' | b'|' => {
                let op = bytes[i];
                i += 1;
                if bytes.get(i) == Some(&op) {
                    i += 1;
                }
                tokens.push(Token::Chain);
            }
            b'\r' | b'\n' => {
                i += 1;
                tokens.push(Token::Chain);
            }
            b'(' => {
                i += 1;
                tokens.push(Token::Open);
            }
            b')' => {
                i += 1;
                tokens.push(Token::Close);
            }
            b'>' => {
                i += 1;
                // Only ordinary single output redirection here. Handles,
                // append, input, and cross-redirection are unproven.
                if matches!(bytes.get(i), Some(b'>' | b'&')) {
                    return None;
                }
                tokens.push(Token::Redirect);
            }
            b'<' => return None,
            _ => {
                let mut word = String::new();
                let mut quoted = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == b'"' {
                        quoted = !quoted;
                        i += 1;
                    } else if !quoted && b == b'^' {
                        i += 1;
                        let next = *bytes.get(i)?;
                        if matches!(next, b'\r' | b'\n') {
                            return None;
                        }
                        word.push(char::from(next));
                        i += 1;
                    } else if !quoted
                        && matches!(
                            b,
                            b' ' | b'\t' | b'\r' | b'\n' | b'&' | b'|' | b'(' | b')' | b'>' | b'<'
                        )
                    {
                        break;
                    } else {
                        if quoted && matches!(b, b'\r' | b'\n' | b'^') {
                            return None;
                        }
                        word.push(char::from(b));
                        i += 1;
                    }
                }
                // Original malformed quote may be Allowed. Never count as
                // a native approval result.
                if quoted {
                    return None;
                }
                tokens.push(Token::Word(word));
            }
        }
    }
    Some(tokens)
}

pub fn inspect_cmd(source: &str, blocks: &[&str]) -> Verdict {
    let Some(tokens) = tokenize_cmd(source) else {
        return Verdict::Unsupported;
    };
    // A balanced group needs full CMD group/conditional semantics. Only
    // the actual unclosed initial group parse error is in this subset.
    if matches!(tokens.first(), Some(Token::Open)) {
        let mut depth = 0usize;
        for token in &tokens {
            match token {
                Token::Open => depth += 1,
                Token::Close => {
                    let Some(n) = depth.checked_sub(1) else {
                        return Verdict::Unsupported;
                    };
                    depth = n;
                }
                _ => {}
            }
        }
        if depth > 0 {
            return Verdict::Failed;
        }
        return Verdict::Unsupported;
    }
    if tokens
        .iter()
        .any(|t| matches!(t, Token::Open | Token::Close))
    {
        return Verdict::Unsupported;
    }
    let mut command = true;
    let mut redirect = false;
    let mut positive = true;
    for token in tokens {
        match token {
            Token::Chain => {
                if command || redirect {
                    positive = false;
                }
                command = true;
                redirect = false;
            }
            Token::Redirect => {
                if command || redirect {
                    return Verdict::Unsupported;
                }
                redirect = true;
            }
            Token::Word(word) if redirect => {
                if word.is_empty() {
                    return Verdict::Unsupported;
                }
                redirect = false;
            }
            Token::Word(word) if command => {
                // Frozen parser handles ; , = / switches and @ prefixes;
                // this narrow segment omits ambiguous command-name forms.
                if word.is_empty()
                    || word.starts_with('@')
                    || word.contains([';', ',', '='])
                    || (word.contains('/') && !word.as_bytes().get(1).is_some_and(|b| *b == b':'))
                {
                    positive = false;
                } else if let Some(verdict) = blocked(&word, blocks) {
                    return verdict;
                } else if normalized(&word).as_deref() != Some("echo") {
                    positive = false;
                }
                command = false;
            }
            Token::Word(_) => {}
            _ => return Verdict::Unsupported,
        }
    }
    if command || redirect || !positive {
        Verdict::Unsupported
    } else {
        Verdict::Allowed
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        io::{Read, Write},
        path::PathBuf,
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    const GOLD: &str = include_str!("../original_windows_gold.json");
    const BLOCKS: &[&str] = &[
        "mkfs", "format", "mount", "umount", "fdisk", "dd", "parted", "diskpart", "sudo", "su",
        "passwd", "adduser", "useradd", "usermod", "groupadd", "chsh", "visudo", "shutdown",
        "reboot", "halt", "poweroff", "init", "iptables", "firewall", "netsh", "sfc", "bcdedit",
        "reg", "net", "sc", "runas", "cipher", "takeown",
    ];
    const PS_REQUIRED: &[&str] = &[
        "ordinary",
        "blocked-word-argument",
        "blocked-direct",
        "blocked-case",
        "blocked-absolute",
        "blocked-call-literal",
        "chain-semicolon",
        "pipeline",
        "subexpression",
        "scriptblock",
        "quoted-subexpression-literal",
        "no-execution-canary",
    ];
    const CMD_REQUIRED: &[&str] = &[
        "ordinary",
        "blocked-word-argument",
        "blocked-direct",
        "blocked-case",
        "blocked-absolute",
        "chain-and",
        "chain-or",
        "chain-single",
        "pipe",
        "escaped-ampersand",
        "escaped-program",
        "malformed-group",
        "no-execution-canary",
    ];

    fn run_ast_worker(inputs: &[&str]) -> Vec<Value> {
        assert!(inputs.len() <= 32 && inputs.iter().all(|s| s.len() <= 512 && s.is_ascii()));
        // This is a hosted isolated runner test, not a remote-selected
        // executable. Fixed system path and fixed checked-in parser script.
        let system = PathBuf::from(std::env::var_os("SystemRoot").expect("Windows SystemRoot"));
        let executable = system.join("System32/WindowsPowerShell/v1.0/powershell.exe");
        assert!(executable.is_file());
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("worker.ps1");
        assert!(script.is_file());
        let fixture = std::env::temp_dir().join(format!(
            "aic-win-parser-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&fixture).unwrap();
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let fixture = Fixture(fixture);
        let marker = fixture.0.join("EXECUTION_MUST_NOT_EXIST");
        assert!(!marker.exists());
        let mut child = Command::new(&executable)
            .current_dir(&fixture.0)
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File"])
            .arg(&script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start fixed AST parser");
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        // Read both pipes concurrently; cap returned bytes. No arbitrary
        // process termination: only this child is owned by the fixture.
        let read = |stream: Box<dyn Read + Send>| {
            thread::spawn(move || {
                let mut out = Vec::new();
                stream.take(262145).read_to_end(&mut out).unwrap();
                assert!(out.len() <= 262144);
                out
            })
        };
        let stdout = read(Box::new(stdout));
        let stderr = read(Box::new(stderr));
        let mut stdin = child.stdin.take().unwrap();
        let input = format!("{}\n", json!({"inputs":inputs}));
        let write_result = stdin.write_all(input.as_bytes());
        drop(stdin);
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline || write_result.is_err() {
                child.kill().expect("kill only owned parser child");
                child.wait().expect("reap only owned parser child");
                panic!("AST worker I/O failed or timed out");
            }
            thread::sleep(Duration::from_millis(25));
        };
        write_result.unwrap();
        let stdout = String::from_utf8(stdout.join().unwrap()).unwrap();
        let stderr = String::from_utf8_lossy(&stderr.join().unwrap()).into_owned();
        assert!(status.success(), "AST worker failed: {stderr}");
        let rows = stdout
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("fixed parser emitted JSON"))
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), inputs.len());
        assert!(!marker.exists(), "input was never executable");
        rows
    }

    #[test]
    fn original_windows_actual_subset() {
        let gold: Value = serde_json::from_str(GOLD).unwrap();
        assert_eq!(
            gold["provenance"]["original_commit"],
            "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
        );
        assert_eq!(gold["provenance"]["run"], 52072614800_u64);
        assert_eq!(gold["provenance"]["job"], 161010662438_u64);
        assert_eq!(gold["provenance"]["canaryAbsent"], true);
        let rows = gold["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 47);
        let inputs = rows
            .iter()
            .filter(|row| row["grammar"] == "powershell")
            .map(|row| row["input"].as_str().unwrap())
            .collect::<Vec<_>>();
        let ast_rows = run_ast_worker(&inputs);
        let mut ast = ast_rows.iter();
        let mut results = Vec::new();
        let mut required = 0;
        let mut matched = 0;
        let mut unsupported = 0;
        let mut mismatches = 0;
        for row in rows {
            let id = row["id"].as_str().unwrap();
            let input = row["input"].as_str().unwrap();
            let ps = row["grammar"] == "powershell";
            let (verdict, ast_evidence) = if ps {
                let parsed = ast.next().unwrap();
                (inspect_powershell(input, parsed, BLOCKS), Some(parsed))
            } else {
                (inspect_cmd(input, BLOCKS), None)
            };
            let mandatory = if ps {
                PS_REQUIRED.contains(&id)
            } else {
                CMD_REQUIRED.contains(&id)
            };
            required += usize::from(mandatory);
            let original = row["result"]["verdict"].as_str().unwrap();
            let equal = match &verdict {
                Verdict::Allowed => original == "allowed",
                Verdict::Blocked(name) => {
                    original == "blocked" && row["result"]["name"].as_str() == Some(name.as_str())
                }
                Verdict::Failed => {
                    original == "failed" && row["result"]["failureCategory"] == "parse_error"
                }
                Verdict::Unsupported => false,
            };
            let outcome = if verdict == Verdict::Unsupported {
                unsupported += 1;
                if mandatory {
                    mismatches += 1;
                    "required_unsupported"
                } else {
                    "unsupported"
                }
            } else if equal {
                matched += 1;
                "matched"
            } else {
                mismatches += 1;
                "mismatch"
            };
            let record = json!({"grammar":row["grammar"],"id":id,"input":input,"original":row["result"],
                "native":format!("{verdict:?}"),"result":outcome,"ast":ast_evidence});
            println!("NATIVE_WINDOWS_VERDICT {record}");
            results.push(record);
        }
        assert!(ast.next().is_none());
        assert_eq!(required, PS_REQUIRED.len() + CMD_REQUIRED.len());
        println!(
            "NATIVE_WINDOWS_SUMMARY {}",
            json!({"total":rows.len(),"required":required,"matched":matched,"unsupported":unsupported,"mismatches":mismatches})
        );
        if let Ok(path) = std::env::var("AIC_WINDOWS_PROBE_REPORT") {
            std::fs::write(path, serde_json::to_vec_pretty(&results).unwrap()).unwrap();
        }
        assert_eq!(mismatches, 0);
        assert!(matched >= required);
    }

    #[test]
    fn cmd_unproven_inputs_do_not_approve() {
        for input in [
            "",
            "echo %X%",
            "echo !X!",
            "echo x >> log",
            "echo x < in",
            "cmd /c echo x",
            "echo x & call net.exe",
            "\"net.exe help",
            "(echo sample)",
            "echo x ^",
            "echo x &&",
            "echo x &",
        ] {
            assert_eq!(inspect_cmd(input, BLOCKS), Verdict::Unsupported, "{input}");
        }
        assert_eq!(inspect_cmd(&"a".repeat(513), BLOCKS), Verdict::Unsupported);
    }
}
