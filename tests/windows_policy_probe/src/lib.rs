//! Non-activating Windows parser-only experiment, not a product feature.
use serde_json::Value;

const MAX_BYTES: usize = 512;
const MAX_NODES: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnseenProgram {
    pub what: String,
    pub in_file: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    Allowed,
    Blocked(String),
    Failed,
    Unseen(Vec<UnseenProgram>),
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
    let basename = name
        .trim_end_matches(['\\', '/'])
        .rsplit(['\\', '/'])
        .next()?
        .to_ascii_lowercase();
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
        .find(|&&b| normalized(b).as_deref() == Some(key.as_str()))
        .map(|&b| Verdict::Blocked(b.to_owned()))
}

// Source-derived special reader inventory: generic static commands do not
// fall through when wrapper/inline/script/control semantics are unproved.
pub const SPECIALIZED_PROGRAMS: &[&str] = &[
    "env",
    "nohup",
    "xargs",
    "timeout",
    "nice",
    "stdbuf",
    "setsid",
    "chroot",
    "sudo",
    "doas",
    "pkexec",
    "busybox",
    "wsl",
    "nsenter",
    "unshare",
    "ionice",
    "taskset",
    "chrt",
    "numactl",
    "prlimit",
    "setpriv",
    "capsh",
    "cpulimit",
    "systemd-run",
    "run0",
    "strace",
    "ltrace",
    "time",
    "firejail",
    "bwrap",
    "unbuffer",
    "rlwrap",
    "chpst",
    "setuidgid",
    "start-stop-daemon",
    "caffeinate",
    "arch",
    "sandbox-exec",
    "find",
    "parallel",
    "xterm",
    "tmux",
    "screen",
    "gsudo",
    "psexec",
    "exec",
    "command",
    "and",
    "or",
    "not",
    "su",
    "runuser",
    "sg",
    "script",
    "flock",
    "watch",
    "runas",
    "bash",
    "sh",
    "dash",
    "zsh",
    "ksh",
    "ksh93",
    "mksh",
    "ash",
    "fish",
    "pwsh",
    "powershell",
    "cmd",
    "source",
    ".",
    "eval",
    "invoke-expression",
    "iex",
    "start-process",
    "saps",
    "start",
    "call",
    "if",
    "for",
];
fn specialized(name: &str) -> bool {
    SPECIALIZED_PROGRAMS.contains(&name)
}

fn safe_named_variable(value: &str, prefix: char, suffix: Option<char>) -> bool {
    let Some(name) = value.strip_prefix(prefix) else {
        return false;
    };
    let name = if let Some(suffix) = suffix {
        let Some(v) = name.strip_suffix(suffix) else {
            return false;
        };
        v
    } else {
        name
    };
    let mut bytes = name.bytes();
    matches!(bytes.next(),Some(b) if b.is_ascii_alphabetic() || b==b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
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
    // AST extents, static names, actual default alias meanings and nested
    // literal data are returned by the fixed parser-only worker. Profile
    // alias/host setup is not established by this isolated probe.
    let mut positive = ast["unsupported_variable"].as_bool() == Some(false);
    let mut unseen = Vec::new();
    for command in commands {
        let (Some(start), Some(end)) = (command["start"].as_u64(), command["end"].as_u64()) else {
            return Verdict::Unsupported;
        };
        if start >= end || end > source.len() as u64 {
            return Verdict::Unsupported;
        }
        let Some(kinds) = command["kinds"].as_array() else {
            return Verdict::Unsupported;
        };
        let Some(values) = command["values"].as_array() else {
            return Verdict::Unsupported;
        };
        if kinds.is_empty() || kinds.len() != values.len() {
            return Verdict::Unsupported;
        }
        if let Some(name) = command["name"].as_str() {
            // Frozen PowerShell recognises a literal .ps1 as a script whose
            // body is not inspected; use the original written path warning.
            if name.to_ascii_lowercase().ends_with(".ps1") {
                if commands.len() == 1 && values.len() == 1 {
                    unseen.push(UnseenProgram {
                        what: name.to_owned(),
                        in_file: true,
                    });
                } else {
                    positive = false;
                }
            } else {
                let Some(meaning) = command["meaning"].as_str() else {
                    return Verdict::Unsupported;
                };
                if let Some(verdict) = blocked(meaning, blocks) {
                    return verdict;
                }
                let normal = normalized(meaning);
                if normal.as_deref() == Some("invoke-expression")
                    && commands.len() == 1
                    && values.len() == 2
                    && values[1]["kind"] == "VariableExpressionAst"
                    && values[1]["written"]
                        .as_str()
                        .is_some_and(|v| safe_named_variable(v, '$', None))
                {
                    unseen.push(UnseenProgram {
                        what: name.to_owned(),
                        in_file: false,
                    });
                } else if normal.as_deref().is_none_or(specialized) || name.starts_with("\\\\") {
                    positive = false;
                }
            }
        } else if commands.len() == 1
            && command["invocation"] == "Ampersand"
            && values[0]["kind"] == "VariableExpressionAst"
            && values[0]["written"]
                .as_str()
                .is_some_and(|v| safe_named_variable(v, '$', None))
        {
            unseen.push(UnseenProgram {
                what: values[0]["written"].as_str().unwrap().to_owned(),
                in_file: false,
            });
        } else {
            positive = false;
        }
        if !kinds.iter().all(|kind| {
            matches!(
                kind.as_str(),
                Some(
                    "StringConstantExpressionAst"
                        | "ConstantExpressionAst"
                        | "CommandParameterAst"
                        | "VariableExpressionAst"
                        | "ExpandableStringExpressionAst"
                        | "SubExpressionAst"
                )
            )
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
                    | "VariableExpressionAst"
                    | "ExpandableStringExpressionAst"
                    | "SubExpressionAst"
                    | "StatementBlockAst"
                    | "CommandExpressionAst"
            )
        )
    }) {
        positive = false;
    }
    if !positive {
        Verdict::Unsupported
    } else if !unseen.is_empty() {
        Verdict::Unseen(unseen)
    } else {
        Verdict::Allowed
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
                // Ordinary literal overwrite/append; handles and cross-
                // redirection remain unproved.
                if bytes.get(i) == Some(&b'>') {
                    i += 1;
                }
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
    // Only a simple leading percent variable has observed structured unseen
    // semantics. Dynamic argument expansion remains unsupported here.
    if source.len() <= MAX_BYTES && source.is_ascii() && !source.as_bytes().contains(&0) {
        if let Some((head, tail)) = source.split_once(' ') {
            if safe_named_variable(head, '%', Some('%'))
                && tokenize_cmd(tail)
                    .is_some_and(|tokens| tokens.iter().all(|t| matches!(t, Token::Word(_))))
            {
                return Verdict::Unseen(vec![UnseenProgram {
                    what: head.to_owned(),
                    in_file: false,
                }]);
            }
        }
    }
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
                } else if normalized(&word).as_deref().is_none_or(specialized) {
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

#[derive(Clone, Debug)]
enum WrapperTarget {
    Direct(String),
    PowerShell(String),
    Cmd(String),
}

// Recognize one entire static outer command only. No guessed command-line
// splitting, no abbreviated/splatted options or dynamic arguments.
fn static_wrapper(source: &str, ast: Option<&Value>) -> Option<WrapperTarget> {
    if source.is_empty()
        || source.len() > MAX_BYTES
        || !source.is_ascii()
        || source.as_bytes().contains(&0)
    {
        return None;
    }
    let argv = if let Some(ast) = ast {
        if ast["errors"].as_u64() != Some(0) {
            return None;
        }
        let nodes = ast["ast_types"].as_array()?;
        if !nodes.iter().all(|node| {
            matches!(
                node.as_str(),
                Some(
                    "ScriptBlockAst"
                        | "NamedBlockAst"
                        | "PipelineAst"
                        | "CommandAst"
                        | "StringConstantExpressionAst"
                        | "CommandParameterAst"
                )
            )
        }) {
            return None;
        }
        let commands = ast["commands"].as_array()?;
        if commands.len() != 1 {
            return None;
        }
        let command = &commands[0];
        if command["start"].as_u64() != Some(0)
            || command["end"].as_u64() != Some(source.len() as u64)
        {
            return None;
        }
        let values = command["values"].as_array()?;
        if values.is_empty() || values.len() > 16 {
            return None;
        }
        let mut argv = Vec::new();
        for value in values {
            if !matches!(
                value["kind"].as_str(),
                Some("StringConstantExpressionAst" | "CommandParameterAst")
            ) {
                return None;
            }
            argv.push(value["value"].as_str()?);
        }
        if command["name"].as_str()? != argv[0] {
            return None;
        }
        argv.into_iter().map(str::to_owned).collect::<Vec<_>>()
    } else {
        // CALL has a second expansion layer. Restrict this segment to no
        // escaped caret/variable data, one command, no redirection or chain.
        if source.contains('^') {
            return None;
        }
        tokenize_cmd(source)?
            .into_iter()
            .map(|token| match token {
                Token::Word(value) => Some(value),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?
    };
    let args = argv.iter().map(String::as_str).collect::<Vec<_>>();
    let name = normalized(args.first()?)?;
    // Exact literal options and argument counts from original reader rules.
    // These are bounded grammar shapes, not fixture-string matching.
    match (ast.is_some(), name.as_str(), args.as_slice()) {
        (true, "start-process" | "saps", [_, file, program, arg, _])
            if file.eq_ignore_ascii_case("-FilePath")
                && arg.eq_ignore_ascii_case("-ArgumentList")
                && (name != "saps"
                    || ast?["default_saps_target"]
                        .as_str()?
                        .eq_ignore_ascii_case("Start-Process")) =>
        {
            Some(WrapperTarget::Direct((*program).to_owned()))
        }
        (_, "powershell", [_, no_profile, command, script])
            if no_profile.eq_ignore_ascii_case("-NoProfile")
                && command.eq_ignore_ascii_case("-Command") =>
        {
            Some(WrapperTarget::PowerShell((*script).to_owned()))
        }
        (_, "cmd", [_, d, c, script])
            if d.eq_ignore_ascii_case("/d") && c.eq_ignore_ascii_case("/c") =>
        {
            Some(WrapperTarget::Cmd((*script).to_owned()))
        }
        (false, "call", [_, program, ..]) if !program.starts_with(':') => {
            Some(WrapperTarget::Direct((*program).to_owned()))
        }
        (false, "start", [_, "", program, ..]) if !program.starts_with('/') => {
            Some(WrapperTarget::Direct((*program).to_owned()))
        }
        _ => None,
    }
}

fn inspect_wrapper(
    target: &WrapperTarget,
    nested_ps_ast: Option<&Value>,
    blocks: &[&str],
) -> Verdict {
    let verdict = match target {
        WrapperTarget::Direct(name) => blocked(name, blocks).unwrap_or(Verdict::Unsupported),
        WrapperTarget::PowerShell(source) => nested_ps_ast
            .map(|ast| inspect_powershell(source, ast, blocks))
            .unwrap_or(Verdict::Unsupported),
        WrapperTarget::Cmd(source) => inspect_cmd(source, blocks),
    };
    // No additional positive approval classification in this segment.
    // Until invocation of benign wrappers is independently proven, their
    // nested Allowed/Failed states stay explicitly unsupported.
    match verdict {
        Verdict::Blocked(_) => verdict,
        _ => Verdict::Unsupported,
    }
}

#[cfg(all(test, windows))]
pub(crate) mod tests {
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
        "start-process-wrapper",
        "alias-start-process",
        "nested-powershell",
        "nested-cmd",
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
        "nested-cmd",
        "nested-powershell",
        "call",
        "start",
    ];

    pub(crate) fn run_ast_worker(inputs: &[&str]) -> Vec<Value> {
        assert!(inputs.len() <= 32 && inputs.iter().all(|s| s.len() <= 512 && s.is_ascii()));
        // This is a hosted isolated runner test, not a remote-selected
        // executable. Fixed system path and fixed checked-in parser script.
        let system = PathBuf::from(std::env::var_os("SystemRoot").expect("Windows SystemRoot"));
        let executable = system.join("System32/WindowsPowerShell/v1.0/powershell.exe");
        assert!(executable.is_file());
        // Exact checked-in fixed worker, embedded at compile time so a
        // disposable standard account need not access the build checkout.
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
        let script = fixture.0.join("worker.ps1");
        std::fs::write(&script, include_bytes!("../worker.ps1")).unwrap();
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
        let mut wrappers = Vec::new();
        for row in rows {
            let evidence = if row["grammar"] == "powershell" {
                Some(ast.next().unwrap())
            } else {
                None
            };
            wrappers.push(static_wrapper(row["input"].as_str().unwrap(), evidence));
        }
        assert!(ast.next().is_none());
        let scripts = wrappers
            .iter()
            .filter_map(|target| match target {
                Some(WrapperTarget::PowerShell(script)) => Some(script.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(scripts.len(), 2);
        let nested_ast_rows = run_ast_worker(&scripts);
        let mut nested_ast = nested_ast_rows.iter();
        let mut ast = ast_rows.iter();
        let mut results = Vec::new();
        let mut required = 0;
        let mut matched = 0;
        let mut unsupported = 0;
        let mut mismatches = 0;
        for (row, wrapper) in rows.iter().zip(wrappers.iter()) {
            let id = row["id"].as_str().unwrap();
            let input = row["input"].as_str().unwrap();
            let ps = row["grammar"] == "powershell";
            let (mut verdict, ast_evidence) = if ps {
                let parsed = ast.next().unwrap();
                (inspect_powershell(input, parsed, BLOCKS), Some(parsed))
            } else {
                (inspect_cmd(input, BLOCKS), None)
            };
            let nested_evidence = if matches!(wrapper, Some(WrapperTarget::PowerShell(_))) {
                Some(nested_ast.next().unwrap())
            } else {
                None
            };
            if verdict == Verdict::Unsupported {
                if let Some(target) = wrapper {
                    verdict = inspect_wrapper(target, nested_evidence, BLOCKS);
                }
            }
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
                "native":format!("{verdict:?}"),"result":outcome,"ast":ast_evidence,"nested_ast":nested_evidence,"wrapper":format!("{wrapper:?}")});
            println!("NATIVE_WINDOWS_VERDICT {record}");
            results.push(record);
        }
        assert!(ast.next().is_none());
        assert!(nested_ast.next().is_none());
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
    fn original_ordinary_windows_actual_workload() {
        let gold: Value =
            serde_json::from_str(include_str!("../original_ordinary_windows_gold.json")).unwrap();
        assert_eq!(
            gold["provenance"]["original_commit"],
            "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
        );
        assert_eq!(gold["provenance"]["run"], 52075703316_u64);
        assert_eq!(gold["provenance"]["job"], 161020479243_u64);
        assert_eq!(gold["provenance"]["canaryAbsent"], true);
        let rows = gold["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 80);
        for values in gold["inventory"].as_object().unwrap().values() {
            for value in values.as_array().unwrap() {
                assert!(SPECIALIZED_PROGRAMS.contains(&value.as_str().unwrap()));
            }
        }
        let ps_required = &[
            "ordinary",
            "list-flags",
            "read-file",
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
            "services",
            "service-restart",
            "custom-name",
            "custom-exe",
            "absolute-custom",
            "quoted-custom",
            "blocked-word-arg",
            "git-blocked-data",
            "docker-blocked-data",
            "pipe-ordinary",
            "chain-ordinary",
            "quoted-variable",
            "variable-data",
            "nested-ordinary",
            "nested-blocked",
            "blocked-direct",
            "blocked-path",
            "blocked-case",
            "inline-shell",
            "inline-cmd",
            "start-wrapper",
            "source-script",
            "script-file",
            "dynamic-command",
            "eval",
            "no-execution-canary",
        ];
        let cmd_required = &[
            "ordinary",
            "read-file",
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
            "service-status",
            "custom-name",
            "custom-exe",
            "absolute-custom",
            "quoted-custom",
            "blocked-word-arg",
            "git-blocked-data",
            "docker-blocked-data",
            "pipe-ordinary",
            "chain-ordinary",
            "escaped-data",
            "blocked-direct",
            "blocked-path",
            "blocked-case",
            "wrapper-call",
            "wrapper-start",
            "inline-cmd",
            "inline-powershell",
            "dynamic-command",
            "malformed-group",
            "no-execution-canary",
        ];
        let inputs = rows
            .iter()
            .filter(|row| row["grammar"] == "powershell")
            .map(|row| row["input"].as_str().unwrap())
            .collect::<Vec<_>>();
        let ast_rows = inputs
            .chunks(32)
            .flat_map(run_ast_worker)
            .collect::<Vec<_>>();
        let mut ast = ast_rows.iter();
        let mut wrappers = Vec::new();
        for row in rows {
            let evidence = if row["grammar"] == "powershell" {
                Some(ast.next().unwrap())
            } else {
                None
            };
            wrappers.push(static_wrapper(row["input"].as_str().unwrap(), evidence));
        }
        assert!(ast.next().is_none());
        let scripts = wrappers
            .iter()
            .filter_map(|target| match target {
                Some(WrapperTarget::PowerShell(script)) => Some(script.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(scripts.len(), 2);
        let nested_ast_rows = run_ast_worker(&scripts);
        let mut nested_ast = nested_ast_rows.iter();
        let mut ast = ast_rows.iter();
        let mut results = Vec::new();
        let mut required = 0;
        let mut matched = 0;
        let mut unsupported = 0;
        let mut mismatches = 0;
        for (row, wrapper) in rows.iter().zip(wrappers.iter()) {
            let id = row["id"].as_str().unwrap();
            let input = row["input"].as_str().unwrap();
            let ps = row["grammar"] == "powershell";
            let (mut verdict, ast_evidence) = if ps {
                let parsed = ast.next().unwrap();
                (inspect_powershell(input, parsed, BLOCKS), Some(parsed))
            } else {
                (inspect_cmd(input, BLOCKS), None)
            };
            let nested_evidence = if matches!(wrapper, Some(WrapperTarget::PowerShell(_))) {
                Some(nested_ast.next().unwrap())
            } else {
                None
            };
            if verdict == Verdict::Unsupported {
                if let Some(target) = wrapper {
                    verdict = inspect_wrapper(target, nested_evidence, BLOCKS);
                }
            }
            let mandatory = if ps {
                ps_required.contains(&id)
            } else {
                cmd_required.contains(&id)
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
                "native":format!("{verdict:?}"),"result":outcome,"ast":ast_evidence,"nested_ast":nested_evidence,"wrapper":format!("{wrapper:?}")});
            println!("NATIVE_ORDINARY_WINDOWS_VERDICT {record}");
            results.push(record);
        }
        assert!(ast.next().is_none());
        assert!(nested_ast.next().is_none());
        assert_eq!(required, ps_required.len() + cmd_required.len());
        println!(
            "NATIVE_ORDINARY_WINDOWS_SUMMARY {}",
            json!({"total":rows.len(),"required":required,"matched":matched,"unsupported":unsupported,"mismatches":mismatches})
        );
        if let Ok(path) = std::env::var("AIC_ORDINARY_WINDOWS_REPORT") {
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
        assert_eq!(inspect_cmd("echo x >> log", BLOCKS), Verdict::Allowed);
        assert_eq!(
            inspect_cmd("NET.EXE help", &["C:\\Windows\\System32\\NET.EXE"]),
            Verdict::Blocked("C:\\Windows\\System32\\NET.EXE".to_owned())
        );
        assert_eq!(
            inspect_cmd("%AIC_TOOL% sample", BLOCKS),
            Verdict::Unseen(vec![UnseenProgram {
                what: "%AIC_TOOL%".to_owned(),
                in_file: false
            }])
        );
        for input in [
            "call %PROGRAM% x",
            "call n^et.exe help",
            "start /b net.exe help",
            "start title net.exe help",
            "cmd /c net.exe help",
            "powershell.exe -Command \"net.exe help\"",
        ] {
            assert!(static_wrapper(input, None).is_none(), "{input}");
        }
        let benign = static_wrapper("call echo sample", None).unwrap();
        assert_eq!(inspect_wrapper(&benign, None, BLOCKS), Verdict::Unsupported);
        let nested = static_wrapper("cmd.exe /d /c \"echo net.exe\"", None).unwrap();
        assert_eq!(inspect_wrapper(&nested, None, BLOCKS), Verdict::Unsupported);
    }
}
