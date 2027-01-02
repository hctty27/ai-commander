//! Bounded Windows parser verdict component; no authority or execution itself.
use serde_json::Value;

const MAX_BYTES: usize = 32 * 1024;
const MAX_NODES: usize = 2048;

fn has_disallowed_control(source: &str) -> bool {
    source
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
}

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

// Explicit, read-only Windows resource projection: the existing parser
// already admits the two static commands individually. Only a literal,
// class-specific field list is added, never a general array or expression.
fn static_resource_projection(source: &str, commands: &[Value], nodes: &[Value]) -> bool {
    if !source.is_ascii()
        || commands.len() != 2
        || nodes
            .iter()
            .filter(|node| node.as_str() == Some("ArrayLiteralAst"))
            .count()
            != 1
        || nodes
            .iter()
            .filter(|node| node.as_str() == Some("PipelineAst"))
            .count()
            != 1
    {
        return false;
    }
    let Some((left, right)) = source.split_once('|') else {
        return false;
    };
    let left: Vec<_> = left.split_ascii_whitespace().collect();
    let right: Vec<_> = right.split_ascii_whitespace().collect();
    if left.len() != 3
        || right.len() < 3
        || !left[0].eq_ignore_ascii_case("Get-CimInstance")
        || !left[1].eq_ignore_ascii_case("-ClassName")
        || !right[0].eq_ignore_ascii_case("Select-Object")
        || !right[1].eq_ignore_ascii_case("-Property")
    {
        return false;
    }
    let allowed: &[&str] = match left[2].to_ascii_lowercase().as_str() {
        "win32_logicaldisk" => &["DeviceID", "Size", "FreeSpace", "DriveType", "VolumeName"],
        "win32_operatingsystem" => &[
            "TotalVisibleMemorySize",
            "FreePhysicalMemory",
            "Caption",
            "Version",
            "LastBootUpTime",
        ],
        "win32_processor" => &[
            "Name",
            "LoadPercentage",
            "NumberOfCores",
            "NumberOfLogicalProcessors",
        ],
        "win32_computersystem" => &[
            "TotalPhysicalMemory",
            "NumberOfLogicalProcessors",
            "NumberOfProcessors",
        ],
        _ => return false,
    };
    let fields = right[2..].join(" ");
    let fields: Vec<_> = fields.split(',').map(str::trim).collect();
    if fields.len() < 2
        || fields.len() > allowed.len()
        || !fields
            .iter()
            .all(|field| allowed.iter().any(|name| name.eq_ignore_ascii_case(field)))
    {
        return false;
    }
    // Require the native parser to agree with the exact two-command shape.
    // The ordinary policy/conflicting blocked-command checks still run below.
    for (index, name) in ["Get-CimInstance", "Select-Object"].iter().enumerate() {
        let command = &commands[index];
        if !command["name"]
            .as_str()
            .is_some_and(|value| value.eq_ignore_ascii_case(name))
            || !command["meaning"]
                .as_str()
                .is_some_and(|value| value.eq_ignore_ascii_case(name))
        {
            return false;
        }
        let Some(kinds) = command["kinds"].as_array() else {
            return false;
        };
        let expected = if index == 0 {
            [
                "StringConstantExpressionAst",
                "CommandParameterAst",
                "StringConstantExpressionAst",
            ]
        } else {
            [
                "StringConstantExpressionAst",
                "CommandParameterAst",
                "ArrayLiteralAst",
            ]
        };
        if kinds.len() != expected.len()
            || !kinds
                .iter()
                .zip(expected)
                .all(|(actual, expected)| actual.as_str() == Some(expected))
        {
            return false;
        }
    }
    true
}

pub fn inspect_powershell(source: &str, ast: &Value, blocks: &[&str]) -> Verdict {
    if source.is_empty()
        || source.len() > MAX_BYTES
        || has_disallowed_control(source)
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
    let resource_projection = static_resource_projection(source, commands, nodes);
    let mut unseen = Vec::new();
    for (command_index, command) in commands.iter().enumerate() {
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
        if !kinds.iter().enumerate().all(|(kind_index, kind)| {
            (resource_projection
                && command_index == 1
                && kind_index == 2
                && kind.as_str() == Some("ArrayLiteralAst"))
                || matches!(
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
        (resource_projection && node.as_str() == Some("ArrayLiteralAst"))
            || matches!(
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
        || has_disallowed_control(source)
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
                let mut word = Vec::new();
                let mut quoted = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == b'"' {
                        quoted = !quoted;
                        i += 1;
                    } else if !quoted && b == b'^' {
                        i += 1;
                        let ch = source.get(i..)?.chars().next()?;
                        if matches!(ch, '\r' | '\n') {
                            return None;
                        }
                        let mut buf = [0u8; 4];
                        word.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += ch.len_utf8();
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
                        word.push(b);
                        i += 1;
                    }
                }
                // Original malformed quote may be Allowed. Never count as
                // a native approval result.
                if quoted {
                    return None;
                }
                tokens.push(Token::Word(String::from_utf8(word).ok()?));
            }
        }
    }
    Some(tokens)
}

pub fn inspect_cmd(source: &str, blocks: &[&str]) -> Verdict {
    // Only a simple leading percent variable has observed structured unseen
    // semantics. Dynamic argument expansion remains unsupported here.
    if source.len() <= MAX_BYTES && !has_disallowed_control(source) {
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
    if source.is_empty() || source.len() > MAX_BYTES || has_disallowed_control(source) {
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
            || command["end"].as_u64() != Some(source.encode_utf16().count() as u64)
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
