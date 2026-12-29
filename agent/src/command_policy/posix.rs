//! Bounded, non-activating POSIX AST verdict experiment.
//! This module is imported by the isolated probe crate ONLY. It is not
//! a full command policy and must not be used to grant terminal access.
use brush_parser::{Parser, ParserOptions, ast, word};
use std::{collections::BTreeSet, io::Cursor};

const MAX_BYTES: usize = 32 * 1024;
const MAX_RAW_NESTING_MARKERS: usize = 512;
const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 2048;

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

struct Inspection<'a> {
    blocked: &'a [&'a str],
    first_blocked: Option<String>,
    failed: bool,
    unsupported: bool,
    budget: usize,
    possible_functions: BTreeSet<String>,
    unseen: Vec<UnseenProgram>,
}

impl Inspection<'_> {
    fn charge(&mut self, depth: usize) -> bool {
        if depth > MAX_DEPTH || self.budget == 0 {
            self.unsupported = true;
            return false;
        }
        self.budget -= 1;
        true
    }

    fn program(&mut self, source: &str, depth: usize) {
        if !self.charge(depth) {
            return;
        }
        // Bound before entering the third-party parser; depth and total
        // AST visits further bound recursive command substitution parsing.
        // Valid UTF-8 non-ASCII (e.g. CJK paths/messages) is allowed; NUL and
        // non-whitespace control characters remain rejected.
        if source.trim().is_empty()
            || source.len() > MAX_BYTES
            || source
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
            || source
                .bytes()
                .filter(|b| matches!(b, b'(' | b')' | b'{' | b'}' | b'[' | b']' | b'\x60'))
                .count()
                > MAX_RAW_NESTING_MARKERS
        {
            self.unsupported = true;
            return;
        }
        let options = ParserOptions::default();
        let mut parser = Parser::new(Cursor::new(source.as_bytes()), &options);
        match parser.parse_program() {
            Ok(program) => {
                for complete in &program.complete_commands {
                    self.list(complete, depth + 1);
                }
            }
            Err(_) => self.failed = true,
        }
    }

    fn list(&mut self, list: &ast::CompoundList, depth: usize) {
        if !self.charge(depth) {
            return;
        }
        for item in &list.0 {
            self.pipeline(&item.0.first, depth + 1);
            for other in &item.0.additional {
                match other {
                    ast::AndOr::And(pipe) | ast::AndOr::Or(pipe) => self.pipeline(pipe, depth + 1),
                }
            }
        }
    }

    fn pipeline(&mut self, pipe: &ast::Pipeline, depth: usize) {
        if !self.charge(depth) {
            return;
        }
        // `!` only negates exit status and the `time` keyword only measures the
        // pipeline; neither introduces an uninspected executable.
        for command in &pipe.seq {
            self.command(command, depth + 1);
        }
    }

    fn command(&mut self, command: &ast::Command, depth: usize) {
        if !self.charge(depth) {
            return;
        }
        match command {
            ast::Command::Simple(simple) => {
                if let Some(prefix) = &simple.prefix {
                    self.items(&prefix.0, depth + 1);
                }
                // A single named parameter used as executable has the exact
                // structured original unseen warning, not ordinary approval.
                if let Some(command) = &simple.word_or_name {
                    if let Some(parameter) = simple_named_parameter(command) {
                        self.unseen.push(UnseenProgram {
                            what: parameter,
                            in_file: false,
                        });
                        if let Some(suffix) = &simple.suffix {
                            self.items(&suffix.0, depth + 1);
                        }
                        return;
                    }
                }
                let executable = simple
                    .word_or_name
                    .as_ref()
                    .and_then(|command| self.word(command, depth + 1, true));
                if executable.as_deref() == Some("eval")
                    && !self.possible_functions.contains("eval")
                    && !self
                        .blocked
                        .iter()
                        .any(|name| normalize_posix(name) == "eval")
                {
                    if let Some(suffix) = &simple.suffix {
                        if let [ast::CommandPrefixOrSuffixItem::Word(word)] = suffix.0.as_slice() {
                            if let Some(parameter) = simple_named_parameter(word) {
                                self.unseen.push(UnseenProgram {
                                    what: "eval".to_owned(),
                                    in_file: false,
                                });
                                self.unseen.push(UnseenProgram {
                                    what: parameter,
                                    in_file: false,
                                });
                                return;
                            }
                        }
                    }
                }
                let wrapper = executable.as_deref().filter(|name| {
                    is_supported_wrapper(name)
                        && !self.possible_functions.contains(*name)
                        && !self
                            .blocked
                            .iter()
                            .any(|blocked| normalize_posix(blocked) == normalize_posix(name))
                });
                if let Some(name) = wrapper {
                    let args = simple
                        .suffix
                        .as_ref()
                        .map(|s| self.wrapper_args(&s.0, depth + 1));
                    if let Some(Some(args)) = args {
                        self.wrapper(name, &args, depth + 1);
                    } else {
                        self.unsupported = true;
                    }
                } else {
                    if let Some(literal) = executable {
                        self.literal_program(&literal);
                    }
                    if let Some(suffix) = &simple.suffix {
                        self.items(&suffix.0, depth + 1);
                    }
                }
            }
            ast::Command::Compound(compound, redirects) => {
                if let Some(redirects) = redirects {
                    for redirect in &redirects.0 {
                        self.redirect(redirect, depth + 1);
                    }
                }
                match compound {
                    ast::CompoundCommand::Subshell(subshell) => {
                        let outer = self.possible_functions.clone();
                        self.list(&subshell.list, depth + 1);
                        self.possible_functions = outer;
                    }
                    ast::CompoundCommand::BraceGroup(group) => self.list(&group.list, depth + 1),
                    ast::CompoundCommand::IfClause(clause) => {
                        self.list(&clause.condition, depth + 1);
                        self.list(&clause.then, depth + 1);
                        if let Some(elses) = &clause.elses {
                            for branch in elses {
                                if let Some(cond) = &branch.condition {
                                    self.list(cond, depth + 1);
                                }
                                self.list(&branch.body, depth + 1);
                            }
                        }
                    }
                    ast::CompoundCommand::ForClause(clause) => {
                        if let Some(values) = &clause.values {
                            for word in values {
                                self.word(word, depth + 1, false);
                            }
                        }
                        self.list(&clause.body.list, depth + 1);
                    }
                    ast::CompoundCommand::WhileClause(clause)
                    | ast::CompoundCommand::UntilClause(clause) => {
                        self.list(&clause.0, depth + 1);
                        self.list(&clause.1.list, depth + 1);
                    }
                    ast::CompoundCommand::CaseClause(clause) => {
                        self.word(&clause.value, depth + 1, false);
                        for item in &clause.cases {
                            for pattern in &item.patterns {
                                self.word(pattern, depth + 1, false);
                            }
                            if let Some(cmd) = &item.cmd {
                                self.list(cmd, depth + 1);
                            }
                        }
                    }
                    _ => self.unsupported = true,
                }
            }
            ast::Command::Function(definition) => {
                // Function execution and conditional scope remain unsupported.
                // Record only a literal name that may shadow a subsequent
                // command. All unrelated or qualified blocked calls keep
                // their original classification.
                self.unsupported = true;
                let name = &definition.fname.value;
                if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    self.possible_functions.insert(name.clone());
                }
            }
            // Extended test grammar and control flow remain outside
            // the proven subset.
            _ => self.unsupported = true,
        }
    }

    fn items(&mut self, items: &[ast::CommandPrefixOrSuffixItem], depth: usize) {
        for item in items {
            if !self.charge(depth) {
                return;
            }
            match item {
                ast::CommandPrefixOrSuffixItem::Word(word) => {
                    self.word(word, depth + 1, false);
                }
                ast::CommandPrefixOrSuffixItem::IoRedirect(redirect) => {
                    self.redirect(redirect, depth + 1)
                }
                ast::CommandPrefixOrSuffixItem::AssignmentWord(assignment, _) => {
                    if !matches!(&assignment.name, ast::AssignmentName::VariableName(_))
                        || assignment.append
                    {
                        self.unsupported = true;
                    }
                    match &assignment.value {
                        ast::AssignmentValue::Scalar(word) => {
                            self.word(word, depth + 1, false);
                        }
                        _ => self.unsupported = true,
                    }
                }
                _ => self.unsupported = true,
            }
        }
    }

    // Preserve actual AST word boundaries, quoting, and substitutions. A
    // wrapper may only choose from an entirely static argv in this segment.
    fn wrapper_args(
        &mut self,
        items: &[ast::CommandPrefixOrSuffixItem],
        depth: usize,
    ) -> Option<Vec<String>> {
        let mut args = Vec::new();
        let mut complete = true;
        for item in items {
            if !self.charge(depth) {
                return None;
            }
            let value = match item {
                ast::CommandPrefixOrSuffixItem::Word(word) => self.word(word, depth + 1, true),
                ast::CommandPrefixOrSuffixItem::AssignmentWord(assignment, word)
                    if matches!(&assignment.name, ast::AssignmentName::VariableName(_))
                        && !assignment.append
                        && matches!(&assignment.value, ast::AssignmentValue::Scalar(_)) =>
                {
                    self.word(word, depth + 1, true)
                }
                ast::CommandPrefixOrSuffixItem::IoRedirect(redirect) => {
                    self.redirect(redirect, depth + 1);
                    continue;
                }
                _ => None,
            };
            if let Some(value) = value {
                args.push(value);
            } else {
                complete = false;
                self.unsupported = true;
            }
        }
        complete.then_some(args)
    }

    fn wrapper(&mut self, name: &str, args: &[String], depth: usize) {
        if !self.charge(depth) {
            return;
        }
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        // Source oracle uses wrapper argv, not command-string splitting.
        // Deliberately exclude unknown/clustered options, env -S, script
        // files, and shell startup/stdin options until separately proved.
        // The input-driven wrappers are narrower: xargs without switches
        // names one direct program; find names an executable only inside
        // a recognized -exec operand, never inside its -name criterion.
        // No nested wrapper/script here: appended input or {} replacements
        // would require a separate, verified model of the resulting argv.
        if name == "xargs" || name == "find" {
            let program = match (name, args.as_slice()) {
                ("xargs", [program, ..]) => Some(*program),
                ("find", [root, "-name", _pattern, "-exec", program, rest @ ..])
                    if !root.is_empty()
                        && !root.starts_with('-')
                        && !matches!(*root, "!" | "(" | ")")
                        && rest.last() == Some(&";")
                        && !rest[..rest.len().saturating_sub(1)]
                            .iter()
                            .any(|arg| matches!(*arg, ";" | "+" | "{}")) =>
                {
                    Some(*program)
                }
                _ => None,
            };
            match program {
                Some(program)
                    if !program.is_empty()
                        && !program.starts_with('-')
                        && !program.contains('=')
                        && !is_supported_wrapper(program) =>
                {
                    self.literal_program(program)
                }
                _ => self.unsupported = true,
            }
            return;
        }
        let operand = match (name, args.as_slice()) {
            ("source" | "." | "bash" | "sh", [script])
                if !script.is_empty() && !script.starts_with('-') =>
            {
                self.unseen.push(UnseenProgram {
                    what: (*script).to_owned(),
                    in_file: true,
                });
                return;
            }
            ("env", _) => {
                let n = args.iter().take_while(|arg| is_env_assignment(arg)).count();
                Some(n)
            }
            ("command" | "exec", _) => Some(0),
            ("nice", ["-n", adjustment, ..]) if is_signed_decimal(adjustment) => Some(2),
            ("nice", _) => Some(0),
            ("timeout", [duration, ..]) if is_unsigned_decimal(duration) => Some(1),
            ("bash" | "sh", ["-c", script]) if !script.trim().is_empty() => {
                let outer = self.possible_functions.clone();
                self.program(script, depth + 1);
                self.possible_functions = outer;
                return;
            }
            _ => None,
        };
        let Some(index) = operand else {
            self.unsupported = true;
            return;
        };
        let Some(program) = args.get(index) else {
            self.unsupported = true;
            return;
        };
        if program.is_empty() || program.starts_with('-') || program.contains('=') {
            self.unsupported = true;
            return;
        }
        if self.possible_functions.contains(*program)
            || self
                .blocked
                .iter()
                .any(|blocked| normalize_posix(blocked) == normalize_posix(program))
            || !is_supported_wrapper(program)
        {
            self.literal_program(program);
        } else {
            // Suffix words already decoded once: do not reinterpret them as
            // shell syntax except when an explicitly nested shell consumes -c.
            self.wrapper(
                program,
                &args[index + 1..]
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect::<Vec<_>>(),
                depth + 1,
            );
        }
    }

    fn redirect(&mut self, redirect: &ast::IoRedirect, depth: usize) {
        if !self.charge(depth) {
            return;
        }
        match redirect {
            ast::IoRedirect::File(_, _, ast::IoFileRedirectTarget::Filename(word))
            | ast::IoRedirect::File(_, _, ast::IoFileRedirectTarget::Duplicate(word))
            | ast::IoRedirect::HereString(_, word)
            | ast::IoRedirect::OutputAndError(word, _) => {
                self.word(word, depth + 1, false);
            }
            ast::IoRedirect::File(_, _, ast::IoFileRedirectTarget::Fd(_)) => {}
            ast::IoRedirect::HereDocument(_, doc) if !doc.requires_expansion => {}
            // Unquoted here-documents (with command substitution) and process
            // substitution remain outside the bounded static subset.
            _ => self.unsupported = true,
        }
    }

    fn word(&mut self, ast_word: &ast::Word, depth: usize, program_name: bool) -> Option<String> {
        if !self.charge(depth) {
            return None;
        }
        let parsed = match word::parse(&ast_word.value, &ParserOptions::default()) {
            Ok(parsed) => parsed,
            Err(_) => {
                self.unsupported = true;
                return None;
            }
        };
        self.pieces(&parsed, depth + 1, program_name, false)
    }

    fn pieces(
        &mut self,
        pieces: &[word::WordPieceWithSource],
        depth: usize,
        program_name: bool,
        quoted: bool,
    ) -> Option<String> {
        let mut literal = String::new();
        let mut dynamic = false;
        for piece in pieces {
            if !self.charge(depth) {
                return None;
            }
            match &piece.piece {
                word::WordPiece::Text(text) => {
                    // Brace/glob/tilde behavior in an executable name is
                    // not covered. Quoted literal pieces remain exact.
                    if program_name
                        && !quoted
                        && text.bytes().any(|b| {
                            matches!(b, b'{' | b'}' | b'[' | b']' | b'*' | b'?' | b'~' | b'$')
                        })
                    {
                        self.unsupported = true;
                        dynamic = true;
                    }
                    literal.push_str(text);
                }
                word::WordPiece::SingleQuotedText(text) => literal.push_str(text),
                word::WordPiece::EscapeSequence(text) => {
                    let bytes = text.as_bytes();
                    if bytes.len() != 2 || bytes[0] != b'\\' || bytes[1] == b'\n' {
                        self.unsupported = true;
                        dynamic = true;
                    } else {
                        literal.push(char::from(bytes[1]));
                    }
                }
                word::WordPiece::DoubleQuotedSequence(inner) => {
                    if let Some(value) = self.pieces(inner, depth + 1, program_name, true) {
                        literal.push_str(&value);
                    } else {
                        dynamic = true;
                    }
                }
                word::WordPiece::CommandSubstitution(text)
                | word::WordPiece::BackquotedCommandSubstitution(text) => {
                    let outer = self.possible_functions.clone();
                    self.program(text, depth + 1);
                    self.possible_functions = outer;
                    dynamic = true;
                    // A command chosen by substitution is not a verified
                    // literal executable. The nested AST is still examined.
                    if program_name {
                        self.unsupported = true;
                    }
                }
                word::WordPiece::ParameterExpansion(word::ParameterExpr::Parameter {
                    parameter: word::Parameter::Named(_),
                    indirect: false,
                }) if !program_name => {
                    // A plain named expansion in ordinary argument position
                    // does not change the shell's already parsed executable.
                    dynamic = true;
                }
                _ => {
                    dynamic = true;
                    self.unsupported = true;
                }
            }
        }
        (!dynamic).then_some(literal)
    }

    fn literal_program(&mut self, literal: &str) {
        // Shell function names are case-sensitive and only unqualified exact
        // calls may be shadowed. Unsupported is never a permission verdict.
        if self.possible_functions.contains(literal) {
            self.unsupported = true;
            return;
        }
        // Frozen Linux POSIX normalization: path.posix.basename, lowercase,
        // no Windows extension stripping. Any unknown/nonliteral name is
        // unsupported; the first blocked literal remains a useful result.
        let normalized = normalize_posix(literal);
        if let Some(name) = self
            .blocked
            .iter()
            .find(|name| normalize_posix(name) == normalized)
        {
            if self.first_blocked.is_none() {
                self.first_blocked = Some((*name).to_owned());
            }
            return;
        }
        // Original checks arbitrary static ordinary names, not an allowlist.
        // Names with specialized wrapper/script semantics cannot fall through.
        if normalized.is_empty() || specialized_program(&normalized) {
            self.unsupported = true;
        }
    }
}

// Exact source inventory union from frozen command-wrappers.ts, shell.ts,
// inline-shells.ts and script-file rules. Context-specific names are
// conservatively specialized until their executable semantics are proved.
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
    "pwsh.exe",
    "powershell.exe",
    "cmd.exe",
    "source",
    ".",
    "eval",
    "invoke-expression",
];

fn specialized_program(name: &str) -> bool {
    SPECIALIZED_PROGRAMS.contains(&name)
}

fn normalize_posix(value: &str) -> String {
    value
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn simple_named_parameter(ast_word: &ast::Word) -> Option<String> {
    let parsed = word::parse(&ast_word.value, &ParserOptions::default()).ok()?;
    fn single(pieces: &[word::WordPieceWithSource]) -> bool {
        let [piece] = pieces else {
            return false;
        };
        match &piece.piece {
            word::WordPiece::ParameterExpansion(word::ParameterExpr::Parameter {
                parameter: word::Parameter::Named(_),
                indirect: false,
            }) => true,
            word::WordPiece::DoubleQuotedSequence(inner) => single(inner),
            _ => false,
        }
    }
    if !single(&parsed) {
        return None;
    }
    let written = ast_word.value.as_str();
    Some(
        written
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(written)
            .to_owned(),
    )
}

fn is_supported_wrapper(name: &str) -> bool {
    matches!(
        name,
        "env"
            | "command"
            | "exec"
            | "nice"
            | "timeout"
            | "bash"
            | "sh"
            | "xargs"
            | "find"
            | "source"
            | "."
    )
}

fn is_env_assignment(value: &str) -> bool {
    let Some((name, _)) = value.split_once('=') else {
        return false;
    };
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_unsigned_decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn is_signed_decimal(value: &str) -> bool {
    is_unsigned_decimal(
        value
            .strip_prefix('-')
            .or_else(|| value.strip_prefix('+'))
            .unwrap_or(value),
    )
}

/// Inspect bounded input. Never spawns, evaluates, resolves PATH, runs
/// functions or reads referenced files. A later policy layer must treat
/// Unsupported as unavailable, not as allowed or as original "unseen".
pub fn inspect_posix(source: &str, blocked: &[&str]) -> Verdict {
    let mut inspection = Inspection {
        blocked,
        first_blocked: None,
        failed: false,
        unsupported: false,
        budget: MAX_NODES,
        possible_functions: BTreeSet::new(),
        unseen: Vec::new(),
    };
    inspection.program(source, 0);
    if let Some(blocked) = inspection.first_blocked {
        Verdict::Blocked(blocked)
    } else if inspection.failed {
        Verdict::Failed
    } else if inspection.unsupported {
        Verdict::Unsupported
    } else if !inspection.unseen.is_empty() {
        Verdict::Unseen(inspection.unseen)
    } else {
        Verdict::Allowed
    }
}
