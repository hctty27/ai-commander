//! Experimental, non-executing POSIX command reader, never used for authorization.
//! Each unsupported grammar or wrapper is surfaced, not interpreted as allowed.
use brush_parser::{
    word::{self, WordPiece, WordPieceWithSource},
    Parser, ParserOptions,
};
use serde_json::Value;
use std::io::Cursor;

#[derive(Debug, Default)]
struct Reading {
    known: Vec<String>,
    unseen: Vec<(String, bool)>,
    unsupported: Vec<String>,
    functions: Vec<(String, u64)>,
    bash_braces: bool,
}

#[derive(Default)]
struct Word {
    literal: String,
    dynamic: bool,
}

fn program_name(name: &str) -> String {
    name.rsplit('/').next().unwrap_or(name).to_lowercase()
}

fn parse_script(source: &str, reading: &mut Reading) {
    let mut parser = Parser::new(Cursor::new(source.as_bytes()), &ParserOptions::default());
    match parser.parse_program() {
        Ok(ast) => match serde_json::to_value(ast) {
            Ok(ast) => walk_script(&ast, reading),
            Err(e) => reading.unsupported.push(format!("serialize: {e}")),
        },
        Err(e) => reading.unsupported.push(format!("nested parse: {e:?}")),
    }
}

fn inspect_pieces(pieces: &[WordPieceWithSource], reading: &mut Reading, out: &mut Word) {
    for piece in pieces {
        match &piece.piece {
            WordPiece::Text(s) | WordPiece::SingleQuotedText(s) => out.literal.push_str(s),
            WordPiece::EscapeSequence(s) => {
                out.literal.push_str(s.strip_prefix('\\').unwrap_or(s));
            }
            WordPiece::DoubleQuotedSequence(children) => inspect_pieces(children, reading, out),
            WordPiece::CommandSubstitution(s) | WordPiece::BackquotedCommandSubstitution(s) => {
                parse_script(s, reading);
                out.dynamic = true;
            }
            WordPiece::ParameterExpansion(_) => out.dynamic = true,
            // Arithmetic expressions, tilde behavior, ANSI-C and gettext
            // require further original shell-specific differential fixtures.
            _ => reading.unsupported.push(format!("word piece: {:?}", piece.piece)),
        }
    }
}

fn read_word(raw: &str, heredoc: bool, reading: &mut Reading) -> Word {
    let pieces = if heredoc {
        word::parse_heredoc(raw, &ParserOptions::default())
    } else {
        word::parse(raw, &ParserOptions::default())
    };
    let mut result = Word::default();
    match pieces {
        Ok(pieces) => inspect_pieces(&pieces, reading, &mut result),
        Err(e) => reading.unsupported.push(format!("word parse: {e:?}")),
    }
    result
}


#[derive(Clone)]
struct Arg {
    raw: String,
    value: Option<String>,
}
impl Arg {
    fn dynamic_parameter(&self) -> Option<&str> {
        if self.value.is_some() { return None; }
        let raw = self.raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(&self.raw);
        let name = raw.strip_prefix('$')?;
        if !name.is_empty() && name.chars().enumerate().all(|(i,c)| c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit())) { Some(raw) } else { None }
    }
}
// Bounded original env -S lexer: plain spaces/tabs, simple quote-delimited
// words and comments. Escape and runtime interpolation rules remain explicit
// unsupported rather than being treated as normal POSIX shell syntax.
fn env_split(text: &str) -> Option<Vec<Arg>> {
    let mut args = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut active = false;
    let emit = |word: &mut String, args: &mut Vec<Arg>| {
        let word = std::mem::take(word);
        args.push(Arg { raw: word.clone(), value: Some(word) });
    };
    for c in text.chars() {
        if c == '\\' || c == '$' { return None; }
        if let Some(q) = quote {
            if c == q { quote = None; } else { word.push(c); }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
            active = true;
        } else if c == ' ' || c == '\t' {
            if active { emit(&mut word, &mut args); active = false; }
        } else if c == '#' && !active {
            break;
        } else {
            word.push(c);
            active = true;
        }
    }
    if quote.is_some() { return None; }
    if active { emit(&mut word, &mut args); }
    Some(args)
}

// Bounded port of original PROGRAMS/BASH_OPTIONS: only supported known
// argument forms are compared. Unsupported variants remain explicit.
fn read_program_arguments(name: &str, args: &[Arg], reading: &mut Reading) {
    let fail = |reading: &mut Reading| reading.unsupported.push(format!("option or mode: {name}"));
    let known = |i: usize| args.get(i).and_then(|a| a.value.as_deref());
    let mut i = 0;
    match name {
        "command" | "exec" | "env" | "timeout" | "nice" | "nohup" | "sudo" | "xargs" | "stdbuf" | "setsid" | "chroot" | "busybox" | "doas" | "pkexec" => {
            while i < args.len() {
                let Some(arg) = known(i) else {
                    fail(reading);
                    return;
                };
                if arg == "--" {
                    i += 1;
                    break;
                }
                if name == "env" && arg.contains('=') && !arg.starts_with('-') {
                    i += 1;
                    continue;
                }
                if !arg.starts_with('-') {
                    break;
                }
                match (name, arg) {
                    ("command", "-v" | "-V") => return,
                    ("setsid", "-w" | "--wait" | "-f" | "--fork" | "-c" | "--ctty") => i += 1,
                    ("env", "-S" | "--split-string") => {
                        if let Some(text) = known(i + 1) {
                            if let Some(split) = env_split(text) {
                                let mut all = split;
                                all.extend_from_slice(&args[i + 2..]);
                                read_program_arguments("env", &all, reading);
                            } else { fail(reading); }
                        } else { fail(reading); }
                        return;
                    },
                    ("command", "-p") | ("exec", "-c" | "-l")
                    | ("env", "-i" | "--ignore-environment")
                    | ("sudo", "-n" | "--non-interactive") => i += 1,
                    ("env", "-u" | "--unset" | "-C" | "--chdir")
                    | ("timeout", "-s" | "--signal" | "-k" | "--kill-after")
                    | ("nice", "-n" | "--adjustment")
                    | ("sudo" | "doas" | "pkexec", "-u" | "--user") | ("exec", "-a")
                    | ("xargs", "-n" | "--max-args") | ("stdbuf", "-i" | "-o" | "-e" | "--input" | "--output" | "--error") => {
                        if known(i + 1).is_none() {
                            fail(reading);
                            return;
                        }
                        i += 2;
                    }
                    ("timeout", opt) if opt.starts_with("--signal=") || opt.starts_with("--kill-after=") => i += 1,
                    ("nice", opt) if opt.starts_with("--adjustment=") => i += 1,
                    ("env", opt) if opt.starts_with("--unset=") || opt.starts_with("--chdir=") => i += 1,
                    ("sudo" | "pkexec", opt) if opt.starts_with("--user=") => i += 1,
                    ("stdbuf", opt) if opt.len() > 2 && (opt.starts_with("-i") || opt.starts_with("-o") || opt.starts_with("-e")) => i += 1,
                    (_, "--help" | "--version") => {
                        fail(reading);
                        return;
                    }
                    // Original unknown long option has two readings (takes a
                    // value or not). With no remaining operands both produce
                    // no child program; otherwise that branch is not covered.
                    (_, opt) if opt.starts_with("--") && i + 1 == args.len() => return,
                    _ => {
                        fail(reading);
                        return;
                    }
                }
            }
            if matches!(name, "timeout" | "chroot") {
                // Upstream timeout wrapper has one operand before command.
                i += 1;
            }
            if i < args.len() {
                if let Some(child) = known(i) {
                    let child = program_name(child);
                    reading.known.push(child.clone());
                    read_program_arguments(&child, &args[i + 1..], reading);
                } else {
                    fail(reading);
                }
            }
        }
        "bash" | "sh" | "dash" | "zsh" => {
            // Original shell mode gives the following word as program text
            // for -c, including grouped flags such as -lc.
            let mut text_mode = false;
            let mut stdin_mode = false;
            while let Some(arg) = known(i) {
                if arg == "--" { i += 1; break; }
                if arg.starts_with('-') && !arg.starts_with("--") &&
                    arg[1..].chars().all(|c| "abcefhiklmnprstuvxBCDEHPT".contains(c))
                {
                    i += 1;
                    text_mode |= arg.contains('c');
                    stdin_mode |= arg.contains('s');
                } else if arg.starts_with('-') { fail(reading); return; }
                else { break; }
            }
            if text_mode {
                if let Some(text) = known(i) {
                    parse_script(text, reading);
                } else if let Some(text) = args.get(i).and_then(Arg::dynamic_parameter) {
                    reading.unseen.push((name.to_owned(), false));
                    parse_script(text, reading);
                } else { fail(reading); }
            } else if !stdin_mode && i < args.len() {
                if let Some(file) = known(i) { reading.unseen.push((file.to_owned(), true)); }
                else { fail(reading); }
            }
        }
        "source" | "." => {
            if let Some(file) = known(0) {
                reading.unseen.push((file.to_owned(), true));
            } else if !args.is_empty() {
                fail(reading);
            }
        }
        "eval" => {
            // Same-shell text from known arguments; runtime expressions are
            // deliberately left for a later exact diagnostics port.
            if args.iter().all(|a| a.value.is_some()) {
                let text = args.iter().filter_map(|a| a.value.as_deref()).collect::<Vec<_>>().join(" ");
                parse_script(&text, reading);
            } else {
                if let [arg] = args {
                    if let Some(text) = arg.dynamic_parameter() {
                        reading.unseen.push((name.to_owned(), false));
                        parse_script(text, reading);
                        return;
                    }
                }
                fail(reading);
            }
        }
        // Remaining wrapper families and function removers need original
        // option tables and shell-specific command readers.
        "su" => {
            // Original su options are permuted around the user operand.
            while i < args.len() {
                match known(i) {
                    Some("-c" | "--command" | "--session-command") => {
                        if let Some(text) = known(i + 1) { parse_script(text, reading); } else { fail(reading); }
                        return;
                    }
                    Some(opt) if opt.starts_with("--") && i + 1 == args.len() => return,
                    Some(opt) if !opt.starts_with('-') => i += 1,
                    _ => { fail(reading); return; }
                }
            }
        }
        "runas" => {
            if !args.is_empty() && !(args.len() == 1 && known(0).is_some_and(|a| a.starts_with("--"))) { fail(reading); }
        }
        "unset" => {},
        _ => {}
    }
}

fn static_arg(raw: &str) -> Option<String> {
    fn decode(pieces: &[WordPieceWithSource], out: &mut String) -> bool {
        for piece in pieces {
            match &piece.piece {
                WordPiece::Text(s) | WordPiece::SingleQuotedText(s) => out.push_str(s),
                WordPiece::EscapeSequence(s) => out.push_str(s.strip_prefix('\\').unwrap_or(s)),
                WordPiece::DoubleQuotedSequence(p) => if !decode(p, out) { return false; },
                _ => return false,
            }
        }
        true
    }
    let pieces = word::parse(raw, &ParserOptions::default()).ok()?;
    let mut value = String::new();
    decode(&pieces, &mut value).then_some(value)
}
fn argument_words(simple: &Value) -> Vec<Option<String>> {
    let mut words = vec![];
    if let Some(raw) = simple["word_or_name"]["value"].as_str() { words.push(static_arg(raw)); }
    if let Some(parts) = simple["suffix"].as_array() {
        for part in parts {
            let raw = part["Word"]["value"].as_str().or_else(|| part["AssignmentWord"][1]["value"].as_str());
            if let Some(raw) = raw { words.push(static_arg(raw)); }
        }
    }
    words
}
fn collect_simple_words(node: &Value, out: &mut Vec<Vec<Option<String>>>) {
    match node {
        Value::Array(items) => for item in items { collect_simple_words(item, out); },
        Value::Object(map) => {
            if let Some(simple) = map.get("Simple") {
                let words = argument_words(simple);
                if !words.is_empty() { out.push(words); }
            }
            for value in map.values() { collect_simple_words(value, out); }
        }
        _ => {}
    }
}
fn own_functions(ast: &Value) -> Vec<(String, u64)> {
    let mut commands = Vec::new();
    collect_simple_words(ast, &mut commands);
    let code_runners = ["eval", "emulate", "trap", "mapfile", "readarray", ".", "source", "alias"];
    let wrappers = ["builtin", "command", "noglob", "nocorrect"];
    if commands.iter().any(|words| {
        let mut i = 0;
        while words.get(i).and_then(Option::as_deref).is_some_and(|w| wrappers.contains(&w)) {
            i += 1;
            while words.get(i).and_then(Option::as_deref).is_some_and(|w| w.starts_with('-')) { i += 1; }
        }
        match words.get(i) {
            Some(None) => true,
            Some(Some(name)) => code_runners.contains(&name.as_str()),
            None => false,
        }
    }) { return vec![]; }
    let mut functions = vec![];
    let Some(lines) = ast["complete_commands"].as_array() else { return functions; };
    for line in lines {
        let Some(statements) = line.as_array() else { continue; };
        for statement in statements {
            if statement[1] != "Sequence" { continue; }
            let and_or = &statement[0];
            let Some(seq) = and_or["first"]["seq"].as_array() else { continue; };
            if seq.len() != 1 || and_or.get("rest").is_some_and(|v| v.as_array().is_some_and(|x| !x.is_empty())) { continue; }
            let Some(function) = seq[0].get("Function") else { continue; };
            let Some(name) = function["fname"]["value"].as_str() else { continue; };
            let Some(body) = function["body"][0].as_object().and_then(|obj| obj.values().next()) else { continue; };
            let Some(end) = body["loc"]["end"]["index"].as_u64() else { continue; };
            let removers = ["unset", "unfunction", "unhash", "disable"];
            let removed = commands.iter().any(|words| {
                words.iter().position(|word| word.as_deref().is_some_and(|w| removers.contains(&w)))
                    .is_some_and(|at| words[at + 1..].iter().any(|w| w.is_none() || w.as_deref() == Some(name)))
            });
            if !removed { functions.push((name.to_owned(), end)); }
        }
    }
    functions
}
fn walk_script(ast: &Value, reading: &mut Reading) {
    let functions = own_functions(ast);
    let before = std::mem::replace(&mut reading.functions, functions);
    walk(ast, reading);
    reading.functions = before;
}
fn brace_words(parts: &[word::BraceExpressionOrText]) -> Option<Vec<String>> {
    let mut result = vec![String::new()];
    for part in parts {
        let next = match part {
            word::BraceExpressionOrText::Text(s) => vec![s.clone()],
            word::BraceExpressionOrText::Expr(members) => {
                let mut words = vec![];
                for member in members {
                    match member {
                        word::BraceExpressionMember::Child(children) => words.extend(brace_words(children)?),
                        _ => return None,
                    }
                }
                words
            }
        };
        let mut combined = Vec::new();
        for prefix in &result {
            for suffix in &next {
                if combined.len() > 1024 { return None; }
                combined.push(format!("{prefix}{suffix}"));
            }
        }
        result = combined;
    }
    Some(result)
}

fn walk(node: &Value, reading: &mut Reading) {
    match node {
        Value::Array(items) => {
            for item in items {
                walk(item, reading);
            }
        }
        Value::Object(map) => {
            // The function declaration itself is not a running command;
            // original reader still inspects commands in its body.
            if let Some(function) = map.get("Function") {
                walk(&function["body"], reading);
                return;
            }
            if let Some(simple) = map.get("Simple") {
                if let Some(raw) = simple["word_or_name"]["value"].as_str() {
                    let name = read_word(raw, false, reading);
                    if name.dynamic {
                        reading.unseen.push((raw.into(), false));
                    } else {
                        let start = simple["word_or_name"]["loc"]["start"]["index"].as_u64().unwrap_or(0);
                        let own = !name.literal.contains(['/', '\\']) &&
                            reading.functions.iter().any(|(fname, end)| fname == &name.literal && start >= *end);
                        if own {
                            // Function calls aren't external programs. Their
                            // body is inspected as part of the declaration.
                        } else {
                            let candidates = if reading.bash_braces && raw.contains('{') {
                                word::parse_brace_expansions(raw, &ParserOptions::default()).ok().flatten()
                                    .and_then(|parts| brace_words(&parts))
                                    .and_then(|words| words.into_iter().map(|w| static_arg(&w)).collect::<Option<Vec<_>>>())
                            } else { Some(vec![name.literal]) };
                            let Some(candidates) = candidates else {
                                reading.unsupported.push("brace expansion".into());
                                return;
                            };
                            if raw.contains(['*','?','[',']']) { reading.unsupported.push("glob command".into()); }
                            let Some(first) = candidates.first() else { return; };
                            let normalized = program_name(first);
                            // Brace expansion yields one executable followed
                            // by the other expanded words as arguments.
                            reading.known.push(normalized.clone());
                            let mut args = Vec::new();
                            if let Some(parts) = simple["suffix"].as_array() {
                                for part in parts {
                                    let raw = part["Word"]["value"].as_str()
                                        .or_else(|| part["AssignmentWord"][1]["value"].as_str());
                                    if let Some(raw) = raw {
                                        // Retain raw text for runtime-unseen diagnostics.
                                        // Substitutions are already visited by the AST walker.
                                        let mut ignored = Reading::default();
                                        let word = read_word(raw, false, &mut ignored);
                                        args.push(Arg { raw: raw.to_owned(), value: (!word.dynamic && ignored.unsupported.is_empty()).then_some(word.literal) });
                                    }
                                }
                            }
                            read_program_arguments(&normalized, &args, reading);
                        }
                    }
                }
                for part in ["prefix", "suffix"] {
                    walk(&simple[part], reading);
                }
                return;
            }
            if let Some(w) = map.get("Word") {
                if let Some(raw) = w["value"].as_str() {
                    // Dynamic data word is not an executable. Substitutions,
                    // however, contain a real nested script to inspect.
                    read_word(raw, false, reading);
                }
                return;
            }
            if let Some(w) = map.get("AssignmentWord") {
                if let Some(raw) = w[0]["value"]["Scalar"]["value"].as_str() {
                    read_word(raw, false, reading);
                } else {
                    reading.unsupported.push("non-scalar assignment".into());
                }
                return;
            }
            if let Some(doc) = map.get("HereDocument") {
                if doc[1]["requires_expansion"].as_bool() == Some(true) {
                    if let Some(raw) = doc[1]["doc"]["value"].as_str() {
                        read_word(raw, true, reading);
                    }
                }
                return;
            }
            for (_, value) in map {
                walk(value, reading);
            }
        }
        _ => {}
    }
}

pub fn compare(row: &Value, ast: Option<&Value>) -> Option<String> {
    let Some(ast) = ast else {
        // The syntax probe covers this separate known parse error.
        return Some("failed".into());
    };
    let mut reading = Reading::default();
    // Frozen Linux reference uses original legacy brace interpretation for both
    // tested /bin/bash and /bin/sh endpoints; other native capability modes
    // require separate fixtures before this can become an authorization policy.
    reading.bash_braces = true;
    walk_script(ast, &mut reading);
    let blocked = row["blocked"].as_array().expect("oracle blocked rules");
    let reviewed = row["reviewed"].as_array().expect("oracle exact reviewed rules");
    // Both the exact configured rule and the normalized executable must match.
    let matched = reading.known.iter().find_map(|name| {
        blocked.iter().find_map(|rule| {
            let rule_name = rule.as_str()?;
            if !reviewed.contains(rule) && program_name(rule_name) == *name {
                Some((rule_name, name.as_str()))
            } else {
                None
            }
        })
    });
    if !reading.unsupported.is_empty() {
        // No approval or refusal is inferred from a partial reader.
        return None;
    }
    if let Some((rule, executable)) = matched {
        Some(format!("blocked:{rule}:{executable}"))
    } else if !reading.unseen.is_empty() {
        Some(format!("unseen:{}", reading.unseen.iter().map(|(w, f)| format!("{w}:{f}")).collect::<Vec<_>>().join("|")))
    } else {
        Some("allowed".into())
    }
}

pub fn oracle_decision(row: &Value) -> String {
    let decision = &row["decision"];
    match decision["verdict"].as_str().expect("oracle verdict") {
        "blocked" => format!("blocked:{}:{}", decision["name"].as_str().expect("blocked rule"), decision["detectedExecutable"].as_str().expect("normalized executable")),
        "unseen" => format!(
            "unseen:{}",
            decision["unseen"]
                .as_array()
                .expect("unseen results")
                .iter()
                .map(|item| format!("{}:{}", item["what"].as_str().expect("unseen program"), item["inFile"].as_bool().expect("unseen file flag")))
                .collect::<Vec<_>>()
                .join("|")
        ),
        other => other.into(),
    }
}
