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
            Ok(ast) => walk(&ast, reading),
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


// Bounded port of original PROGRAMS/BASH_OPTIONS: only supported known
// argument forms are compared. Unsupported variants remain explicit.
fn read_program_arguments(name: &str, args: &[Option<String>], reading: &mut Reading) {
    let fail = |reading: &mut Reading| reading.unsupported.push(format!("option or mode: {name}"));
    let known = |i: usize| args.get(i).and_then(Option::as_deref);
    let mut i = 0;
    match name {
        "command" | "exec" | "env" | "timeout" | "nice" | "nohup" | "sudo" => {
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
                    ("command", "-p") | ("exec", "-c" | "-l")
                    | ("env", "-i" | "--ignore-environment")
                    | ("sudo", "-n" | "--non-interactive") => i += 1,
                    ("env", "-u" | "--unset" | "-C" | "--chdir")
                    | ("timeout", "-s" | "--signal" | "-k" | "--kill-after")
                    | ("nice", "-n" | "--adjustment")
                    | ("sudo", "-u" | "--user") | ("exec", "-a") => {
                        if known(i + 1).is_none() {
                            fail(reading);
                            return;
                        }
                        i += 2;
                    }
                    ("timeout", opt) if opt.starts_with("--signal=") || opt.starts_with("--kill-after=") => i += 1,
                    ("nice", opt) if opt.starts_with("--adjustment=") => i += 1,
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
            if name == "timeout" {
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
            while let Some(arg) = known(i) {
                if arg == "--" {
                    i += 1;
                    break;
                }
                if arg.starts_with('-') && !arg.starts_with("--") &&
                    arg[1..].chars().all(|c| "abcefhiklmnprstuvxBCDEHPT".contains(c))
                {
                    i += 1;
                    if arg.contains('c') {
                        if let Some(text) = known(i) {
                            parse_script(text, reading);
                        } else {
                            fail(reading);
                        }
                        return;
                    }
                } else if arg.starts_with('-') {
                    fail(reading);
                    return;
                } else {
                    break;
                }
            }
            if i < args.len() {
                if let Some(file) = known(i) {
                    reading.unseen.push((file.to_owned(), true));
                } else {
                    fail(reading);
                }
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
            if args.iter().all(Option::is_some) {
                let text = args.iter().filter_map(Option::as_deref).collect::<Vec<_>>().join(" ");
                parse_script(&text, reading);
            } else {
                fail(reading);
            }
        }
        // Remaining wrapper families and function removers need original
        // option tables and shell-specific command readers.
        "su" | "runas" | "unset" => fail(reading),
        _ => {}
    }
}

fn walk(node: &Value, reading: &mut Reading) {
    match node {
        Value::Array(items) => {
            for item in items {
                walk(item, reading);
            }
        }
        Value::Object(map) => {
            // Do not classify function names or bodies before porting the
            // upstream function-shadowing and removal semantics.
            if map.contains_key("Function") {
                reading.unsupported.push("function definitions".into());
                return;
            }
            if let Some(simple) = map.get("Simple") {
                if let Some(raw) = simple["word_or_name"]["value"].as_str() {
                    let name = read_word(raw, false, reading);
                    if name.dynamic {
                        reading.unseen.push((raw.into(), false));
                    } else {
                        let normalized = program_name(&name.literal);
                        // Shell brace/glob semantics need the original selected
                        // shell capability test: do not guess here.
                        if raw.contains(['{', '}', '*', '?', '[', ']']) {
                            reading.unsupported.push("command expansion".into());
                        } else {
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
                                        args.push((!word.dynamic && ignored.unsupported.is_empty()).then_some(word.literal));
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
    walk(ast, &mut reading);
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
