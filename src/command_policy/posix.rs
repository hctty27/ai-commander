//! Bounded, non-activating POSIX AST verdict experiment.
//! This module is imported by the isolated probe crate ONLY. It is not
//! a full command policy and must not be used to grant terminal access.
use brush_parser::{Parser, ParserOptions, ast, word};
use std::{collections::BTreeSet, io::Cursor};

const MAX_BYTES: usize = 512;
const MAX_RAW_NESTING_MARKERS: usize = 64;
const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    Allowed,
    Blocked(String),
    Failed,
    Unsupported,
}

struct Inspection<'a> {
    blocked: &'a [&'a str],
    first_blocked: Option<String>,
    failed: bool,
    unsupported: bool,
    budget: usize,
    possible_functions: BTreeSet<String>,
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
        if source.trim().is_empty()
            || source.len() > MAX_BYTES
            || !source.is_ascii()
            || source.as_bytes().contains(&0)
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
        if pipe.timed.is_some() || pipe.bang {
            self.unsupported = true;
        }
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
                if let Some(command) = &simple.word_or_name {
                    if let Some(literal) = self.word(command, depth + 1, true) {
                        self.literal_program(&literal);
                    }
                }
                if let Some(suffix) = &simple.suffix {
                    self.items(&suffix.0, depth + 1);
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
            // Extended test grammar, control flow and wrappers remain outside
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

    fn redirect(&mut self, redirect: &ast::IoRedirect, depth: usize) {
        if !self.charge(depth) {
            return;
        }
        match redirect {
            ast::IoRedirect::File(_, _, ast::IoFileRedirectTarget::Filename(word))
            | ast::IoRedirect::OutputAndError(word, _) => {
                self.word(word, depth + 1, false);
            }
            // Here-documents, descriptors and process substitution are
            // separate grammar segments, not silent data-only assumptions.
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
        let normalized = literal
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(name) = self
            .blocked
            .iter()
            .find(|name| name.to_ascii_lowercase() == normalized)
        {
            if self.first_blocked.is_none() {
                self.first_blocked = Some((*name).to_owned());
            }
            return;
        }
        // This is a coverage restriction for a parser experiment, NOT an
        // executable allowlist. Until wrapper/inline-shell and dynamic
        // command semantics are ported, only the proven non-wrapper
        // ordinary commands contribute positive verdicts.
        if !matches!(
            normalized.as_str(),
            "printf" | "echo" | "true" | "false" | ":"
        ) {
            self.unsupported = true;
        }
    }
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
    };
    inspection.program(source, 0);
    if let Some(blocked) = inspection.first_blocked {
        Verdict::Blocked(blocked)
    } else if inspection.failed {
        Verdict::Failed
    } else if inspection.unsupported {
        Verdict::Unsupported
    } else {
        Verdict::Allowed
    }
}
