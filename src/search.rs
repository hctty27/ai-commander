use crate::wire::{fail, ok};
pub use ai_commander_protocol::inventory::SEARCH_TOOLS;
use anyhow::{Context, Result, bail, ensure};
use cap_std::fs::{Dir, OpenOptions};
use globset::{GlobBuilder, GlobMatcher};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    ffi::OsString,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
const MAX_FILE: usize = 1024 * 1024;
const MAX_ROWS: usize = 25000;
const MAX_VISITED: usize = 200_000;
const MAX_MATCHES: usize = 10000;
const MAX_SESSION_AGE: Duration = Duration::from_secs(300);
pub(crate) const MAX_SESSIONS: usize = 32;
const MAX_RESULT_BYTES: usize = 4 * 1024 * 1024;
const MAX_PAGE_BYTES: usize = 128 * 1024;
#[derive(Default)]
struct State {
    rows: Vec<String>,
    matches: usize,
    bytes: usize,
    outcome: Option<&'static str>,
    error: Option<String>,
    ended: Option<Instant>,
    first_available: usize,
    delivered: usize,
    last_page: Option<(usize, usize, usize)>,
}
struct Session {
    pattern: String,
    kind: String,
    state: Mutex<State>,
    changed: Condvar,
    cancel: AtomicBool,
    started: Instant,
    last_read: Mutex<Instant>,
    time_ms: u64,
    max: usize,
    requested_max: u64,
    max_file_bytes: usize,
    streaming: bool,
    explicit_file_limit: bool,
}
pub struct Searches {
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    family_closed: AtomicBool,
    max_file_bytes: usize,
    explicit_file_limit: bool,
}
struct Rule {
    matcher: GlobMatcher,
    by_path: bool,
    exclude: bool,
    directory_exclusion: Option<(GlobMatcher, bool)>,
    positive_file_question: Option<(String, bool)>,
}
impl Rule {
    fn new(p: &str, insensitive: bool, exclude: bool) -> Result<Self> {
        ensure!(!p.is_empty() && p.len() <= 4096, "invalid file glob");
        let matcher = GlobBuilder::new(p.trim_start_matches('/'))
            .literal_separator(true)
            .case_insensitive(insensitive)
            .build()?
            .compile_matcher();
        Ok(Self {
            matcher,
            by_path: p.contains('/'),
            exclude,
            directory_exclusion: None,
            positive_file_question: None,
        })
    }
    fn ordinary_filter(p: &str, insensitive: bool, exclude: bool) -> Result<Self> {
        // Preserve the existing glob validation and file-selection matcher.
        // Only negative directory globs with a single trailing slash use
        // this matcher. Keep the independently verified literal names and
        // ordinary star components, with whole ** only before a final name.
        // A single question mark in the final ordinary name was separately
        // verified against frozen ripgrep; do not expand mixed syntax.
        let mut rule = Self::new(p, insensitive, exclude)?;
        if let Some(directory) = p.strip_suffix('/').filter(|_| exclude) {
            let components = directory.strip_prefix('/').unwrap_or(directory);
            let last = components.rsplit('/').next().unwrap_or("");
            // Only a whole final component with two ordinary literal alternatives.
            // A single negative directory glob can then use the existing
            // glob matcher, without changing file matching or traversal rules.
            // Mixed syntax, anchored slash, empty or nested alternatives
            // retain the historical path until separately verified.
            let ordinary_name = |name: &str| {
                !name.is_empty()
                    && !matches!(name, "." | "..")
                    && name
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || b"_.-".contains(&ch))
            };
            let final_brace = directory == components
                && last
                    .strip_prefix('{')
                    .and_then(|value| value.strip_suffix('}'))
                    .and_then(|value| value.split_once(','))
                    .is_some_and(|(first, second)| ordinary_name(first) && ordinary_name(second))
                && components
                    .rsplit_once('/')
                    .is_none_or(|(prefix, _)| prefix.split('/').all(ordinary_name));
            if final_brace
                || (last != "**"
                    && (!components.contains('?')
                        || (last != "?"
                            && last.contains('?')
                            && !last.contains('*')
                            && components.bytes().filter(|&ch| ch == b'?').count() == 1))
                    && components.split('/').all(|part| {
                        part == "**"
                            || (!part.is_empty()
                                && !matches!(part, "." | ".." | "*")
                                && part.bytes().filter(|&ch| ch == b'*').count() <= 1
                                && part
                                    .bytes()
                                    .all(|ch| ch.is_ascii_alphanumeric() || b"_.-*?".contains(&ch)))
                    }))
            {
                let matcher = Self::new(directory, insensitive, true)?;
                rule.directory_exclusion = Some((matcher.matcher, matcher.by_path));
            }
        }
        Ok(rule)
    }
    // Frozen file-mode positive filePattern is a postfilter using a JS
    // regexp without the Unicode flag. Its '?' counts UTF-16 code units,
    // unlike the byte-oriented ripgrep/globset glob used everywhere else.
    // Retain original glob validation, and restrict adaptation to an ordinary
    // ASCII final basename containing '?' with an optional literal prefix.
    fn configure_positive_file_question(&mut self, pattern: &str, insensitive: bool) {
        let ordinary_name = |name: &str| {
            !name.is_empty()
                && !matches!(name, "." | "..")
                && name
                    .bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || b"_.-".contains(&ch))
        };
        let (prefix, name) = pattern
            .rsplit_once('/')
            .map_or((None, pattern), |(prefix, name)| (Some(prefix), name));
        if !self.exclude
            && name.contains('?')
            && name
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || b"_.-?".contains(&ch))
            && prefix.is_none_or(|prefix| prefix.split('/').all(ordinary_name))
        {
            self.positive_file_question = Some((pattern.to_owned(), insensitive));
        }
    }
    fn matches_positive_file(&self, path: &Path) -> bool {
        let Some((pattern, insensitive)) = &self.positive_file_question else {
            return self.matches(path);
        };
        // ASCII, invalid UTF-8, and JS line terminators keep the prior path.
        // No directory traversal matcher, actual file read, or guard changes.
        let Some(text) = path.to_str() else {
            return self.matches(path);
        };
        if text.is_ascii() || text.contains(['\r', '\n', '\u{2028}', '\u{2029}']) {
            return self.matches(path);
        }
        let name_pattern = if let Some((prefix, name)) = pattern.rsplit_once('/') {
            let mut parts = path.parent().unwrap_or(Path::new("")).iter();
            if !prefix.split('/').all(|expected| {
                parts
                    .next()
                    .and_then(|part| part.to_str())
                    .is_some_and(|part| {
                        if *insensitive {
                            part.eq_ignore_ascii_case(expected)
                        } else {
                            part == expected
                        }
                    })
            }) || parts.next().is_some()
            {
                return false;
            }
            name
        } else {
            pattern.as_str()
        };
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return self.matches(path);
        };
        let mut units = name.encode_utf16();
        for byte in name_pattern.bytes() {
            let Some(unit) = units.next() else {
                return false;
            };
            let matched = if byte == b'?' {
                unit != u16::from(b'/')
            } else if let Ok(unit) = u8::try_from(unit) {
                unit.is_ascii()
                    && if *insensitive {
                        unit.eq_ignore_ascii_case(&byte)
                    } else {
                        unit == byte
                    }
            } else {
                false
            };
            if !matched {
                return false;
            }
        }
        units.next().is_none()
    }
    fn matches_directory(&self, path: &Path) -> bool {
        match &self.directory_exclusion {
            Some((matcher, by_path)) => {
                if *by_path {
                    matcher.is_match(path)
                } else {
                    path.file_name()
                        .is_some_and(|n| matcher.is_match(Path::new(n)))
                }
            }
            None => self.matches(path),
        }
    }
    fn matches(&self, path: &Path) -> bool {
        if self.by_path {
            self.matcher.is_match(path)
        } else {
            path.file_name()
                .is_some_and(|n| self.matcher.is_match(Path::new(n)))
        }
    }
}
struct Query {
    filename: Option<Rule>,
    regex: Option<Regex>,
    bytes_prefilter: Option<regex::bytes::Regex>,
    literal: bool,
    single_line_literal: bool,
    anchored_whole: Option<Regex>,
    filters: Vec<Rule>,
    office_filters: Vec<(Rule, bool)>,
    office_patterns: Vec<String>,
    insensitive: bool,
    hidden: bool,
    context: usize,
    exact: bool,
    early: bool,
}
fn integer(a: &Value, k: &str, default: u64, min: u64) -> Result<u64> {
    if a[k].is_null() {
        return Ok(default);
    }
    let n = a[k]
        .as_u64()
        .with_context(|| format!("{k} must be an integer"))?;
    ensure!(n >= min, "{k} below minimum");
    Ok(n)
}
fn boolean(a: &Value, k: &str, default: bool) -> Result<bool> {
    if a[k].is_null() {
        return Ok(default);
    }
    a[k].as_bool()
        .with_context(|| format!("{k} must be boolean"))
}
fn is_exact(p: &str, literal: bool) -> bool {
    p.rsplit_once('.')
        .is_some_and(|(_, ext)| !ext.is_empty() && ext.bytes().all(|b| b.is_ascii_alphanumeric()))
        && (literal || !p.contains(['*', '?', '[', ']', '{', '}']))
}
fn literal_glob(p: &str) -> String {
    // GlobBuilder understands escapes; a literal backslash is escaped too.
    let mut out = String::new();
    for c in p.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
            out.push('\\')
        }
        out.push(c)
    }
    out
}
// Whole-file multiline prefilter is sound for any pattern that does not use
// start/end-of-input anchors (\A, \z) or negate inline flags (e.g. (?-m)).
// False positives are safe because matching files still run the exact per-line
// regex and UTF-8/NUL validation.
fn safe_for_multiline_prefilter(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.contains(r"\A") || pattern.contains(r"\z") {
        return false;
    }
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'(' && bytes[i + 1] == b'?' {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j] != b':' && bytes[j] != b')' {
                if bytes[j] == b'-' {
                    return false;
                }
                j += 1;
            }
        }
        i += 1;
    }
    true
}
// Only nonempty whole-line literals with the exact optional CR suffix
// can use a second multiline matcher. The original per-line regex remains
// authoritative for dense scans/rendering. No other regex syntax participates.
fn anchored_literal_whole_regex(pattern: &str, insensitive: bool) -> Option<Regex> {
    let body = pattern.strip_prefix('^')?.strip_suffix('$')?;
    let body = body.strip_suffix(r"\r?").unwrap_or(body);
    if body.is_empty() || body.contains(['\r', '\n']) || regex::escape(body) != body {
        return None;
    }
    RegexBuilder::new(pattern)
        .case_insensitive(insensitive)
        .multi_line(true)
        .crlf(false)
        .size_limit(1 << 20)
        .build()
        .ok()
}
impl Query {
    fn parse(a: &Value, p: &str, kind: &str) -> Result<Self> {
        let literal = boolean(a, "literalSearch", false)?;
        let insensitive = boolean(a, "ignoreCase", true)?;
        let exact = kind == "files" && is_exact(p, literal);
        let filename = if kind == "files" {
            let name = if literal {
                literal_glob(p)
            } else {
                p.to_owned()
            };
            let glob = if exact || (!literal && p.contains(['*', '?', '[', ']', '{', '}'])) {
                name
            } else {
                format!("*{name}*")
            };
            Some(Rule::new(&glob, insensitive, false)?)
        } else {
            None
        };
        let regex = if kind == "content" {
            Some(
                RegexBuilder::new(&if literal {
                    regex::escape(p)
                } else {
                    p.to_owned()
                })
                .case_insensitive(insensitive)
                .size_limit(1 << 20)
                .build()?,
            )
        } else {
            None
        };
        let mut filters = vec![];
        let mut office_filters = vec![];
        let mut office_patterns = vec![];
        if !a["filePattern"].is_null() {
            let f = a["filePattern"]
                .as_str()
                .context("filePattern must be string")?;
            ensure!(f.len() <= 4096, "filePattern too long");
            for g in f.split('|').map(str::trim).filter(|s| !s.is_empty()) {
                ensure!(filters.len() < 64, "too many file globs");
                let (exclude, glob) = g.strip_prefix('!').map_or((false, g), |g| (true, g));
                let mut filter =
                    Rule::ordinary_filter(glob, kind == "files" && insensitive, exclude)?;
                if kind == "files" && !exclude {
                    filter.configure_positive_file_question(glob, insensitive);
                }
                filters.push(filter);
                if kind == "content" {
                    let dir_only = glob.ends_with('/');
                    let office_glob = glob.trim_end_matches('/');
                    if !office_glob.is_empty() {
                        office_filters.push((Rule::new(office_glob, true, exclude)?, dir_only));
                        if !exclude {
                            office_patterns.push(glob.to_lowercase())
                        }
                    }
                }
            }
        }
        let context = integer(a, "contextLines", 5, 0)?;
        ensure!(
            context <= 100,
            "contextLines exceeds bounded search limit of 100"
        );
        // A regex with no metacharacters has exactly the same semantics as
        // an escaped literal. Keep every other regex on the per-line path.
        let plain_literal = literal || regex::escape(p) == p;
        let bytes_prefilter = if kind == "content" && !p.is_empty() {
            if plain_literal {
                regex::bytes::RegexBuilder::new(&regex::escape(p))
                    .case_insensitive(insensitive)
                    .size_limit(1 << 20)
                    .build()
                    .ok()
            } else if safe_for_multiline_prefilter(p) {
                regex::bytes::RegexBuilder::new(p)
                    .case_insensitive(insensitive)
                    .multi_line(true)
                    .crlf(false)
                    .size_limit(1 << 20)
                    .build()
                    .ok()
            } else {
                None
            }
        } else {
            None
        };
        Ok(Self {
            filename,
            regex,
            bytes_prefilter,
            literal: plain_literal,
            single_line_literal: plain_literal && !p.is_empty() && !p.contains(['\r', '\n']),
            anchored_whole: if kind == "content" && !literal {
                anchored_literal_whole_regex(p, insensitive)
            } else {
                None
            },
            filters,
            office_filters,
            office_patterns,
            insensitive,
            hidden: boolean(a, "includeHidden", false)?,
            context: context as usize,
            exact,
            early: boolean(a, "earlyTermination", true)?,
        })
    }
    fn raw_bytes_have_no_match(&self, bytes: &[u8]) -> bool {
        // UTF-16 BOM files must be decoded before matching and must still
        // surface bounded-decode errors if oversized.
        if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
            return false;
        }
        let Some(prefilter) = &self.bytes_prefilter else {
            return false;
        };
        let raw = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
        !prefilter.is_match(raw)
    }
    fn literal_file_has_no_match(&self, text: &str) -> bool {
        // The escaped literal has no anchors or line-sensitive operators.
        // Every existing per-line match is also a match in the full string,
        // including Unicode case folding. A whole-file positive is only a
        // possibility, never an emitted result (it can span line boundaries).
        let regex = if self.literal {
            self.regex.as_ref()
        } else {
            self.anchored_whole.as_ref()
        };
        regex.is_some_and(|r| !r.is_match(text))
    }
    fn whole_line_regex(&self) -> Option<&Regex> {
        if self.single_line_literal {
            self.regex.as_ref()
        } else {
            self.anchored_whole.as_ref()
        }
    }
    fn office_target(&self, root: &Path, extensions: &[&str]) -> bool {
        if self.filename.is_some() {
            return false;
        }
        let root = root.to_string_lossy().to_lowercase();
        extensions.iter().any(|ext| {
            root.ends_with(ext)
                || self
                    .office_patterns
                    .iter()
                    .any(|p| p.ends_with(ext) || p.contains(&format!("*{ext}")))
        })
    }
    fn office_select(&self, relative: &Path) -> bool {
        let has_positive = self.office_filters.iter().any(|(r, _)| !r.exclude);
        if has_positive
            && !self
                .office_filters
                .iter()
                .any(|(r, dir_only)| !r.exclude && !*dir_only && r.matches(relative))
        {
            return false;
        }
        // Any matching exclusion on the file or an ancestor directory applies,
        // even if a later positive alternative matches. This is upstream's
        // Office-specific filtering, which is not rg's normal last-glob rule.
        !self
            .office_filters
            .iter()
            .filter(|(r, _)| r.exclude)
            .any(|(r, dir_only)| {
                relative.ancestors().enumerate().any(|(i, p)| {
                    !p.as_os_str().is_empty() && (i > 0 || !*dir_only) && r.matches(p)
                })
            })
    }
    // Explicit positive rg globs override ignore and hidden decisions, while
    // negative globs are evaluated in original order, last matching rule wins.
    fn select(&self, path: &Path, ignored: bool, hidden: bool) -> bool {
        if let Some(main) = &self.filename {
            if !main.matches(path) {
                return false;
            }
            if self.filters.iter().any(|r| r.exclude && r.matches(path)) {
                return false;
            }
            let includes = self
                .filters
                .iter()
                .filter(|r| !r.exclude)
                .collect::<Vec<_>>();
            return includes.is_empty() || includes.iter().any(|r| r.matches_positive_file(path));
        }
        let mut decision = None;
        let mut positive = false;
        for r in &self.filters {
            positive |= !r.exclude;
            if r.matches(path) {
                decision = Some(!r.exclude)
            }
        }
        decision.unwrap_or(!positive && !ignored && !hidden)
    }
    fn prune_dir(&self, path: &Path) -> bool {
        if self.filename.is_some() {
            return self
                .filters
                .iter()
                .any(|r| r.exclude && r.matches_directory(path));
        }
        self.filters
            .iter()
            .rev()
            .find(|r| r.matches_directory(path))
            .is_some_and(|r| r.exclude)
    }
    fn overrides_dir(&self, path: &Path) -> bool {
        if let Some(main) = &self.filename {
            return main.matches(path);
        }
        self.filters
            .iter()
            .rev()
            .find(|r| r.matches_directory(path))
            .is_some_and(|r| !r.exclude)
    }
    fn explicit_file(&self, path: &Path) -> bool {
        // ripgrep always searches an explicitly provided file. The original
        // filename handler still applies its post-filter positive alternatives.
        self.filename.is_none()
            || !self.filters.iter().any(|r| !r.exclude)
            || self
                .filters
                .iter()
                .any(|r| !r.exclude && r.matches_positive_file(path))
    }
}
// Existing bounded scan has one I/O source. OS-user workers own the
// validated context and root guard across the asynchronous session;
// individual operands get a separate native guard through metadata and
// byte I/O. A legacy source preserves its exact old capability semantics.
enum SearchStart<'a> {
    Legacy {
        dir: &'a Dir,
        base: &'a Path,
        root: Option<PathBuf>,
    },
    #[cfg(any(target_os = "linux", windows))]
    Held {
        context: Arc<crate::os_user_path::OsUserPathContext>,
        resolved: Option<crate::os_user_path::ResolvedOsUserPath>,
    },
}
enum WorkerScope {
    Legacy {
        dir: Dir,
        base: PathBuf,
        root: PathBuf,
    },
    #[cfg(any(target_os = "linux", windows))]
    Held {
        context: Arc<crate::os_user_path::OsUserPathContext>,
        resolved: crate::os_user_path::ResolvedOsUserPath,
        base: PathBuf,
        root: PathBuf,
    },
}
impl SearchStart<'_> {
    fn ensure_root(&self) -> Result<()> {
        match self {
            Self::Legacy { root, .. } => ensure!(root.is_some(), "missing authorized search path"),
            #[cfg(any(target_os = "linux", windows))]
            Self::Held { resolved, .. } => ensure!(resolved.is_some(), "missing held search path"),
        }
        Ok(())
    }
    fn prepare(self) -> Result<WorkerScope> {
        match self {
            Self::Legacy { dir, base, root } => {
                let root = root.context("missing authorized search path")?;
                let meta = dir
                    .symlink_metadata(&root)
                    .context("search root missing or inaccessible")?;
                ensure!(
                    meta.is_dir() || meta.is_file(),
                    "search root must be regular file or directory"
                );
                let canonical = dir.canonicalize(&root)?;
                let dc = dir.try_clone()?;
                Ok(WorkerScope::Legacy {
                    dir: dc,
                    base: base.to_owned(),
                    root: canonical,
                })
            }
            #[cfg(any(target_os = "linux", windows))]
            Self::Held { context, resolved } => {
                let resolved = resolved.context("missing held search path")?;
                context.revalidate(&resolved)?;
                let meta = resolved.parent.symlink_metadata(&resolved.relative)?;
                ensure!(
                    meta.is_dir() || meta.is_file(),
                    "search root must be regular file or directory"
                );
                let (base, root) =
                    match (resolved.requested.parent(), resolved.requested.file_name()) {
                        (Some(parent), Some(leaf)) => (parent.to_owned(), PathBuf::from(leaf)),
                        _ => (resolved.requested.clone(), PathBuf::from(".")),
                    };
                Ok(WorkerScope::Held {
                    context,
                    resolved,
                    base,
                    root,
                })
            }
        }
    }
}
impl WorkerScope {
    fn scan(&self, session: &Session, query: &Query) -> Result<(&'static str, Option<String>)> {
        match self {
            Self::Legacy { dir, base, root } => scan(dir, base, root, session, query),
            #[cfg(any(target_os = "linux", windows))]
            Self::Held {
                context,
                resolved,
                base,
                root,
            } => {
                let io = SearchIo {
                    dir: &resolved.parent,
                    base,
                    held: Some(HeldSearchIo {
                        context,
                        resolved,
                        root,
                    }),
                };
                scan_io(&io, root, session, query)
            }
        }
    }
}
struct SearchIo<'a> {
    dir: &'a Dir,
    base: &'a Path,
    #[cfg(any(target_os = "linux", windows))]
    held: Option<HeldSearchIo<'a>>,
}
#[cfg(any(target_os = "linux", windows))]
struct HeldSearchIo<'a> {
    context: &'a crate::os_user_path::OsUserPathContext,
    resolved: &'a crate::os_user_path::ResolvedOsUserPath,
    root: &'a Path,
}
#[cfg(any(target_os = "linux", windows))]
enum HeldSearchOperand<'a> {
    Root(&'a crate::os_user_path::ResolvedOsUserPath),
    Child(crate::os_user_path::ResolvedOsUserPath),
}
#[cfg(any(target_os = "linux", windows))]
impl HeldSearchOperand<'_> {
    fn resolved(&self) -> &crate::os_user_path::ResolvedOsUserPath {
        match self {
            Self::Root(root) => root,
            Self::Child(child) => child,
        }
    }
}
struct SearchOperand<'a> {
    dir: &'a Dir,
    path: &'a Path,
    #[cfg(any(target_os = "linux", windows))]
    held: Option<(
        &'a crate::os_user_path::OsUserPathContext,
        HeldSearchOperand<'a>,
    )>,
}
impl<'a> SearchIo<'a> {
    fn legacy(dir: &'a Dir, base: &'a Path) -> Self {
        Self {
            dir,
            base,
            #[cfg(any(target_os = "linux", windows))]
            held: None,
        }
    }
    fn is_held(&self) -> bool {
        #[cfg(any(target_os = "linux", windows))]
        {
            self.held.is_some()
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            false
        }
    }
    fn verify_held_root(&self) -> Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(held) = &self.held {
            held.context
                .revalidate(held.resolved)
                .map_err(|_| anyhow::anyhow!("held search root changed or protected"))?;
        }
        Ok(())
    }
    fn operand<'b>(&'b self, path: &'b Path) -> Result<SearchOperand<'b>> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(held) = &self.held {
            // Do not let an asynchronous traversal continue under an
            // exchanged root or stale identity. No ambient root authority.
            held.context
                .revalidate(held.resolved)
                .map_err(|_| anyhow::anyhow!("held search root changed or protected"))?;
            let selected = if path == held.root {
                HeldSearchOperand::Root(held.resolved)
            } else {
                let resolved = held
                    .context
                    .resolve(
                        &self.base.join(path),
                        crate::os_user_path::OsUserPathIntent::TraversalEntry,
                    )
                    .map_err(|_| anyhow::anyhow!("search operand inaccessible or protected"))?;
                HeldSearchOperand::Child(resolved)
            };
            let result = SearchOperand {
                dir: self.dir,
                path,
                held: Some((held.context, selected)),
            };
            result.verify()?;
            return Ok(result);
        }
        Ok(SearchOperand {
            dir: self.dir,
            path,
            #[cfg(any(target_os = "linux", windows))]
            held: None,
        })
    }
}
impl SearchOperand<'_> {
    fn io(&self) -> (&Dir, &Path) {
        #[cfg(any(target_os = "linux", windows))]
        if let Some((_, guard)) = &self.held {
            let resolved = guard.resolved();
            return (&resolved.parent, &resolved.relative);
        }
        (self.dir, self.path)
    }
    fn verify(&self) -> Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some((context, guard)) = &self.held {
            context
                .revalidate(guard.resolved())
                .map_err(|_| anyhow::anyhow!("search operand identity changed or protected"))?;
        }
        Ok(())
    }
    fn metadata(&self) -> Result<cap_std::fs::Metadata> {
        self.verify()?;
        let (dir, path) = self.io();
        let metadata = dir.symlink_metadata(path)?;
        self.verify()?;
        Ok(metadata)
    }
    fn is_reparse(&self, metadata: &cap_std::fs::Metadata) -> Result<bool> {
        #[cfg(windows)]
        if let Some((context, guard)) = &self.held {
            return context.is_reparse_entry(guard.resolved());
        }
        Ok(metadata.is_symlink())
    }
    fn open_fast_dir(&self) -> Result<Option<Arc<Dir>>> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some((context, guard)) = &self.held {
            let resolved = guard.resolved();
            if !context.is_disjoint_from_protected(&resolved.effective) {
                return Ok(None);
            }
            self.verify()?;
            let opened = resolved.parent.open_dir(&resolved.relative)?;
            self.verify()?;
            return Ok(Some(Arc::new(opened)));
        }
        Ok(Some(Arc::new(self.dir.open_dir(self.path)?)))
    }
    fn read_dir(&self) -> Result<cap_std::fs::ReadDir> {
        self.verify()?;
        let (dir, path) = self.io();
        Ok(dir.read_dir(path)?)
    }
    fn bounded_file(&self, max: usize) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        self.bounded_file_into(max, &mut buf)?;
        Ok(buf)
    }
    fn bounded_file_into(&self, max: usize, buf: &mut Vec<u8>) -> Result<()> {
        self.verify()?;
        let (dir, path) = self.io();
        bounded_file_into(dir, path, max, buf)?;
        self.verify()?;
        Ok(())
    }
}

impl Searches {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            family_closed: AtomicBool::new(false),
            max_file_bytes: MAX_FILE,
            explicit_file_limit: false,
        }
    }
    pub(crate) fn with_max_file_bytes(mut self, bytes: usize) -> Self {
        self.max_file_bytes = bytes.max(MAX_FILE);
        self.explicit_file_limit = true;
        self
    }
    /// Bound both running searches and retained results without blocking new
    /// sequential work during the normal retention window. Only a worker that
    /// has published its final outcome is eligible for eviction; cancellation
    /// requested but not yet confirmed is still active. Keep recently read
    /// completed results as long as capacity allows.
    fn admit(&self, id: String, session: Arc<Session>) -> Result<()> {
        let mut sessions = self.sessions.lock().unwrap();
        ensure!(
            !self.family_closed.load(Ordering::Acquire),
            "runtime family admission closed"
        );
        ensure!(!sessions.contains_key(&id), "duplicate search session ID");
        if sessions.len() >= MAX_SESSIONS {
            let oldest = sessions
                .iter()
                .filter_map(|(candidate, existing)| {
                    let state = existing.state.lock().unwrap();
                    if state.outcome.is_none() {
                        return None;
                    }
                    let last_read = *existing.last_read.lock().unwrap();
                    Some((last_read, candidate.clone()))
                })
                .min();
            let (_, expired) = oldest.context("search session limit reached")?;
            sessions.remove(&expired);
        }
        sessions.insert(id, session);
        Ok(())
    }
    pub(crate) fn busy_for_update(&self) -> bool {
        match self.sessions.try_lock() {
            Ok(sessions) => sessions.values().any(|s| match s.state.try_lock() {
                Ok(state) => state.outcome.is_none(),
                Err(_) => true,
            }),
            Err(_) => true,
        }
    }
    /// Cancel every worker from the disconnected generation and wait for
    /// bounded completion; no stale search IDs can cross a reconnect.
    pub(crate) fn close_family_admission(&self) {
        self.family_closed.store(true, Ordering::Release);
        // Send cancellation to every already-admitted worker immediately;
        // confirmed bounded joins are performed in disconnect_family.
        if let Ok(sessions) = self.sessions.try_lock() {
            for s in sessions.values() {
                s.cancel.store(true, Ordering::Release);
                s.changed.notify_all();
            }
        }
    }
    pub(crate) fn disconnect_family(&self) -> Result<()> {
        self.close_family_admission();
        self.disconnect()
    }
    pub(crate) fn active_count(&self) -> usize {
        match self.sessions.try_lock() {
            Ok(sessions) => sessions
                .values()
                .filter(|s| match s.state.try_lock() {
                    Ok(state) => state.outcome.is_none(),
                    Err(_) => true,
                })
                .count(),
            Err(_) => MAX_SESSIONS,
        }
    }
    pub fn disconnect(&self) -> Result<()> {
        let sessions = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for s in &sessions {
            s.cancel.store(true, Ordering::Release);
            s.changed.notify_all();
        }
        let until = Instant::now() + Duration::from_secs(4);
        for s in &sessions {
            let state = s.state.lock().unwrap();
            let remaining = until.saturating_duration_since(Instant::now());
            let (state, _) = s
                .changed
                .wait_timeout_while(state, remaining, |v| v.outcome.is_none())
                .unwrap();
            ensure!(
                state.outcome.is_some(),
                "search worker termination unconfirmed; reconnect refused"
            );
        }
        self.sessions.lock().unwrap().clear();
        Ok(())
    }
    pub fn invoke(
        &self,
        name: &str,
        a: &Value,
        dir: &Dir,
        base: &Path,
        root: Option<PathBuf>,
    ) -> Value {
        self.handle(name, a, SearchStart::Legacy { dir, base, root })
            .unwrap_or_else(|e| fail(format!("{e:#}")))
    }
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn invoke_held(
        &self,
        name: &str,
        a: &Value,
        context: Arc<crate::os_user_path::OsUserPathContext>,
        resolved: Option<crate::os_user_path::ResolvedOsUserPath>,
    ) -> Value {
        self.handle(name, a, SearchStart::Held { context, resolved })
            .unwrap_or_else(|e| fail(format!("{e:#}")))
    }
    fn handle(&self, name: &str, a: &Value, start: SearchStart<'_>) -> Result<Value> {
        ensure!(
            !self.family_closed.load(Ordering::Acquire),
            "runtime family admission closed"
        );
        self.sessions.lock().unwrap().retain(|_, s| {
            s.state.lock().unwrap().outcome.is_none()
                || s.last_read.lock().unwrap().elapsed() < MAX_SESSION_AGE
        });
        match name {
            "start_search" => {
                start.ensure_root()?;
                let p = a["pattern"].as_str().context("missing search pattern")?;
                ensure!(p.len() <= 4096, "invalid pattern");
                let kind = if a["searchType"].is_null() {
                    "files"
                } else {
                    a["searchType"]
                        .as_str()
                        .context("searchType must be string")?
                };
                ensure!(matches!(kind, "files" | "content"), "invalid searchType");
                let query = Query::parse(a, p, kind)?;
                let scope = start.prepare()?;
                let requested_max = integer(a, "maxResults", 0, 0)?;
                let streaming = boolean(a, "streaming", false)?;
                let max = if streaming {
                    if requested_max == 0 {
                        usize::MAX
                    } else {
                        usize::try_from(requested_max)
                            .context("maxResults exceeds platform range")?
                    }
                } else if requested_max == 0 {
                    MAX_MATCHES
                } else {
                    requested_max.min(MAX_MATCHES as u64) as usize
                };
                // Keep a finite internal resource limit even when caller requests unlimited.
                let default_ms = if query.exact { 1500 } else { 30000 };
                let requested_time =
                    integer(a, "timeout_ms", if streaming { 0 } else { default_ms }, 0)?;
                let time_ms = if streaming {
                    requested_time
                } else if requested_time == 0 {
                    30000
                } else {
                    requested_time.min(30000)
                };
                let now = Instant::now();
                let s = Arc::new(Session {
                    pattern: p.into(),
                    kind: kind.into(),
                    state: Mutex::new(State::default()),
                    changed: Condvar::new(),
                    cancel: AtomicBool::new(false),
                    started: now,
                    last_read: Mutex::new(now),
                    time_ms,
                    max,
                    requested_max,
                    max_file_bytes: self.max_file_bytes,
                    streaming,
                    explicit_file_limit: self.explicit_file_limit,
                });
                let id = format!("search_{}", uuid::Uuid::new_v4());
                self.admit(id.clone(), s.clone())?;
                let worker = s.clone();
                std::thread::spawn(move || {
                    let result = scope.scan(&worker, &query);
                    let mut state = worker.state.lock().unwrap();
                    let (outcome, error) = match result {
                        Ok((o, e)) => (o, e),
                        Err(e) => ("failed", Some(e.to_string())),
                    };
                    state.outcome = Some(outcome);
                    state.error = error;
                    state.ended = Some(Instant::now());
                    worker.changed.notify_all();
                });
                let state = s.state.lock().unwrap();
                let (state, _) = s
                    .changed
                    .wait_timeout_while(state, Duration::from_millis(40), |v| {
                        v.rows.is_empty() && v.outcome.is_none()
                    })
                    .unwrap();
                if s.streaming {
                    return Ok(stream_answer(&id, &s, &state, 0, 0));
                }
                Ok(answer(
                    &id,
                    &s,
                    &state,
                    None,
                    a["path"].as_str().unwrap_or("."),
                ))
            }
            "list_searches" => {
                let sessions = self.sessions.lock().unwrap();
                if sessions.is_empty() {
                    return Ok(ok("No active searches."));
                }
                let mut out = format!("Active Searches ({}):\n\n", sessions.len());
                for (id, s) in sessions.iter() {
                    let v = s.state.lock().unwrap();
                    let status = match v.outcome {
                        None => "🔄 RUNNING",
                        Some("failed") => "❌ ERROR",
                        _ => "✅ COMPLETED",
                    };
                    out += &format!(
                        "Session: {id}\n  Type: {}\n  Pattern: \"{}\"\n  Status: {status}\n  Runtime: {}s\n  Results: {}\n\n",
                        s.kind,
                        s.pattern,
                        runtime(&s, &v).as_secs(),
                        v.first_available + v.rows.len()
                    );
                }
                Ok(ok(out))
            }
            "stop_search" => {
                let id = a["sessionId"].as_str().context("missing sessionId")?;
                let s = self.sessions.lock().unwrap().get(id).cloned();
                if let Some(s) = s {
                    if s.state.lock().unwrap().outcome.is_none() {
                        s.cancel.store(true, Ordering::Release);
                        s.changed.notify_all();
                    }
                    return Ok(ok(format!("Search session {id} terminated successfully.")));
                }
                Ok(ok(format!(
                    "Search session {id} not found or already completed."
                )))
            }
            "get_more_search_results" => {
                let id = a["sessionId"].as_str().context("missing sessionId")?;
                let s =
                    self.sessions.lock().unwrap().get(id).cloned().context(
                        "search session not found (expired or evicted; start a new search)",
                    )?;
                let off = match a.get("offset") {
                    None => 0,
                    Some(value) => value.as_i64().context("offset must be integer")?,
                };
                ensure!(
                    !a.get("length").is_some_and(Value::is_null),
                    "length must be an integer"
                );
                let len = integer(a, "length", 100, 1)?.min(MAX_ROWS as u64) as usize;
                if s.streaming {
                    ensure!(off >= 0, "streaming search requires a nonnegative offset");
                    let off = usize::try_from(off).context("offset exceeds platform range")?;
                    let ack = a
                        .get("ackOffset")
                        .map(|v| {
                            v.as_u64()
                                .and_then(|n| usize::try_from(n).ok())
                                .context("ackOffset must be a nonnegative platform-range integer")
                        })
                        .transpose()?;
                    let mut state = s.state.lock().unwrap();
                    let first = state.first_available;
                    if let Some(ack) = ack {
                        ensure!(
                            ack >= first && ack <= state.delivered && ack <= off,
                            "ackOffset must acknowledge only contiguous delivered rows before the requested offset"
                        );
                    }
                    ensure!(
                        off >= first,
                        "search offset already acknowledged; use firstAvailableOffset"
                    );
                    *s.last_read.lock().unwrap() = Instant::now();
                    if let Some(ack) = ack {
                        let drained = ack - first;
                        let bytes = state.rows[..drained].iter().map(String::len).sum::<usize>();
                        state.rows.drain(..drained);
                        state.bytes -= bytes;
                        state.first_available = ack;
                        if state.last_page.is_some_and(|(offset, _, _)| ack > offset) {
                            state.last_page = None;
                        }
                        s.changed.notify_all();
                    }
                    // Retry the last nonempty page before acknowledgement
                    // with the same rows, even if more became available.
                    let replay = state
                        .last_page
                        .filter(|(start, size, _)| *start == off && *size == len);
                    let limit = replay.map_or(len, |(_, _, count)| count);
                    let result = stream_answer(id, &s, &state, off, limit);
                    if let Some(count) = result["structuredContent"]["returnedCount"]
                        .as_u64()
                        .filter(|n| *n > 0)
                    {
                        state.last_page = Some((off, len, count as usize));
                    }
                    if off <= state.delivered {
                        if let Some(end) = result["structuredContent"]["nextOffset"].as_u64() {
                            state.delivered = state.delivered.max(end as usize);
                        }
                    }
                    return Ok(result);
                }
                ensure!(
                    a.get("ackOffset").is_none(),
                    "ackOffset requires streaming search"
                );
                *s.last_read.lock().unwrap() = Instant::now();
                let state = s.state.lock().unwrap();
                Ok(answer(id, &s, &state, Some((off, len)), ""))
            }
            _ => bail!("unknown search tool"),
        }
    }
}
impl Drop for Searches {
    fn drop(&mut self) {
        if let Ok(m) = self.sessions.get_mut() {
            for s in m.values() {
                s.cancel.store(true, Ordering::Release);
                s.changed.notify_all();
            }
        }
    }
}
fn runtime(s: &Session, v: &State) -> Duration {
    v.ended
        .unwrap_or_else(Instant::now)
        .saturating_duration_since(s.started)
}
fn answer(id: &str, s: &Session, v: &State, page: Option<(i64, usize)>, path: &str) -> Value {
    let outcome = v.outcome.unwrap_or("running");
    let complete = v.outcome.is_some();
    if outcome == "failed" {
        return json!({"content":[{"type":"text","text":format!("Search session {id} encountered an error: {}",v.error.as_deref().unwrap_or("search failed"))}],"isError":true,"structuredContent":{"sessionId":id,"isComplete":true,"outcome":"failed"}});
    }
    let total = format!(
        "{} match{}{}",
        v.matches,
        if v.matches == 1 { "" } else { "es" },
        if v.rows.len() > v.matches {
            format!(" ({} rows with context)", v.rows.len())
        } else {
            String::new()
        }
    );
    let ended = match outcome {
        "completed" => "✅ Search completed.".into(),
        "timed_out" => format!(
            "⏱️ Stopped after {} ms: results may be incomplete.",
            s.time_ms
        ),
        "stopped" => "⏹️ Stopped on request: results may be incomplete.".into(),
        "max_results" => format!(
            "Stopped at maxResults ({}): there may be more.",
            s.requested_max
        ),
        "partial" => format!(
            "⚠️ Completed, but some files couldn't be searched: {}.",
            v.error
                .as_deref()
                .unwrap_or("bounded resource or permission limit")
        ),
        _ => "🔄 Search in progress. Use get_more_search_results to get more results.".into(),
    };
    if let Some((off, len)) = page {
        let mut start = if off < 0 {
            v.rows
                .len()
                .saturating_sub(off.unsigned_abs().min(usize::MAX as u64) as usize)
        } else {
            (off as usize).min(v.rows.len())
        };
        let mut end = if off < 0 {
            v.rows.len()
        } else {
            (start + len).min(v.rows.len())
        };
        let (requested_start, requested_end) = (start, end);
        let mut bytes = 0;
        if off < 0 {
            start = end;
            for i in (requested_start..end).rev() {
                let n = v.rows[i].len() + 1;
                if bytes + n > MAX_PAGE_BYTES {
                    break;
                }
                bytes += n;
                start = i;
            }
        } else {
            end = start;
            for i in start..requested_end {
                let n = v.rows[i].len() + 1;
                if bytes + n > MAX_PAGE_BYTES {
                    break;
                }
                bytes += n;
                end = i + 1;
            }
        }
        let count = end - start;
        let more = off >= 0 && (end < v.rows.len() || !complete);
        let mut text = format!(
            "Search session: {id}\nStatus: {}\nRuntime: {}s\nTotal results: {total}\n",
            if complete { "COMPLETED" } else { "IN PROGRESS" },
            runtime(s, v).as_secs()
        );
        if count > 0 {
            text += &if off < 0 {
                format!("Showing last {count} results\n\n")
            } else {
                format!("Showing results {off}-{}\n\n", off + count as i64 - 1)
            };
            text += "Results:\n";
            text += &v.rows[start..end].join("\n");
            text.push('\n');
            if off >= 0 && end < v.rows.len() {
                text += &format!(
                    "\n📖 More results available. Use get_more_search_results with offset: {end}"
                )
            } else if !complete {
                text += "\nStill running: more may come."
            }
        } else {
            text += &if !complete {
                format!(
                    "\nStill running: {} results so far, none at offset {off} yet.",
                    v.rows.len()
                )
            } else if v.rows.is_empty() {
                "\nNo matches found.".into()
            } else {
                format!("\nNo results at offset {off} ({} in total).", v.rows.len())
            }
        }
        if off < 0 && start > requested_start {
            text += "\nTail narrowed to the last rows fitting the response-size limit; use a positive offset to page earlier rows."
        }
        if complete {
            text += &format!("\n{ended}")
        }
        json!({"content":[{"type":"text","text":text}],"structuredContent":{"sessionId":id,"isComplete":complete,"outcome":outcome,"totalResults":v.rows.len(),"totalMatches":v.matches,"returnedCount":count,"hasMoreResults":more}})
    } else {
        let mut text = format!(
            "Started {} search session: {id}\nPattern: \"{}\"\nPath: {path}\nStatus: {}\nRuntime: {}ms\nTotal results: {total}\n\n",
            if s.kind == "files" { "file" } else { "content" },
            s.pattern,
            if complete { "COMPLETED" } else { "RUNNING" },
            runtime(s, v).as_millis()
        );
        if !v.rows.is_empty() {
            text += "Initial results:\n";
            text += &v.rows[..v.rows.len().min(10)].join("\n");
            if v.rows.len() > 10 {
                text += &format!("\n... and {} more results", v.rows.len() - 10)
            }
        }
        text += &format!("\n{ended}");
        json!({"content":[{"type":"text","text":text}],"structuredContent":{"sessionId":id,"isComplete":complete,"outcome":outcome,"totalResults":v.matches}})
    }
}

fn stream_answer(id: &str, s: &Session, v: &State, offset: usize, length: usize) -> Value {
    let complete = v.outcome.is_some();
    let outcome = v.outcome.unwrap_or("running");
    let total = v.first_available + v.rows.len();
    let relative = offset.saturating_sub(v.first_available).min(v.rows.len());
    let mut bytes = 0usize;
    let mut count = 0usize;
    for row in v.rows[relative..].iter().take(length) {
        if bytes + row.len() + 1 > MAX_PAGE_BYTES {
            break;
        }
        bytes += row.len() + 1;
        count += 1;
    }
    let next = offset.saturating_add(count);
    let mut text = format!(
        "Search session: {id}\nStatus: {}\nRuntime: {}s\nTotal results: {} ({} matches)\n",
        if complete { "COMPLETED" } else { "IN PROGRESS" },
        runtime(s, v).as_secs(),
        total,
        v.matches
    );
    if count > 0 {
        text += &format!("Showing results {offset}-{}\n\nResults:\n", next - 1);
        text += &v.rows[relative..relative + count].join("\n");
    }
    if !complete || next < total {
        text += &format!(
            "\nContinue with offset: {next}; acknowledge consumed rows with ackOffset: {next}."
        );
    }
    if let Some(error) = &v.error {
        text += &format!("\n{outcome}: {error}");
    } else if complete {
        text += &format!("\nSearch {outcome}.");
    }
    json!({
        "content":[{"type":"text","text":text}],
        "isError":outcome == "failed",
        "structuredContent":{
            "sessionId":id, "isComplete":complete, "outcome":outcome,
            "streaming":true, "firstAvailableOffset":v.first_available,
            "nextOffset":next, "totalResults":total, "totalMatches":v.matches,
            "returnedCount":count, "hasMoreResults":next < total || !complete
        }
    })
}

// The queue owns at most the same bounded result-buffer resources as a
// legacy search, but its cumulative result count is not limited by them.
// A producer sleeps when the consumer has not acknowledged a page; no
// row is deleted or skipped merely because a page has been read.
fn stream_push(
    s: &Session,
    row: String,
    is_match: bool,
    verify: impl FnOnce() -> Result<()>,
) -> Result<FileScanOutcome> {
    if row.len() + 1 > MAX_PAGE_BYTES {
        return Ok(FileScanOutcome::Stop(
            "partial",
            Some("one result exceeds page byte limit".into()),
        ));
    }
    let mut state = s.state.lock().unwrap();
    loop {
        if let Some(outcome) = stop(s) {
            return Ok(FileScanOutcome::Stop(outcome, None));
        }
        if is_match && state.matches >= s.max {
            let (o, e) = max_outcome(s);
            return Ok(FileScanOutcome::Stop(o, e));
        }
        if state.rows.len() < MAX_ROWS && state.bytes + row.len() <= MAX_RESULT_BYTES {
            break;
        }
        state = s
            .changed
            .wait_timeout(state, Duration::from_millis(100))
            .unwrap()
            .0;
    }
    // Revalidate after backpressure before publishing this row. A path
    // may not retain authority merely because a producer was blocked.
    verify()?;
    state
        .first_available
        .checked_add(state.rows.len())
        .and_then(|n| n.checked_add(1))
        .context("search result offset exceeds platform range")?;
    state.bytes += row.len();
    state.rows.push(row);
    state.matches += usize::from(is_match);
    s.changed.notify_all();
    Ok(FileScanOutcome::Continue)
}

#[derive(Clone, Copy)]
enum StreamEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

enum StreamLine {
    Eof,
    Binary,
    Text(String),
}

// Separate from the aggregate file size: a single regex input line must
// fit a finite memory working set. Refuse oversized lines explicitly,
// rather than silently splitting them and changing regex anchor semantics.
const STREAM_LINE_BYTES: usize = 1024 * 1024;

fn stream_reader(
    file: &mut std::fs::File,
) -> Result<(BufReader<&mut std::fs::File>, StreamEncoding)> {
    file.seek(SeekFrom::Start(0))?;
    let mut prefix = [0u8; 3];
    let mut filled = 0usize;
    while filled < prefix.len() {
        let n = file.read(&mut prefix[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    let bytes = &prefix[..filled];
    let (encoding, bom) = if bytes.starts_with(&[0xff, 0xfe]) {
        (StreamEncoding::Utf16Le, 2)
    } else if bytes.starts_with(&[0xfe, 0xff]) {
        (StreamEncoding::Utf16Be, 2)
    } else if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        (StreamEncoding::Utf8, 3)
    } else {
        (StreamEncoding::Utf8, 0)
    };
    file.seek(SeekFrom::Start(bom))?;
    Ok((BufReader::with_capacity(64 * 1024, file), encoding))
}

fn stream_read_line(reader: &mut impl BufRead, encoding: StreamEncoding) -> Result<StreamLine> {
    if matches!(encoding, StreamEncoding::Utf8) {
        let mut raw = Vec::new();
        reader
            .take((STREAM_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut raw)?;
        if raw.is_empty() {
            return Ok(StreamLine::Eof);
        }
        ensure!(
            raw.len() <= STREAM_LINE_BYTES,
            "single search line exceeds bounded regex working set of 1 MiB"
        );
        if raw.contains(&0) {
            return Ok(StreamLine::Binary);
        }
        return Ok(match String::from_utf8(raw) {
            Ok(text) => StreamLine::Text(text),
            Err(_) => StreamLine::Binary,
        });
    }
    let le = matches!(encoding, StreamEncoding::Utf16Le);
    let mut text = String::new();
    let mut high: Option<u16> = None;
    let mut consumed = false;
    loop {
        let mut pair = [0u8; 2];
        if reader.read(&mut pair[..1])? == 0 {
            if let Some(unit) = high.take() {
                text.extend(
                    char::decode_utf16([unit]).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)),
                );
            }
            break;
        }
        consumed = true;
        if reader.read(&mut pair[1..])? == 0 {
            if high.take().is_some() {
                text.push(char::REPLACEMENT_CHARACTER);
            }
            text.push(char::REPLACEMENT_CHARACTER);
            break;
        }
        let unit = if le {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        };
        if unit == 0 {
            return Ok(StreamLine::Binary);
        }
        if let Some(previous) = high.take() {
            if (0xdc00..=0xdfff).contains(&unit) {
                text.extend(
                    char::decode_utf16([previous, unit])
                        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)),
                );
                ensure!(
                    text.len() <= STREAM_LINE_BYTES,
                    "single decoded search line exceeds bounded regex working set of 1 MiB"
                );
                continue;
            }
            text.push(char::REPLACEMENT_CHARACTER);
        }
        if (0xd800..=0xdbff).contains(&unit) {
            high = Some(unit);
        } else {
            text.extend(
                char::decode_utf16([unit]).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)),
            );
        }
        ensure!(
            text.len() <= STREAM_LINE_BYTES,
            "single decoded search line exceeds bounded regex working set of 1 MiB"
        );
        if unit == u16::from(b'\n') {
            break;
        }
    }
    ensure!(
        text.len() <= STREAM_LINE_BYTES,
        "single decoded search line exceeds bounded regex working set of 1 MiB"
    );
    Ok(if consumed {
        StreamLine::Text(text)
    } else {
        StreamLine::Eof
    })
}

fn open_stream_file(operand: &SearchOperand<'_>) -> Result<std::fs::File> {
    operand.verify()?;
    // The streaming worker can wait for page acknowledgements for a long
    // time. Bind the opened handle to the retained native authorization,
    // not merely a pre/post check of its mutable pathname.
    #[cfg(target_os = "linux")]
    if let Some((context, guard)) = &operand.held {
        return Ok(context.open_regular_read(guard.resolved())?.into_std());
    }
    #[cfg(windows)]
    if let Some((context, guard)) = &operand.held {
        let resolved = guard.resolved();
        if let Some(file) = resolved.guard.read_file()? {
            operand.verify()?;
            return Ok(file.into_std());
        }
        // No retained readable pin: the exact transfer-source open binds
        // the actual Windows handle to the guarded identity. It may refuse
        // aliases/hardlinks; the streaming caller reports this as partial
        // instead of widening native authority. Legacy search is unchanged.
        return context.open_transfer_source(resolved);
    }
    let (dir, path) = operand.io();
    #[cfg(windows)]
    let file = {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        };
        let file = open_windows_no_reparse(dir, path)?;
        let info = inspect_windows_handle(&file)?;
        ensure!(
            info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0,
            "streaming search operand not a regular file"
        );
        file
    };
    #[cfg(not(windows))]
    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        }
        dir.open_with(path, &opts)?.into_std()
    };
    ensure!(
        file.metadata()?.is_file(),
        "streaming search operand not a regular file"
    );
    operand.verify()?;
    Ok(file)
}

fn verify_stream_file(
    operand: &SearchOperand<'_>,
    file: &std::fs::File,
    initial: &std::fs::Metadata,
) -> Result<()> {
    operand.verify()?;
    #[cfg(windows)]
    if let Some((context, guard)) = &operand.held {
        // A direct readable pin is cloned, never reopened, so revalidation
        // checks the same native identity. Fallback source opens additionally
        // recheck exact handle identity and link count.
        if !guard.resolved().guard.is_direct_read() {
            context.verify_transfer_source(guard.resolved(), file)?;
        }
    }
    let current = file.metadata()?;
    ensure!(
        current.is_file()
            && current.len() == initial.len()
            && current.modified().ok() == initial.modified().ok(),
        "streaming search file changed during read"
    );
    Ok(())
}

fn scan_stream_file(
    operand: &SearchOperand<'_>,
    display: &Path,
    s: &Session,
    q: &Query,
) -> Result<FileScanOutcome> {
    let mut file = open_stream_file(operand)?;
    let initial = file.metadata()?;
    // Preserve explicit legacy configuration as a file policy, while
    // removing the implicit default 1 MiB aggregate limit here.
    if s.explicit_file_limit {
        ensure!(
            initial.len() <= s.max_file_bytes as u64,
            "file exceeds configured search limit"
        );
    }
    // As in legacy mode, a late NUL or invalid UTF-8 means the entire
    // binary file is excluded. Validate before exposing any result rows.
    {
        let (mut reader, encoding) = stream_reader(&mut file)?;
        loop {
            if let Some(o) = stop(s) {
                return Ok(FileScanOutcome::Stop(o, None));
            }
            match stream_read_line(&mut reader, encoding)? {
                StreamLine::Eof => break,
                StreamLine::Binary => return Ok(FileScanOutcome::Continue),
                StreamLine::Text(_) => {}
            }
        }
    }
    verify_stream_file(operand, &file, &initial)?;
    let (mut reader, encoding) = stream_reader(&mut file)?;
    let regex = q.regex.as_ref().context("missing content regex")?;
    let name = display.to_string_lossy();
    // Context retains only rendered snippets, not entire lines.
    let mut before = VecDeque::<(usize, String)>::new();
    let mut after = 0usize;
    let mut capped_after = false;
    let mut n = 0usize;
    loop {
        if let Some(o) = stop(s) {
            return Ok(FileScanOutcome::Stop(o, None));
        }
        let line = match stream_read_line(&mut reader, encoding)? {
            StreamLine::Eof => break,
            StreamLine::Binary => bail!("streaming search file changed encoding during read"),
            StreamLine::Text(line) => line,
        };
        n = n
            .checked_add(1)
            .context("search line count exceeds platform range")?;
        let matched = regex.find(line.strip_suffix('\n').unwrap_or(&line));
        let context_row = || {
            format!(
                "   {name}:{n} · {}",
                shown(if capped_after {
                    matched.map_or_else(
                        || line.trim_matches(js_whitespace),
                        |m| {
                            if m.as_str().is_empty() {
                                &line
                            } else {
                                m.as_str()
                            }
                        },
                    )
                } else {
                    line.trim_matches(js_whitespace)
                })
            )
        };
        let verify = || verify_stream_file(operand, &**reader.get_ref(), &initial);
        if matched.is_some() && !capped_after {
            for (_, row) in before.drain(..) {
                if let FileScanOutcome::Stop(o, e) = stream_push(s, row, false, verify)? {
                    return Ok(FileScanOutcome::Stop(o, e));
                }
            }
            let matched = matched.unwrap();
            let found = if matched.as_str().is_empty() {
                &line
            } else {
                matched.as_str()
            };
            let row = format!("📄 {name}:{n} - {}", shown(found));
            if let FileScanOutcome::Stop(o, e) = stream_push(s, row, true, verify)? {
                return Ok(FileScanOutcome::Stop(o, e));
            }
            after = q.context;
            capped_after = capped(s);
        } else if after > 0 {
            if let FileScanOutcome::Stop(o, e) = stream_push(s, context_row(), false, verify)? {
                return Ok(FileScanOutcome::Stop(o, e));
            }
            after -= 1;
        } else if q.context > 0 {
            before.push_back((n, context_row()));
            if before.len() > q.context {
                before.pop_front();
            }
        }
        if capped_after && after == 0 {
            let (o, e) = max_outcome(s);
            return Ok(FileScanOutcome::Stop(o, e));
        }
    }
    drop(reader);
    verify_stream_file(operand, &file, &initial)?;
    if capped_after {
        let (o, e) = max_outcome(s);
        return Ok(FileScanOutcome::Stop(o, e));
    }
    Ok(FileScanOutcome::Continue)
}

fn stream_walk(
    io: &SearchIo<'_>,
    root: &Path,
    path: &Path,
    s: &Session,
    q: &Query,
    rules: &IgnoreRules,
    depth: usize,
    hidden_parent: bool,
    mut repository: bool,
    partial: &mut Option<String>,
) -> Result<FileScanOutcome> {
    if let Some(o) = stop(s) {
        return Ok(FileScanOutcome::Stop(o, None));
    }
    let is_root = path == root;
    let rel = relative_to(root, path);
    let hidden = hidden_parent
        || path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with('.'));
    let operand = match io.operand(path) {
        Ok(v) => v,
        Err(e) => {
            *partial = Some(format!("inaccessible search operand: {e}"));
            return Ok(FileScanOutcome::Continue);
        }
    };
    let meta = match operand.metadata() {
        Ok(v) => v,
        Err(e) => {
            *partial = Some(format!("inaccessible search operand: {e}"));
            return Ok(FileScanOutcome::Continue);
        }
    };
    if operand.is_reparse(&meta)? {
        return Ok(FileScanOutcome::Continue);
    }
    if meta.is_dir() {
        if !is_root
            && (q.prune_dir(&rel)
                || (!q.overrides_dir(&rel)
                    && (ignored(rules, path, true) || (hidden && !q.hidden))))
        {
            return Ok(FileScanOutcome::Continue);
        }
        if depth >= 64 {
            *partial = Some("internal directory depth safety limit reached".into());
            return Ok(FileScanOutcome::Continue);
        }
        let mut local_rules = rules.clone();
        let (dir, leaf) = operand.io();
        let present = |name: &str| dir.symlink_metadata(leaf.join(name)).is_ok();
        if present(".git") {
            repository |= repo_marker(io, path, &mut local_rules);
        }
        let present_ignores = [
            present(".gitignore"),
            present(".ignore"),
            present(".rgignore"),
        ];
        let mut count = local_rules.len();
        extend_rules_present(
            io,
            path,
            repository,
            present_ignores,
            &mut local_rules,
            partial,
            &mut count,
        );
        let entries = match operand.read_dir() {
            Ok(v) => v,
            Err(e) => {
                *partial = Some(format!("inaccessible directory: {e}"));
                return Ok(FileScanOutcome::Continue);
            }
        };
        // One live directory iterator at each depth; neither a full set of
        // its entries nor a breadth-first queue is allocated.
        for entry in entries {
            if let Some(o) = stop(s) {
                return Ok(FileScanOutcome::Stop(o, None));
            }
            operand.verify()?;
            match entry {
                Ok(entry) => {
                    let child = path.join(entry.file_name());
                    if let FileScanOutcome::Stop(o, e) = stream_walk(
                        io,
                        root,
                        &child,
                        s,
                        q,
                        &local_rules,
                        depth + 1,
                        !is_root && hidden,
                        repository,
                        partial,
                    )? {
                        return Ok(FileScanOutcome::Stop(o, e));
                    }
                }
                Err(e) => *partial = Some(format!("inaccessible directory entry: {e}")),
            }
        }
        operand.verify()?;
        return Ok(FileScanOutcome::Continue);
    }
    if !meta.is_file()
        || if is_root {
            !q.explicit_file(&rel)
        } else {
            !q.select(&rel, ignored(rules, path, false), hidden && !q.hidden)
        }
    {
        return Ok(FileScanOutcome::Continue);
    }
    let display = display_path(io.base, path);
    if q.filename.is_some() {
        let outcome = stream_push(
            s,
            format!("📁 {}", display.to_string_lossy()),
            true,
            || operand.verify(),
        )?;
        if matches!(outcome, FileScanOutcome::Continue) {
            if capped(s) {
                let (o, e) = max_outcome(s);
                return Ok(FileScanOutcome::Stop(o, e));
            }
            if q.exact && q.early {
                return Ok(FileScanOutcome::Stop("completed", None));
            }
        }
        return Ok(outcome);
    }
    match scan_stream_file(&operand, &display, s, q) {
        Ok(outcome) => Ok(outcome),
        Err(e) => {
            *partial = Some(format!("file could not be searched: {e}"));
            Ok(FileScanOutcome::Continue)
        }
    }
}

fn scan_streaming(
    io: &SearchIo<'_>,
    root: &Path,
    s: &Session,
    q: &Query,
) -> Result<(&'static str, Option<String>)> {
    let root_operand = io.operand(root)?;
    let root_is_file = root_operand.metadata()?.is_file();
    let mut parents = root
        .ancestors()
        .skip(1)
        .filter(|_| !root_is_file)
        .map(|p| {
            if p.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                p.to_owned()
            }
        })
        .collect::<Vec<_>>();
    parents.reverse();
    let mut partial = None;
    let mut repository = false;
    let mut parent_rules = IgnoreRules::new();
    let mut count = 0usize;
    for p in parents {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(held) = &io.held
            && held
                .context
                .check_allowed(&held.resolved.parent_path)
                .is_err()
        {
            continue;
        }
        repository |= repo_marker(io, &p, &mut parent_rules);
        extend_rules(
            io,
            &p,
            repository,
            &mut parent_rules,
            &mut partial,
            &mut count,
        );
    }
    if let FileScanOutcome::Stop(o, e) = stream_walk(
        io,
        root,
        root,
        s,
        q,
        &parent_rules,
        0,
        false,
        repository,
        &mut partial,
    )? {
        root_operand.verify()?;
        return Ok((o, e));
    }
    root_operand.verify()?;
    // Office archives use their existing separately bounded decoder/parser.
    // Report its limits explicitly, rather than claiming an exhaustive scan.
    let (office_outcome, office_error) = scan_office(io, root, s, q)?;
    if let Some(o) = stop(s) {
        return Ok((o, None));
    }
    if !matches!(office_outcome, "completed" | "partial") {
        return Ok((office_outcome, office_error));
    }
    if let Some(error) = office_error {
        partial = Some(error);
    }
    root_operand.verify()?;
    Ok(match partial {
        Some(e) => ("partial", Some(e)),
        None => ("completed", None),
    })
}

fn stop(s: &Session) -> Option<&'static str> {
    stop_with_idle_age(s, || s.last_read.lock().unwrap().elapsed())
}
// Keep the real monotonic elapsed-time predicate identical; tests inject
// an age rather than subtracting minutes from a just-booted host's Instant.
fn stop_with_idle_age(s: &Session, idle_age: impl FnOnce() -> Duration) -> Option<&'static str> {
    if s.cancel.load(Ordering::Acquire) {
        Some("stopped")
    } else if (!s.streaming || s.time_ms != 0)
        && s.started.elapsed() >= Duration::from_millis(s.time_ms)
    {
        Some("timed_out")
    } else if s.streaming && idle_age() >= MAX_SESSION_AGE {
        Some("idle_timeout")
    } else {
        None
    }
}
fn push(s: &Session, row: String, is_match: bool) -> bool {
    if s.streaming {
        return matches!(
            stream_push(s, row, is_match, || Ok(())),
            Ok(FileScanOutcome::Continue)
        );
    }
    let mut v = s.state.lock().unwrap();
    if v.rows.len() >= MAX_ROWS || v.bytes + row.len() > MAX_RESULT_BYTES {
        return false;
    }
    v.bytes += row.len();
    v.rows.push(row);
    v.matches += usize::from(is_match);
    s.changed.notify_all();
    true
}
fn capped(s: &Session) -> bool {
    s.state.lock().unwrap().matches >= s.max
}
fn max_outcome(s: &Session) -> (&'static str, Option<String>) {
    if s.requested_max > 0 && (s.streaming || s.requested_max <= MAX_MATCHES as u64) {
        ("max_results", None)
    } else {
        ("partial", Some("internal match limit reached".into()))
    }
}
enum SingleLinkOutcome {
    Ok,
    Skip,
    Fallback,
}

#[cfg(windows)]
fn inspect_windows_handle(
    file: &std::fs::File,
) -> Result<windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(info)
}

#[cfg(windows)]
fn open_windows_no_reparse(dir: &Dir, leaf: &Path) -> std::io::Result<std::fs::File> {
    use cap_std::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let mut opts = OpenOptions::new();
    opts.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    Ok(dir.open_with(leaf, &opts)?.into_std())
}

/// Fast, handle-pinned read for a direct ordinary leaf inside a verified
/// directory disjoint from all protected control paths:
/// - Never follows symlinks or Windows reparse points (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`).
/// - Accepts only single-link ordinary files (`nlink == 1`), so a hardlink to a
///   protected control file (`nlink >= 2`) always falls back to full `io.operand()`
///   identity verification.
fn bounded_single_link_file_into(
    dir: &Dir,
    leaf: &Path,
    max: usize,
    buf: &mut Vec<u8>,
) -> Result<SingleLinkOutcome> {
    buf.clear();
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        };
        let mut f = open_windows_no_reparse(dir, leaf)?;
        let info = inspect_windows_handle(&f)?;
        if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Ok(SingleLinkOutcome::Skip);
        }
        if info.nNumberOfLinks != 1 {
            return Ok(SingleLinkOutcome::Fallback);
        }
        let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        ensure!(
            size <= max as u64,
            "file exceeds search limit or is not regular"
        );
        let capacity = (size as usize).saturating_add(1).min(max + 1);
        reserve_search_read_capacity(buf, capacity);
        (&mut f).take(max as u64 + 1).read_to_end(buf)?;
        ensure!(buf.len() <= max, "file exceeds search limit");
        Ok(SingleLinkOutcome::Ok)
    }
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        use std::os::unix::fs::MetadataExt;
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        let f = match dir.open_with(leaf, &opts) {
            Ok(f) => f.into_std(),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(SingleLinkOutcome::Skip),
            Err(e) => return Err(e.into()),
        };
        let m = f.metadata()?;
        if !m.is_file() {
            return Ok(SingleLinkOutcome::Skip);
        }
        if m.nlink() != 1 {
            return Ok(SingleLinkOutcome::Fallback);
        }
        ensure!(
            m.len() <= max as u64,
            "file exceeds search limit or is not regular"
        );
        let capacity = (m.len() as usize).saturating_add(1).min(max + 1);
        reserve_search_read_capacity(buf, capacity);
        f.take(max as u64 + 1).read_to_end(buf)?;
        ensure!(buf.len() <= max, "file exceeds search limit");
        Ok(SingleLinkOutcome::Ok)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, leaf, max);
        Ok(SingleLinkOutcome::Fallback)
    }
}

#[cfg(windows)]
fn open_disjoint_child_dir(parent_dir: &Dir, leaf: &Path) -> Result<Option<Arc<Dir>>> {
    use cap_std::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT,
    };
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let f = parent_dir.open_with(leaf, &opts)?.into_std();
    let info = inspect_windows_handle(&f)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Ok(None);
    }
    Ok(Some(Arc::new(Dir::from_std_file(f))))
}

#[cfg(unix)]
fn open_disjoint_child_dir(parent_dir: &Dir, leaf: &Path) -> Result<Option<Arc<Dir>>> {
    use cap_std::fs::OpenOptionsExt;
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    let f = match parent_dir.open_with(leaf, &opts) {
        Ok(f) => f.into_std(),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Some(Arc::new(Dir::from_std_file(f))))
}

#[cfg(not(any(unix, windows)))]
fn open_disjoint_child_dir(_parent_dir: &Dir, _leaf: &Path) -> Result<Option<Arc<Dir>>> {
    Ok(None)
}

fn check_single_link_file(dir: &Dir, leaf: &Path) -> Result<SingleLinkOutcome> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        };
        let f = open_windows_no_reparse(dir, leaf)?;
        let info = inspect_windows_handle(&f)?;
        if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Ok(SingleLinkOutcome::Skip);
        }
        if info.nNumberOfLinks != 1 {
            return Ok(SingleLinkOutcome::Fallback);
        }
        Ok(SingleLinkOutcome::Ok)
    }
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        use std::os::unix::fs::MetadataExt;
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        let f = match dir.open_with(leaf, &opts) {
            Ok(f) => f.into_std(),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(SingleLinkOutcome::Skip),
            Err(e) => return Err(e.into()),
        };
        let m = f.metadata()?;
        if !m.is_file() {
            return Ok(SingleLinkOutcome::Skip);
        }
        if m.nlink() != 1 {
            return Ok(SingleLinkOutcome::Fallback);
        }
        Ok(SingleLinkOutcome::Ok)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, leaf);
        Ok(SingleLinkOutcome::Fallback)
    }
}

// The callers have cleared the reusable buffer. Vec::reserve is relative
// to len(), not capacity(); subtracting the old capacity could accidentally
// make a growing-file hint a no-op. Never read beyond the actual max+1.
fn reserve_search_read_capacity(buf: &mut Vec<u8>, capacity: usize) {
    debug_assert!(buf.is_empty());
    if buf.capacity() < capacity {
        buf.reserve(capacity);
    }
}

#[test]
fn search_buffer_growing_hint_preserves_reuse() {
    let mut buf = Vec::with_capacity(1024);
    buf.extend_from_slice(b"previous");
    let old = buf.capacity();
    buf.clear();
    let next = old + old / 2;
    reserve_search_read_capacity(&mut buf, next);
    assert!(buf.capacity() >= next);
    let grown = buf.capacity();
    reserve_search_read_capacity(&mut buf, old);
    assert_eq!(buf.capacity(), grown);
    assert!(buf.is_empty());
}

fn bounded_file_into(dir: &Dir, p: &Path, max: usize, buf: &mut Vec<u8>) -> Result<()> {
    buf.clear();
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let f = dir.open_with(p, &opts)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.len() <= max as u64,
        "file exceeds search limit or is not regular"
    );
    // The already-validated size is a bounded allocation hint, not a read
    // limit. Keep the extra-byte growth check and read-to-EOF semantics if
    // the file changes after metadata was captured.
    let capacity = (m.len() as usize).saturating_add(1).min(max + 1);
    reserve_search_read_capacity(buf, capacity);
    f.take(max as u64 + 1).read_to_end(buf)?;
    ensure!(buf.len() <= max, "file exceeds search limit");
    Ok(())
}
#[cfg(test)]
fn bounded_file(dir: &Dir, p: &Path, max: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    bounded_file_into(dir, p, max, &mut buf)?;
    Ok(buf)
}
// ripgrep's default auto encoding sniffs UTF-16 BOMs before binary
// detection. Do not guess encodings for arbitrary byte streams. Both the
// raw input and decoded text remain under the existing per-file byte limit.
#[cfg(test)]
fn searchable_text(bytes: &[u8]) -> Result<Option<std::borrow::Cow<'_, str>>> {
    searchable_text_bounded(bytes, MAX_FILE)
}

fn searchable_text_bounded(
    bytes: &[u8],
    max_file: usize,
) -> Result<Option<std::borrow::Cow<'_, str>>> {
    use std::borrow::Cow;
    let little_endian = if bytes.starts_with(&[0xff, 0xfe]) {
        Some(true)
    } else if bytes.starts_with(&[0xfe, 0xff]) {
        Some(false)
    } else {
        None
    };
    if let Some(little_endian) = little_endian {
        let body = &bytes[2..];
        let units = body.chunks_exact(2).map(|b| {
            let pair = [b[0], b[1]];
            if little_endian {
                u16::from_le_bytes(pair)
            } else {
                u16::from_be_bytes(pair)
            }
        });
        // Each two-byte UTF-16 unit produces at most three UTF-8 bytes;
        // reserve no more than the established bound, including any odd byte.
        let mut decoded = String::with_capacity(max_file.min(body.len().div_ceil(2) * 3));
        for c in char::decode_utf16(units) {
            let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
            if c == '\0' {
                return Ok(None);
            }
            ensure!(
                decoded.len() + c.len_utf8() <= max_file,
                "decoded text exceeds search limit"
            );
            decoded.push(c);
        }
        if body.len() % 2 != 0 {
            ensure!(
                decoded.len() + char::REPLACEMENT_CHARACTER.len_utf8() <= max_file,
                "decoded text exceeds search limit"
            );
            decoded.push(char::REPLACEMENT_CHARACTER);
        }
        return Ok(Some(Cow::Owned(decoded)));
    }
    if bytes.contains(&0) {
        return Ok(None);
    }
    // ripgrep's automatic encoding consumes exactly one leading UTF-8
    // BOM. Keep the original byte-size/NUL/UTF-8 checks and interior FEFF;
    // this is only a borrowed search view, not a change to read_file.
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    Ok(std::str::from_utf8(bytes).ok().map(Cow::Borrowed))
}
// JavaScript String.trim used by the original context renderer includes
// FEFF but not NEL (U+0085), unlike Rust's Unicode whitespace predicate.
fn js_whitespace(c: char) -> bool {
    let n = c as u32;
    (0x09..=0x0d).contains(&n)
        || (0x2000..=0x200a).contains(&n)
        || [
            0x20, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff,
        ]
        .contains(&n)
}
fn shown(text: &str) -> String {
    // Upstream's JavaScript substring limit counts UTF-16 code units.
    // Never split an astral character into an unpaired surrogate: Rust's
    // UTF-8/JSON response stays valid, and the display bound is not raised.
    let mut units = 0;
    let mut end = text.len();
    for (i, c) in text.char_indices() {
        if units + c.len_utf16() > 100 {
            end = i;
            break;
        }
        units += c.len_utf16();
    }
    let mut result = text[..end].to_owned();
    if end != text.len() {
        result.push_str("...");
    }
    result
}
fn relative_to(root: &Path, p: &Path) -> PathBuf {
    let rel = p.strip_prefix(root).unwrap_or(p);
    if rel.as_os_str().is_empty() {
        p.file_name().map(PathBuf::from).unwrap_or_default()
    } else {
        rel.to_owned()
    }
}
#[cfg(test)]
fn load_ignore(dir: &Dir, folder: &Path, filename: &str) -> Result<Option<Gitignore>> {
    load_ignore_io(&SearchIo::legacy(dir, Path::new("")), folder, filename)
}
fn load_ignore_io(io: &SearchIo<'_>, folder: &Path, filename: &str) -> Result<Option<Gitignore>> {
    let p = folder.join(filename);
    let operand = io.operand(&p)?;
    match operand.metadata() {
        Ok(m) if m.is_file() && !operand.is_reparse(&m)? => {}
        Ok(_) => return Ok(None),
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    }
    let bytes = operand.bounded_file(64 * 1024)?;
    let text = std::str::from_utf8(&bytes)?;
    let mut builder = GitignoreBuilder::new(folder);
    ensure!(
        text.lines().count() <= 512,
        "ignore file pattern limit reached"
    );
    for (index, line) in text.lines().enumerate() {
        // One UTF-8 encoding BOM at the start of the ignore file is not
        // part of its first glob. Later U+FEFF remains literal pattern text.
        let line = if index == 0 {
            line.strip_prefix('\u{feff}').unwrap_or(line)
        } else {
            line
        };
        builder.add_line(None, line)?;
    }
    Ok(Some(builder.build()?))
}
type IgnoreRules = Vec<(u8, Arc<Gitignore>)>;
fn ignored(rules: &IgnoreRules, p: &Path, is_dir: bool) -> bool {
    // rgignore has precedence over ignore, then gitignore; deepest file
    // wins within a category. Do not read ambient/global ignore files.
    for priority in (0..=2).rev() {
        for (kind, r) in rules.iter().rev() {
            if *kind != priority {
                continue;
            }
            let m = r.matched(p, is_dir);
            if !m.is_none() {
                return m.is_ignore();
            }
        }
    }
    false
}
fn extend_rules(
    io: &SearchIo<'_>,
    p: &Path,
    repository: bool,
    rules: &mut IgnoreRules,
    partial: &mut Option<String>,
    count: &mut usize,
) {
    extend_rules_present(io, p, repository, [true, true, true], rules, partial, count);
}
fn extend_rules_present(
    io: &SearchIo<'_>,
    p: &Path,
    repository: bool,
    present: [bool; 3],
    rules: &mut IgnoreRules,
    partial: &mut Option<String>,
    count: &mut usize,
) {
    for (idx, (priority, name)) in [(0, ".gitignore"), (1, ".ignore"), (2, ".rgignore")]
        .into_iter()
        .enumerate()
    {
        if !present[idx] || (priority == 0 && !repository) {
            continue;
        }
        if *count >= 128 {
            *partial = Some("internal ignore file limit reached".into());
            return;
        }
        match load_ignore_io(io, p, name) {
            Ok(Some(r)) => {
                rules.push((priority, Arc::new(r)));
                *count += 1
            }
            Ok(None) => {}
            Err(e) => *partial = Some(format!("ignore file could not be read: {e}")),
        }
    }
}
fn repo_marker(io: &SearchIo<'_>, p: &Path, rules: &mut IgnoreRules) -> bool {
    // The same capability-relative metadata lookup as before. Ordinary
    // directory markers end inherited Git-only ignore rules. A gitdir
    // pointer file retains its previous behavior; no pointer is followed.
    let marker = p.join(".git");
    io.operand(&marker)
        .and_then(|operand| {
            let m = operand.metadata()?;
            if operand.is_reparse(&m)? {
                return Ok(false);
            }
            Ok(if m.is_dir() {
                rules.retain(|(kind, _)| *kind != 0);
                true
            } else {
                m.is_file()
            })
        })
        .unwrap_or(false)
}
fn scan_office(
    io: &SearchIo<'_>,
    root: &Path,
    s: &Session,
    q: &Query,
) -> Result<(&'static str, Option<String>)> {
    const EXCEL: &[&str] = &[".xlsx", ".xlsm", ".xls", ".xlsb"];
    let excel = q.office_target(root, EXCEL);
    let docx = q.office_target(root, &[".docx"]);
    if !excel && !docx {
        return Ok(("completed", None));
    }
    let root_file = io.operand(root)?.metadata()?.is_file();
    let _pdf_batch = crate::pdf_worker::enter_batch();
    let mut todo = vec![(root.to_owned(), 0usize)];
    let mut visited = 0usize;
    let mut office_files = 0usize;
    let mut partial = None;
    while let Some((p, depth)) = todo.pop() {
        if let Some(o) = stop(s) {
            return Ok((o, None));
        }
        visited += 1;
        if visited > MAX_VISITED {
            return Ok((
                "partial",
                Some("Office search traversal limit reached".into()),
            ));
        }
        let operand = match io.operand(&p) {
            Ok(value) => value,
            Err(e) => {
                partial = Some(format!("Office search could not access a file: {e}"));
                continue;
            }
        };
        let meta = match operand.metadata() {
            Ok(m) => m,
            Err(e) => {
                partial = Some(format!("Office search could not access a file: {e}"));
                continue;
            }
        };
        if operand.is_reparse(&meta)? {
            continue;
        }
        if meta.is_dir() {
            if p != root
                && p.file_name().is_some_and(|n| {
                    n == "node_modules" || (!q.hidden && n.to_string_lossy().starts_with('.'))
                })
            {
                continue;
            }
            if depth >= 64 {
                partial = Some("Office search directory depth limit reached".into());
                continue;
            }
            let entries = match operand.read_dir() {
                Ok(v) => v,
                Err(e) => {
                    partial = Some(format!("Office search could not list a directory: {e}"));
                    continue;
                }
            };
            for entry in entries {
                if let Some(o) = stop(s) {
                    return Ok((o, None));
                }
                if todo.len() + visited >= MAX_VISITED {
                    return Ok((
                        "partial",
                        Some("Office search traversal limit reached".into()),
                    ));
                }
                match entry {
                    Ok(e) => todo.push((p.join(e.file_name()), depth + 1)),
                    Err(e) => partial = Some(format!("Office directory entry unavailable: {e}")),
                }
            }
            operand.verify()?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let extension = p
            .extension()
            .map(|v| v.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if !(excel
            && EXCEL
                .iter()
                .any(|v| v.strip_prefix('.') == Some(extension.as_str()))
            || docx && extension == "docx")
        {
            continue;
        }
        let relative = relative_to(root, &p);
        if !root_file && !q.office_select(&relative) {
            continue;
        }
        office_files += 1;
        if office_files > 256 {
            return Ok((
                "partial",
                Some("Office search file count limit reached".into()),
            ));
        }
        let bytes = match operand.bounded_file(MAX_FILE) {
            Ok(v) => v,
            Err(e) => {
                partial = Some(format!(
                    "Office file {} could not be read: {e}",
                    p.display()
                ));
                continue;
            }
        };
        let remaining = s.max.saturating_sub(s.state.lock().unwrap().matches);
        if remaining == 0 {
            return Ok(max_outcome(s));
        }
        let deadline = if s.streaming && s.time_ms == 0 {
            Duration::from_secs(30)
        } else {
            Duration::from_millis(s.time_ms).saturating_sub(s.started.elapsed())
        };
        let hits = crate::pdf_worker::office_search(
            &extension,
            &bytes,
            &s.pattern,
            q.insensitive,
            if s.streaming {
                remaining.min(MAX_MATCHES)
            } else {
                remaining
            },
            deadline,
            &|| s.cancel.load(Ordering::Acquire),
        );
        if let Some(o) = stop(s) {
            return Ok((o, None));
        }
        let hits = match hits {
            Ok(v) => v,
            Err(e) => {
                partial = Some(format!(
                    "Office file {} could not be searched: {e}",
                    p.display()
                ));
                continue;
            }
        };
        let display = io.base.join(
            p.components()
                .filter(|c| !matches!(c, std::path::Component::CurDir))
                .collect::<PathBuf>(),
        );
        operand.verify()?;
        for hit in hits.rows {
            if let Some(o) = stop(s) {
                return Ok((o, None));
            }
            let row = format!(
                "📄 {}{}:{} - {}",
                display.display(),
                hit.suffix,
                hit.line,
                shown(&hit.text)
            );
            if s.streaming {
                if let FileScanOutcome::Stop(o, e) = stream_push(s, row, true, || operand.verify())?
                {
                    return Ok((o, e));
                }
            } else if !push(s, row, true) {
                return Ok(("partial", Some("internal result size limit reached".into())));
            }
            if capped(s) {
                return Ok(max_outcome(s));
            }
        }
        if hits.limited {
            partial = Some(format!(
                "Office file {} exceeded match extraction limit",
                p.display()
            ))
        }
    }
    Ok(if let Some(e) = partial {
        ("partial", Some(e))
    } else {
        ("completed", None)
    })
}

// A nonempty escaped literal with no CR/LF cannot cross a line boundary.
// For a strictly anchored literal, LF-based multiline anchors (and an optional
// explicit CR suffix) preserve the existing per-line regex's match boundaries.
// Whole-string matching preserves Unicode case folding and first-match spans.
// After a match, advance to its line end. Dense matches switch back to the
// ordinary loop to avoid a per-match binary-search overhead.
// All callers have already enforced the one-MiB file limit.
fn collect_line_matches<'a>(
    text: &'a str,
    lines: &[&'a str],
    regex: &Regex,
    whole_regex: Option<&Regex>,
    remaining: usize,
    s: &Session,
) -> std::result::Result<Vec<(usize, &'a str)>, &'static str> {
    let mut matches = Vec::new();
    let mut first = 0;
    if let Some(whole_regex) = whole_regex.filter(|_| remaining > 0) {
        let base = text.as_ptr() as usize;
        let mut offset = 0;
        while offset < text.len() {
            if let Some(o) = stop(s) {
                return Err(o);
            }
            let found = whole_regex.find_at(text, offset);
            if let Some(o) = stop(s) {
                return Err(o);
            }
            let Some(m) = found else {
                return Ok(matches);
            };
            let address = base + m.start();
            let n = lines.partition_point(|line| line.as_ptr() as usize <= address) - 1;
            debug_assert!(n >= first);
            matches.push((n, m.as_str()));
            if matches.len() >= remaining {
                return Ok(matches);
            }
            first = n + 1;
            if first >= lines.len() {
                return Ok(matches);
            }
            // Only compare pointer addresses from slices of the same string.
            offset = lines[first].as_ptr() as usize - base;
            // Dense queries use the original loop; sparse queries skip
            // nonmatching lines without changing the reported line numbers.
            if matches.len() == 16 && first <= matches.len() * 8 {
                break;
            }
        }
        if offset >= text.len() {
            return Ok(matches);
        }
    }
    for (n, line) in lines.iter().enumerate().skip(first) {
        if let Some(o) = stop(s) {
            return Err(o);
        }
        if let Some(m) = regex.find(line.strip_suffix('\n').unwrap_or(line)) {
            matches.push((n, m.as_str()));
            if matches.len() >= remaining {
                break;
            }
        }
    }
    Ok(matches)
}

// Strictly anchored nonempty matches span a complete LF-delimited line.
// Count only the skipped prefixes, avoiding the full line index when no
// context or zero-width fallback is needed. The dense cutoff is unchanged.
fn anchored_prefix_matches<'a>(
    text: &'a str,
    regex: &Regex,
    whole: &Regex,
    remaining: usize,
    check_stop: impl Fn() -> Option<&'static str>,
) -> std::result::Result<Vec<(usize, &'a str)>, &'static str> {
    debug_assert!(remaining > 0);
    let bytes = text.as_bytes();
    let mut matches = Vec::new();
    let mut offset = 0;
    let mut first = 0;
    while offset < text.len() {
        if let Some(o) = check_stop() {
            return Err(o);
        }
        let found = whole.find_at(text, offset);
        if let Some(o) = check_stop() {
            return Err(o);
        }
        let Some(m) = found else {
            return Ok(matches);
        };
        debug_assert!(!m.as_str().is_empty());
        let n = first
            + bytes[offset..m.start()]
                .iter()
                .filter(|&&b| b == b'\n')
                .count();
        matches.push((n, m.as_str()));
        if matches.len() >= remaining {
            return Ok(matches);
        }
        first = n + 1;
        offset = m.end();
        if offset < text.len() {
            debug_assert_eq!(bytes[offset], b'\n');
            offset += 1;
        }
        if matches.len() == 16 && first <= matches.len() * 8 {
            break;
        }
    }
    for (i, line) in text[offset..].split_inclusive('\n').enumerate() {
        if let Some(o) = check_stop() {
            return Err(o);
        }
        if let Some(m) = regex.find(line.strip_suffix('\n').unwrap_or(line)) {
            matches.push((first + i, m.as_str()));
            if matches.len() >= remaining {
                break;
            }
        }
    }
    Ok(matches)
}

struct FileTask {
    path: PathBuf,
    leaf: OsString,
    known_regular: bool,
}

struct DirTask {
    path: PathBuf,
    pinned_parent: Option<(Arc<Dir>, OsString)>,
    hidden_parent: bool,
    rules: Arc<IgnoreRules>,
    depth: usize,
    repository: bool,
}

struct FileBatch {
    dir: Option<Arc<Dir>>,
    files: Vec<FileTask>,
}

struct SharedQueue {
    dirs: Vec<DirTask>,
    active_dirs: usize,
    batches: VecDeque<FileBatch>,
    closed: bool,
}

struct ParallelState {
    queue: Mutex<SharedQueue>,
    ready: Condvar,
    abort: AtomicBool,
    discovered: AtomicUsize,
    dirs_visited: AtomicUsize,
    ignore_count: AtomicUsize,
    fatal: Mutex<Option<(&'static str, Option<String>)>>,
    partial: Mutex<Option<String>>,
}

impl ParallelState {
    fn new(initial_discovered: usize, initial_ignores: usize) -> Self {
        Self {
            queue: Mutex::new(SharedQueue {
                dirs: Vec::new(),
                active_dirs: 0,
                batches: VecDeque::new(),
                closed: false,
            }),
            ready: Condvar::new(),
            abort: AtomicBool::new(false),
            discovered: AtomicUsize::new(initial_discovered),
            dirs_visited: AtomicUsize::new(0),
            ignore_count: AtomicUsize::new(initial_ignores),
            fatal: Mutex::new(None),
            partial: Mutex::new(None),
        }
    }
    fn set_fatal(&self, outcome: &'static str, error: Option<String>) {
        let mut slot = self.fatal.lock().unwrap();
        if slot.is_none() || matches!(outcome, "stopped" | "timed_out") {
            *slot = Some((outcome, error));
        }
        self.abort.store(true, Ordering::Release);
        self.ready.notify_all();
    }
    fn set_partial(&self, message: String) {
        let mut slot = self.partial.lock().unwrap();
        *slot = Some(message);
    }
    fn aborted(&self) -> bool {
        self.abort.load(Ordering::Acquire)
    }
}

enum FileScanOutcome {
    Continue,
    Stop(&'static str, Option<String>),
}

fn display_path(base: &Path, p: &Path) -> PathBuf {
    let mut out = base.to_path_buf();
    for c in p.components() {
        if !matches!(c, std::path::Component::CurDir) {
            out.push(c);
        }
    }
    out
}

fn is_eloop(err: &anyhow::Error) -> bool {
    #[cfg(unix)]
    {
        err.downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.raw_os_error() == Some(libc::ELOOP))
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

fn render_line_rows(
    file: &str,
    lines: &[&str],
    matches: &[(usize, &str)],
    regex: &Regex,
    context: usize,
    remaining: usize,
    s: &Session,
) -> std::result::Result<Vec<(String, bool)>, &'static str> {
    let mut rows = Vec::with_capacity(matches.len().saturating_mul(context * 2 + 1).min(4096));
    let mut last = None;
    for (i, (n, _)) in matches.iter().enumerate() {
        let start = n
            .saturating_sub(context)
            .max(last.map_or(0, |x: usize| x + 1));
        let end = (n + context + 1).min(lines.len());
        for row in start..end {
            if let Some(o) = stop(s) {
                return Err(o);
            }
            let m = matches.binary_search_by_key(&row, |x| x.0).ok();
            let is_match = m.is_some();
            let text = if let Some(j) = m {
                let found = matches[j].1;
                if found.is_empty() { lines[row] } else { found }
            } else if matches.len() == remaining && row > matches.last().unwrap().0 {
                regex
                    .find(lines[row].strip_suffix('\n').unwrap_or(lines[row]))
                    .map_or_else(
                        || lines[row].trim_matches(js_whitespace),
                        |m| {
                            if m.as_str().is_empty() {
                                lines[row]
                            } else {
                                m.as_str()
                            }
                        },
                    )
            } else {
                lines[row].trim_matches(js_whitespace)
            };
            let rendered = if is_match {
                format!("📄 {file}:{} - {}", row + 1, shown(text))
            } else {
                format!("   {file}:{} · {}", row + 1, shown(text))
            };
            rows.push((rendered, is_match));
        }
        if end > 0 {
            last = Some(last.map_or(end - 1, |x: usize| x.max(end - 1)))
        }
        if i + 1 == matches.len() {
            break;
        }
    }
    Ok(rows)
}

fn commit_rows(s: &Session, rows: impl IntoIterator<Item = (String, bool)>) -> FileScanOutcome {
    let mut v = s.state.lock().unwrap();
    let mut pushed = false;
    for (row, is_match) in rows {
        if is_match && v.matches >= s.max {
            if pushed {
                s.changed.notify_all();
            }
            let (o, e) = max_outcome(s);
            return FileScanOutcome::Stop(o, e);
        }
        if v.rows.len() >= MAX_ROWS || v.bytes + row.len() > MAX_RESULT_BYTES {
            if pushed {
                s.changed.notify_all();
            }
            return FileScanOutcome::Stop(
                "partial",
                Some("internal result size limit reached".into()),
            );
        }
        v.bytes += row.len();
        v.rows.push(row);
        v.matches += usize::from(is_match);
        pushed = true;
    }
    if pushed {
        s.changed.notify_all();
    }
    if v.matches >= s.max {
        let (o, e) = max_outcome(s);
        return FileScanOutcome::Stop(o, e);
    }
    FileScanOutcome::Continue
}

fn scan_content_file(
    io: &SearchIo<'_>,
    sub_dir: Option<&Dir>,
    task: &FileTask,
    s: &Session,
    q: &Query,
    buf: &mut Vec<u8>,
    record_partial: &mut dyn FnMut(String),
) -> Result<FileScanOutcome> {
    if let Some(o) = stop(s) {
        return Ok(FileScanOutcome::Stop(o, None));
    }
    let max_file = s.max_file_bytes;
    let held_operand = if task.known_regular && sub_dir.is_some() {
        let dir = sub_dir.unwrap();
        if cfg!(unix) && !io.is_held() {
            if let Err(e) = bounded_file_into(dir, Path::new(&task.leaf), max_file, buf) {
                if !is_eloop(&e) {
                    record_partial(format!("file could not be searched: {e}"));
                }
                return Ok(FileScanOutcome::Continue);
            }
            None
        } else {
            match bounded_single_link_file_into(dir, Path::new(&task.leaf), max_file, buf) {
                Ok(SingleLinkOutcome::Ok) => None,
                Ok(SingleLinkOutcome::Skip) => return Ok(FileScanOutcome::Continue),
                Ok(SingleLinkOutcome::Fallback) => {
                    let operand = match io.operand(&task.path) {
                        Ok(v) => v,
                        Err(e) => {
                            record_partial(format!("inaccessible file: {e}"));
                            return Ok(FileScanOutcome::Continue);
                        }
                    };
                    let meta = match operand.metadata() {
                        Ok(m) => m,
                        Err(e) => {
                            record_partial(format!("inaccessible file: {e}"));
                            return Ok(FileScanOutcome::Continue);
                        }
                    };
                    if operand.is_reparse(&meta)? || !meta.is_file() {
                        return Ok(FileScanOutcome::Continue);
                    }
                    if let Err(e) = operand.bounded_file_into(max_file, buf) {
                        record_partial(format!("file could not be searched: {e}"));
                        return Ok(FileScanOutcome::Continue);
                    }
                    Some(operand)
                }
                Err(e) => {
                    if !is_eloop(&e) {
                        record_partial(format!("file could not be searched: {e}"));
                    }
                    return Ok(FileScanOutcome::Continue);
                }
            }
        }
    } else {
        let operand = match io.operand(&task.path) {
            Ok(v) => v,
            Err(e) => {
                record_partial(format!("inaccessible file: {e}"));
                return Ok(FileScanOutcome::Continue);
            }
        };
        let meta = match operand.metadata() {
            Ok(m) => m,
            Err(e) => {
                record_partial(format!("inaccessible file: {e}"));
                return Ok(FileScanOutcome::Continue);
            }
        };
        if operand.is_reparse(&meta)? || !meta.is_file() {
            return Ok(FileScanOutcome::Continue);
        }
        if let Err(e) = operand.bounded_file_into(max_file, buf) {
            record_partial(format!("file could not be searched: {e}"));
            return Ok(FileScanOutcome::Continue);
        }
        Some(operand)
    };
    if let Some(o) = stop(s) {
        return Ok(FileScanOutcome::Stop(o, None));
    }
    if q.raw_bytes_have_no_match(buf) {
        return Ok(FileScanOutcome::Continue);
    }
    let decoded = match searchable_text_bounded(buf, max_file) {
        Ok(Some(text)) => text,
        Ok(None) => return Ok(FileScanOutcome::Continue),
        Err(e) => {
            record_partial(format!("file could not be searched: {e}"));
            return Ok(FileScanOutcome::Continue);
        }
    };
    let text = decoded.as_ref();
    if let Some(o) = stop(s) {
        return Ok(FileScanOutcome::Stop(o, None));
    }
    let no_literal_match = q.literal_file_has_no_match(text);
    if let Some(o) = stop(s) {
        return Ok(FileScanOutcome::Stop(o, None));
    }
    if no_literal_match {
        return Ok(FileScanOutcome::Continue);
    }
    let regex = q.regex.as_ref().unwrap();
    let remaining = s.max.saturating_sub(s.state.lock().unwrap().matches);
    if remaining == 0 {
        let (o, e) = max_outcome(s);
        return Ok(FileScanOutcome::Stop(o, e));
    }
    if let Some(whole) = q
        .anchored_whole
        .as_ref()
        .filter(|_| q.context == 0 && remaining > 0)
    {
        let matches = match anchored_prefix_matches(text, regex, whole, remaining, || stop(s)) {
            Ok(matches) => matches,
            Err(o) => return Ok(FileScanOutcome::Stop(o, None)),
        };
        if let Some(operand) = &held_operand {
            operand.verify()?;
        }
        if matches.is_empty() {
            return Ok(FileScanOutcome::Continue);
        }
        let display = display_path(io.base, &task.path);
        let file = display.to_string_lossy();
        // Enforce s.max atomically under the session lock in case parallel
        // workers find matches concurrently near the cap.
        let mut v = s.state.lock().unwrap();
        let avail = s.max.saturating_sub(v.matches);
        if avail == 0 {
            let (o, e) = max_outcome(s);
            return Ok(FileScanOutcome::Stop(o, e));
        }
        let mut pushed = false;
        for (n, found) in matches.into_iter().take(avail) {
            let rendered = format!("📄 {file}:{} - {}", n + 1, shown(found));
            if v.rows.len() >= MAX_ROWS || v.bytes + rendered.len() > MAX_RESULT_BYTES {
                if pushed {
                    s.changed.notify_all();
                }
                return Ok(FileScanOutcome::Stop(
                    "partial",
                    Some("internal result size limit reached".into()),
                ));
            }
            v.bytes += rendered.len();
            v.rows.push(rendered);
            v.matches += 1;
            pushed = true;
        }
        if pushed {
            s.changed.notify_all();
        }
        if v.matches >= s.max {
            let (o, e) = max_outcome(s);
            return Ok(FileScanOutcome::Stop(o, e));
        }
        return Ok(FileScanOutcome::Continue);
    }
    // ripgrep's default line terminator is LF, not CRLF. Keep
    // borrowed raw lines for zero-width snippet fallback and strip
    // only their LF in per-line matching. The literal fast path
    // still sees exactly the same line start addresses.
    let lines = text.split_inclusive('\n').collect::<Vec<_>>();
    let matches =
        match collect_line_matches(text, &lines, regex, q.whole_line_regex(), remaining, s) {
            Ok(matches) => matches,
            Err(o) => return Ok(FileScanOutcome::Stop(o, None)),
        };
    if let Some(operand) = &held_operand {
        operand.verify()?;
    }
    if matches.is_empty() {
        return Ok(FileScanOutcome::Continue);
    }
    let display = display_path(io.base, &task.path);
    let file = display.to_string_lossy();
    let mut active_remaining = remaining;
    let mut active_matches = matches;
    loop {
        let rows = match render_line_rows(
            &file,
            &lines,
            &active_matches,
            regex,
            q.context,
            active_remaining,
            s,
        ) {
            Ok(r) => r,
            Err(o) => return Ok(FileScanOutcome::Stop(o, None)),
        };
        let mut v = s.state.lock().unwrap();
        let avail = s.max.saturating_sub(v.matches);
        if avail == 0 {
            let (o, e) = max_outcome(s);
            return Ok(FileScanOutcome::Stop(o, e));
        }
        if active_matches.len() > avail {
            drop(v);
            active_matches.truncate(avail);
            active_remaining = avail;
            continue;
        }
        let mut pushed = false;
        for (rendered, is_match) in rows {
            if v.rows.len() >= MAX_ROWS || v.bytes + rendered.len() > MAX_RESULT_BYTES {
                if pushed {
                    s.changed.notify_all();
                }
                return Ok(FileScanOutcome::Stop(
                    "partial",
                    Some("internal result size limit reached".into()),
                ));
            }
            v.bytes += rendered.len();
            v.rows.push(rendered);
            v.matches += usize::from(is_match);
            pushed = true;
        }
        if pushed {
            s.changed.notify_all();
        }
        if v.matches >= s.max {
            let (o, e) = max_outcome(s);
            return Ok(FileScanOutcome::Stop(o, e));
        }
        return Ok(FileScanOutcome::Continue);
    }
}

fn extend_rules_present_shared(
    io: &SearchIo<'_>,
    p: &Path,
    repository: bool,
    present: [bool; 3],
    rules: &mut IgnoreRules,
    shared: &ParallelState,
) {
    for (idx, (priority, name)) in [(0, ".gitignore"), (1, ".ignore"), (2, ".rgignore")]
        .into_iter()
        .enumerate()
    {
        if !present[idx] || (priority == 0 && !repository) {
            continue;
        }
        if shared.ignore_count.load(Ordering::Relaxed) >= 128 {
            shared.set_partial("internal ignore file limit reached".into());
            return;
        }
        match load_ignore_io(io, p, name) {
            Ok(Some(r)) => {
                if shared.ignore_count.fetch_add(1, Ordering::Relaxed) >= 128 {
                    shared.set_partial("internal ignore file limit reached".into());
                    return;
                }
                rules.push((priority, Arc::new(r)));
            }
            Ok(None) => {}
            Err(e) => shared.set_partial(format!("ignore file could not be read: {e}")),
        }
    }
}

fn process_dir_task(
    io: &SearchIo<'_>,
    root: &Path,
    s: &Session,
    q: &Query,
    shared: &ParallelState,
    task: DirTask,
    out_dirs: &mut Vec<DirTask>,
    out_files: &mut Vec<FileTask>,
) -> Result<Option<Arc<Dir>>> {
    let DirTask {
        path: p,
        pinned_parent,
        hidden_parent,
        rules,
        depth,
        mut repository,
    } = task;
    if shared.aborted() {
        return Ok(None);
    }
    if let Some(o) = stop(s) {
        shared.set_fatal(o, None);
        return Ok(None);
    }
    let rel = relative_to(root, &p);
    let hidden = hidden_parent
        || p.file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with('.'));
    let is_root = p == root;
    if !is_root
        && (q.prune_dir(&rel)
            || (!q.overrides_dir(&rel) && (ignored(&rules, &p, true) || (hidden && !q.hidden))))
    {
        return Ok(None);
    }
    if depth >= 64 {
        shared.set_partial("internal directory depth limit reached".into());
        return Ok(None);
    }

    let (held_operand, sub_dir) = if let Some((parent_dir, leaf)) = pinned_parent {
        if shared
            .dirs_visited
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(64)
        {
            if let Err(e) = io.verify_held_root() {
                shared.set_fatal("failed", Some(e.to_string()));
                return Ok(None);
            }
        }
        match open_disjoint_child_dir(&parent_dir, Path::new(&leaf)) {
            Ok(Some(opened)) => (None, Some(opened)),
            Ok(None) => return Ok(None),
            Err(e) => {
                shared.set_partial(format!("inaccessible directory: {e}"));
                return Ok(None);
            }
        }
    } else {
        let operand = match io.operand(&p) {
            Ok(value) => value,
            Err(e) => {
                shared.set_partial(format!("inaccessible file: {e}"));
                return Ok(None);
            }
        };
        let meta = match operand.metadata() {
            Ok(m) => m,
            Err(e) => {
                shared.set_partial(format!("inaccessible file: {e}"));
                return Ok(None);
            }
        };
        if operand.is_reparse(&meta)? || !meta.is_dir() {
            return Ok(None);
        }
        let sub_dir = match operand.open_fast_dir() {
            Ok(v) => v,
            Err(e) => {
                shared.set_partial(format!("inaccessible directory: {e}"));
                return Ok(None);
            }
        };
        (Some(operand), sub_dir)
    };
    let entries = if let Some(ref d) = sub_dir {
        match d.read_dir(".") {
            Ok(v) => v,
            Err(e) => {
                shared.set_partial(format!("inaccessible directory: {e}"));
                return Ok(None);
            }
        }
    } else if let Some(ref operand) = held_operand {
        match operand.read_dir() {
            Ok(v) => v,
            Err(e) => {
                shared.set_partial(format!("inaccessible directory: {e}"));
                return Ok(None);
            }
        }
    } else {
        return Ok(None);
    };

    let mut raw_entries: Vec<(OsString, Option<cap_std::fs::FileType>)> = Vec::new();
    let mut has_git = false;
    let mut present_ignores = [false; 3];
    for entry in entries {
        if shared.aborted() {
            return Ok(None);
        }
        if let Some(o) = stop(s) {
            shared.set_fatal(o, None);
            return Ok(None);
        }
        match entry {
            Ok(e) => {
                if shared.discovered.fetch_add(1, Ordering::Relaxed) >= MAX_VISITED {
                    shared.set_fatal("partial", Some("internal traversal limit reached".into()));
                    return Ok(None);
                }
                let name = e.file_name();
                if name == ".git" {
                    has_git = true;
                } else if name == ".gitignore" {
                    present_ignores[0] = true;
                } else if name == ".ignore" {
                    present_ignores[1] = true;
                } else if name == ".rgignore" {
                    present_ignores[2] = true;
                }
                let ft = e.file_type().ok();
                raw_entries.push((name, ft));
            }
            Err(e) => shared.set_partial(format!("inaccessible entry: {e}")),
        }
    }
    if let Some(ref operand) = held_operand {
        operand.verify()?;
    }

    // Copy-on-write rules: skip cloning and stat syscalls whenever no
    // .git or ignore files appear in this directory.
    let need_ignore_load =
        has_git || (repository && present_ignores[0]) || present_ignores[1] || present_ignores[2];
    let rules = if need_ignore_load {
        let mut rules_mut = (*rules).clone();
        if has_git {
            repository |= repo_marker(io, &p, &mut rules_mut);
        }
        if (repository && present_ignores[0]) || present_ignores[1] || present_ignores[2] {
            extend_rules_present_shared(
                io,
                &p,
                repository,
                present_ignores,
                &mut rules_mut,
                shared,
            );
        }
        Arc::new(rules_mut)
    } else {
        rules
    };

    let child_hidden_parent = !is_root && hidden;
    let mut filename_rows: Vec<(String, bool)> = Vec::new();
    for (name, ft) in raw_entries {
        if shared.aborted() {
            return Ok(None);
        }
        if let Some(o) = stop(s) {
            shared.set_fatal(o, None);
            return Ok(None);
        }
        if let Some(t) = ft {
            if t.is_symlink() {
                continue;
            }
        }
        let child_path = p.join(&name);
        let child_hidden = child_hidden_parent || name.to_string_lossy().starts_with('.');
        let child_rel = relative_to(root, &child_path);

        let kind = match ft {
            Some(t) if t.is_dir() => Some(true),
            Some(t) if t.is_file() => Some(false),
            Some(_) => continue,
            None => {
                // Fallback for filesystems where DirEntry::file_type() is unavailable.
                let op = match io.operand(&child_path) {
                    Ok(v) => v,
                    Err(e) => {
                        shared.set_partial(format!("inaccessible file: {e}"));
                        continue;
                    }
                };
                let m = match op.metadata() {
                    Ok(m) => m,
                    Err(e) => {
                        shared.set_partial(format!("inaccessible file: {e}"));
                        continue;
                    }
                };
                if op.is_reparse(&m)? {
                    continue;
                }
                if m.is_dir() {
                    Some(true)
                } else if m.is_file() {
                    Some(false)
                } else {
                    None
                }
            }
        };

        match kind {
            Some(true) => {
                // Prune excluded/ignored/hidden directories before descending.
                if q.prune_dir(&child_rel)
                    || (!q.overrides_dir(&child_rel)
                        && (ignored(&rules, &child_path, true) || (child_hidden && !q.hidden)))
                {
                    continue;
                }
                out_dirs.push(DirTask {
                    path: child_path,
                    pinned_parent: sub_dir.as_ref().map(|d| (Arc::clone(d), name.clone())),
                    hidden_parent: child_hidden_parent,
                    rules: Arc::clone(&rules),
                    depth: depth + 1,
                    repository,
                });
            }
            Some(false) => {
                if !q.select(
                    &child_rel,
                    ignored(&rules, &child_path, false),
                    child_hidden && !q.hidden,
                ) {
                    continue;
                }
                if q.filename.is_some() {
                    if io.is_held() || !cfg!(unix) || ft.is_none() {
                        let need_full_verify = if let Some(ref d) = sub_dir {
                            match check_single_link_file(d, Path::new(&name)) {
                                Ok(SingleLinkOutcome::Ok) => false,
                                Ok(SingleLinkOutcome::Skip) => continue,
                                Ok(SingleLinkOutcome::Fallback) | Err(_) => true,
                            }
                        } else {
                            true
                        };
                        if need_full_verify {
                            let op = match io.operand(&child_path) {
                                Ok(v) => v,
                                Err(e) => {
                                    shared.set_partial(format!("inaccessible file: {e}"));
                                    continue;
                                }
                            };
                            let m = match op.metadata() {
                                Ok(m) => m,
                                Err(e) => {
                                    shared.set_partial(format!("inaccessible file: {e}"));
                                    continue;
                                }
                            };
                            if op.is_reparse(&m)? || !m.is_file() {
                                continue;
                            }
                            op.verify()?;
                        }
                    }
                    let display = display_path(io.base, &child_path);
                    let row = format!("📁 {}", display.to_string_lossy());
                    if q.exact && q.early {
                        let outcome = {
                            let mut v = s.state.lock().unwrap();
                            if v.matches > 0 {
                                ("completed", None)
                            } else if v.rows.len() >= MAX_ROWS
                                || v.bytes + row.len() > MAX_RESULT_BYTES
                            {
                                ("partial", Some("internal result size limit reached".into()))
                            } else {
                                v.bytes += row.len();
                                v.rows.push(row);
                                v.matches += 1;
                                s.changed.notify_all();
                                if v.matches >= s.max {
                                    max_outcome(s)
                                } else {
                                    ("completed", None)
                                }
                            }
                        };
                        shared.set_fatal(outcome.0, outcome.1);
                        return Ok(None);
                    }
                    filename_rows.push((row, true));
                } else {
                    out_files.push(FileTask {
                        path: child_path,
                        leaf: name,
                        known_regular: ft.is_some(),
                    });
                }
            }
            None => {}
        }
    }

    if !filename_rows.is_empty() {
        if let FileScanOutcome::Stop(o, e) = commit_rows(s, filename_rows) {
            shared.set_fatal(o, e);
            return Ok(None);
        }
    }
    Ok(sub_dir)
}

enum WorkItem {
    Dir(DirTask),
    Files(FileBatch),
}

fn unified_worker_loop(
    io: &SearchIo<'_>,
    root: &Path,
    s: &Session,
    q: &Query,
    shared: &ParallelState,
) {
    let mut buf = Vec::new();
    let mut child_dirs = Vec::new();
    let mut batch_files = Vec::new();
    let mut record_partial = |msg: String| shared.set_partial(msg);
    loop {
        if shared.aborted() {
            return;
        }
        if let Some(o) = stop(s) {
            shared.set_fatal(o, None);
            return;
        }
        let item = {
            let mut guard = shared.queue.lock().unwrap();
            loop {
                if shared.aborted() {
                    return;
                }
                // Drain content batches first when the backlog builds up so
                // pending FileBatch memory stays bounded without deadlocking.
                if guard.batches.len() >= 16 {
                    if let Some(batch) = guard.batches.pop_front() {
                        break Some(WorkItem::Files(batch));
                    }
                }
                if let Some(dir) = guard.dirs.pop() {
                    guard.active_dirs += 1;
                    break Some(WorkItem::Dir(dir));
                }
                if let Some(batch) = guard.batches.pop_front() {
                    break Some(WorkItem::Files(batch));
                }
                if guard.active_dirs == 0 {
                    guard.closed = true;
                    shared.ready.notify_all();
                    break None;
                }
                let (next, _) = shared
                    .ready
                    .wait_timeout(guard, Duration::from_millis(5))
                    .unwrap();
                guard = next;
                if let Some(o) = stop(s) {
                    shared.set_fatal(o, None);
                    return;
                }
            }
        };
        let Some(item) = item else {
            return;
        };
        match item {
            WorkItem::Files(batch) => {
                let sub_dir = batch.dir.as_deref();
                for task in &batch.files {
                    if shared.aborted() {
                        return;
                    }
                    match scan_content_file(io, sub_dir, task, s, q, &mut buf, &mut record_partial)
                    {
                        Ok(FileScanOutcome::Continue) => {}
                        Ok(FileScanOutcome::Stop(o, e)) => {
                            shared.set_fatal(o, e);
                            return;
                        }
                        Err(e) => {
                            shared.set_fatal("failed", Some(e.to_string()));
                            return;
                        }
                    }
                }
            }
            WorkItem::Dir(dir_task) => {
                child_dirs.clear();
                batch_files.clear();
                let res = process_dir_task(
                    io,
                    root,
                    s,
                    q,
                    shared,
                    dir_task,
                    &mut child_dirs,
                    &mut batch_files,
                );
                let mut guard = shared.queue.lock().unwrap();
                guard.active_dirs = guard.active_dirs.saturating_sub(1);
                match res {
                    Ok(sub_dir) => {
                        if !shared.aborted() {
                            let added_dirs = !child_dirs.is_empty();
                            guard.dirs.append(&mut child_dirs);
                            let mut added_batches = false;
                            if !batch_files.is_empty() {
                                let mut iter = batch_files.drain(..);
                                loop {
                                    let chunk: Vec<FileTask> = iter.by_ref().take(16).collect();
                                    if chunk.is_empty() {
                                        break;
                                    }
                                    guard.batches.push_back(FileBatch {
                                        dir: sub_dir.as_ref().map(Arc::clone),
                                        files: chunk,
                                    });
                                    added_batches = true;
                                }
                            }
                            if added_dirs || added_batches {
                                shared.ready.notify_all();
                            }
                        }
                    }
                    Err(e) => {
                        drop(guard);
                        shared.set_fatal("failed", Some(e.to_string()));
                        return;
                    }
                }
                if guard.dirs.is_empty() && guard.batches.is_empty() && guard.active_dirs == 0 {
                    guard.closed = true;
                    shared.ready.notify_all();
                }
            }
        }
    }
}

fn scan(
    dir: &Dir,
    base: &Path,
    root: &Path,
    s: &Session,
    q: &Query,
) -> Result<(&'static str, Option<String>)> {
    scan_io(&SearchIo::legacy(dir, base), root, s, q)
}
fn scan_io(
    io: &SearchIo<'_>,
    root: &Path,
    s: &Session,
    q: &Query,
) -> Result<(&'static str, Option<String>)> {
    if s.streaming {
        return scan_streaming(io, root, s, q);
    }
    let root_operand = io.operand(root)?;
    let meta = root_operand.metadata()?;
    if meta.is_file() {
        if let Some(o) = stop(s) {
            return Ok((o, None));
        }
        if root_operand.is_reparse(&meta)? {
            return Ok(("completed", None));
        }
        let rel = relative_to(root, root);
        if !q.explicit_file(&rel) {
            return Ok(("completed", None));
        }
        let mut partial = None;
        if q.filename.is_some() {
            let display = display_path(io.base, root);
            root_operand.verify()?;
            match commit_rows(s, [(format!("📁 {}", display.to_string_lossy()), true)]) {
                FileScanOutcome::Continue => {
                    if q.exact && q.early {
                        return Ok(("completed", None));
                    }
                }
                FileScanOutcome::Stop(o, e) => return Ok((o, e)),
            }
        } else {
            let mut buf = Vec::new();
            let task = FileTask {
                path: root.to_owned(),
                leaf: root.file_name().unwrap_or_default().to_owned(),
                known_regular: false,
            };
            let mut record_partial = |msg: String| partial = Some(msg);
            match scan_content_file(io, None, &task, s, q, &mut buf, &mut record_partial)? {
                FileScanOutcome::Continue => {}
                FileScanOutcome::Stop(o, e) => return Ok((o, e)),
            }
        }
        let (office_outcome, office_error) = scan_office(io, root, s, q)?;
        if !matches!(office_outcome, "completed" | "partial") {
            return Ok((office_outcome, office_error));
        }
        if let Some(e) = office_error {
            partial = Some(if let Some(previous) = partial {
                format!("{previous}; {e}")
            } else {
                e
            })
        }
        return Ok(if let Some(e) = partial {
            ("partial", Some(e))
        } else {
            ("completed", None)
        });
    }

    let mut partial = None;
    let mut ignore_count = 0;
    let mut parents = root
        .ancestors()
        .skip(1)
        .map(|p| {
            if p.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                p.to_owned()
            }
        })
        .collect::<Vec<_>>();
    parents.reverse();
    let mut repository = false;
    let mut parent_rules = IgnoreRules::new();
    if root != Path::new(".") {
        for p in parents {
            // A held root is a single leaf relative to its parent, which may be outside --allow-dir.
            #[cfg(any(target_os = "linux", windows))]
            if let Some(held) = &io.held
                && held
                    .context
                    .check_allowed(&held.resolved.parent_path)
                    .is_err()
            {
                continue;
            }
            // Only the canonical, pinned Windows root has a known direct parent.
            // Presence or an ambiguous lookup still requires the normal guarded read.
            #[cfg(windows)]
            if let Some(held) = &io.held
                && held.resolved.guard.is_direct_read()
                && [".git", ".gitignore", ".ignore", ".rgignore"]
                    .iter()
                    .all(|name| {
                        held.resolved
                            .parent
                            .symlink_metadata(name)
                            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                    })
            {
                continue;
            }
            repository |= repo_marker(io, &p, &mut parent_rules);
            extend_rules(
                io,
                &p,
                repository,
                &mut parent_rules,
                &mut partial,
                &mut ignore_count,
            );
        }
    }

    let worker_count = std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(2, 8)
        - 1;
    let shared = ParallelState::new(1, ignore_count);
    let root_task = DirTask {
        path: root.to_owned(),
        pinned_parent: None,
        hidden_parent: false,
        rules: Arc::new(parent_rules),
        depth: 0,
        repository,
    };

    // Process the root directory inline first: tiny single-directory searches
    // finish with zero thread spawns, while multi-directory trees fan out both
    // directory traversal (files + content) and content scanning across cores.
    let mut root_dirs = Vec::new();
    let mut root_files = Vec::new();
    let root_sub_dir = process_dir_task(
        io,
        root,
        s,
        q,
        &shared,
        root_task,
        &mut root_dirs,
        &mut root_files,
    )?;

    if !shared.aborted() {
        if root_dirs.is_empty() && root_files.len() < 8 {
            let mut inline_buf = Vec::new();
            let mut record_partial = |msg: String| shared.set_partial(msg);
            let dir_ref = root_sub_dir.as_deref();
            for task in &root_files {
                match scan_content_file(
                    io,
                    dir_ref,
                    task,
                    s,
                    q,
                    &mut inline_buf,
                    &mut record_partial,
                )? {
                    FileScanOutcome::Continue => {}
                    FileScanOutcome::Stop(o, e) => {
                        shared.set_fatal(o, e);
                        break;
                    }
                }
            }
        } else {
            {
                let mut guard = shared.queue.lock().unwrap();
                guard.dirs = root_dirs;
                if !root_files.is_empty() {
                    let chunk_size = if guard.dirs.is_empty() {
                        root_files.len().div_ceil(worker_count + 1).clamp(1, 16)
                    } else {
                        16
                    };
                    let mut iter = root_files.into_iter();
                    loop {
                        let chunk: Vec<FileTask> = iter.by_ref().take(chunk_size).collect();
                        if chunk.is_empty() {
                            break;
                        }
                        guard.batches.push_back(FileBatch {
                            dir: root_sub_dir.as_ref().map(Arc::clone),
                            files: chunk,
                        });
                    }
                }
            }
            std::thread::scope(|scope| {
                for _ in 0..worker_count {
                    let shared_ref = &shared;
                    scope.spawn(move || unified_worker_loop(io, root, s, q, shared_ref));
                }
                unified_worker_loop(io, root, s, q, &shared);
            });
        }
    }

    if let Some(o) = stop(s) {
        return Ok((o, None));
    }
    if let Some(fatal) = shared.fatal.into_inner().unwrap() {
        return Ok(fatal);
    }
    if let Some(worker_partial) = shared.partial.into_inner().unwrap() {
        partial = Some(worker_partial);
    }

    let (office_outcome, office_error) = scan_office(io, root, s, q)?;
    if !matches!(office_outcome, "completed" | "partial") {
        return Ok((office_outcome, office_error));
    }
    if let Some(e) = office_error {
        partial = Some(if let Some(previous) = partial {
            format!("{previous}; {e}")
        } else {
            e
        })
    }
    root_operand.verify()?;
    Ok(if let Some(e) = partial {
        ("partial", Some(e))
    } else {
        ("completed", None)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_bom_search_decoding_is_bounded_and_does_not_guess_binary() {
        fn with_utf16(text: &str, le: bool) -> Vec<u8> {
            let mut bytes = if le {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for u in text.encode_utf16() {
                bytes.extend(if le { u.to_le_bytes() } else { u.to_be_bytes() });
            }
            bytes
        }
        for le in [true, false] {
            let b = with_utf16("你好😀\r\nneedle", le);
            assert_eq!(searchable_text(&b).unwrap().unwrap(), "你好😀\r\nneedle");
            let b = with_utf16("a\0needle", le);
            assert!(searchable_text(&b).unwrap().is_none());
        }
        assert!(searchable_text(b"\0needle").unwrap().is_none());
        assert!(searchable_text(&[0xff, 0x00, b'x']).unwrap().is_none());
        assert_eq!(
            searchable_text(&[0xff, 0xfe, 0x00, 0xd8, b'a', 0, 1])
                .unwrap()
                .unwrap(),
            "�a�"
        );
        // A 1MiB source made of three-byte UTF8 BMP characters would decode
        // beyond the existing bound. Fail explicitly instead of expanding it.
        let mut large = vec![0xff, 0xfe];
        large.extend([0x2d, 0x4e].repeat(MAX_FILE / 2 - 1));
        assert_eq!(large.len(), MAX_FILE);
        assert!(searchable_text(&large).is_err());
    }

    #[test]
    fn utf8_search_bom_and_context_whitespace() {
        let bytes = b"\xef\xbb\xbfneedle";
        let text = searchable_text(bytes).unwrap().unwrap();
        assert!(matches!(text, std::borrow::Cow::Borrowed(_)));
        assert_eq!(text, "needle");
        for text in ["\u{feff}", "\u{feff}needle", "needle\u{feff}"] {
            let prefixed = format!("\u{feff}{text}");
            assert_eq!(searchable_text(prefixed.as_bytes()).unwrap().unwrap(), text);
        }
        assert_eq!(searchable_text(b"\xef\xbb\xbf").unwrap().unwrap(), "");
        assert!(searchable_text(b"\xef\xbb\xbf\0needle").unwrap().is_none());
        assert!(
            searchable_text(b"\xef\xbb\xbf\xffneedle")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            " \u{feff}alpha\u{feff} ".trim_matches(js_whitespace),
            "alpha"
        );
        assert_eq!(
            "\u{0085}beta\u{0085}".trim_matches(js_whitespace),
            "\u{0085}beta\u{0085}"
        );
    }
    #[test]
    fn shown_uses_utf16_display_limit_without_split_surrogate() {
        let emoji = "😀";
        assert_eq!(shown(&emoji.repeat(60)), format!("{}...", emoji.repeat(50)));
        assert_eq!(shown(&emoji.repeat(50)), emoji.repeat(50));
        let edge = format!("{}{}", "a".repeat(99), emoji);
        assert_eq!(shown(&edge), format!("{}...", "a".repeat(99)));
        assert_eq!(shown(&"中".repeat(101)), format!("{}...", "中".repeat(100)));
    }

    fn session(elapsed: Duration) -> Session {
        let now = Instant::now();
        Session {
            pattern: "test".into(),
            kind: "content".into(),
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            cancel: AtomicBool::new(false),
            started: now - elapsed,
            last_read: Mutex::new(now),
            time_ms: 10,
            max: 10,
            requested_max: 10,
            max_file_bytes: MAX_FILE,
            streaming: false,
            explicit_file_limit: false,
        }
    }

    #[test]
    fn streaming_search_pages_ack_retry_and_large_file() {
        let root = SyntheticRoot(
            std::env::temp_dir().join(format!("aic-streaming-search-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir_all(&root.0).unwrap();
        // >1 MiB input, >10k matches, >25k rows and >4 MiB rendered results.
        let line = format!("needle{}\n", "x".repeat(140));
        let count = 32_000usize;
        std::fs::write(root.0.join("large.txt"), line.repeat(count)).unwrap();
        std::fs::write(
            root.0.join("binary.txt"),
            format!("{}\0", line.repeat(10_000)),
        )
        .unwrap();
        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        let searches = Searches::new();
        let invoke = |name: &str, args: &Value| {
            searches.invoke(name, args, &dir, &root.0, Some(PathBuf::from(".")))
        };
        let start = invoke(
            "start_search",
            &json!({"pattern":"needle.*","searchType":"content",
            "contextLines":0,"streaming":true,"filePattern":"*.txt"}),
        );
        let id = start["structuredContent"]["sessionId"].as_str().unwrap();
        let mut offset = 0usize;
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            assert!(
                Instant::now() < deadline,
                "streaming search did not complete"
            );
            let args = json!({"sessionId":id,"offset":offset,"ackOffset":offset,"length":1024});
            let page = invoke("get_more_search_results", &args);
            assert_ne!(page["isError"], true, "{page}");
            let meta = &page["structuredContent"];
            let next = meta["nextOffset"].as_u64().unwrap() as usize;
            let returned = meta["returnedCount"].as_u64().unwrap() as usize;
            assert_eq!(next, offset + returned);
            assert_eq!(meta["firstAvailableOffset"], offset);
            if returned > 0 {
                let retry = invoke("get_more_search_results", &args);
                assert_eq!(retry["structuredContent"]["nextOffset"], next);
                assert_eq!(retry["structuredContent"]["returnedCount"], returned);
                let rows = page["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .lines()
                    .filter(|s| s.starts_with("📄"))
                    .collect::<Vec<_>>();
                let repeated = retry["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .lines()
                    .filter(|s| s.starts_with("📄"))
                    .collect::<Vec<_>>();
                assert_eq!(rows, repeated);
                for (i, row) in rows.iter().enumerate() {
                    assert!(
                        row.contains(&format!("large.txt:{} - ", offset + i + 1)),
                        "{row}"
                    );
                }
                assert_eq!(rows.len(), returned);
                offset = next;
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
            let current = searches.sessions.lock().unwrap()[id].clone();
            let state = current.state.lock().unwrap();
            assert!(state.rows.len() <= MAX_ROWS && state.bytes <= MAX_RESULT_BYTES);
            if meta["isComplete"] == true && meta["hasMoreResults"] == false {
                assert_eq!(meta["outcome"], "completed", "{page}");
                assert_eq!(meta["totalMatches"], count);
                assert_eq!(offset, count);
                break;
            }
        }
        // Only delivered rows can be acknowledged: no arbitrary future offset.
        let forged = invoke(
            "get_more_search_results",
            &json!({"sessionId":id,"offset":count+1,"ackOffset":count+1}),
        );
        assert_eq!(forged["isError"], true);
        let acked = invoke(
            "get_more_search_results",
            &json!({"sessionId":id,"offset":count,"ackOffset":count}),
        );
        assert_eq!(acked["structuredContent"]["firstAvailableOffset"], count);
        let stale = invoke(
            "get_more_search_results",
            &json!({"sessionId":id,"offset":0}),
        );
        assert_eq!(stale["isError"], true);
    }

    #[test]
    fn streaming_search_matches_legacy_context_encoding_and_explicit_limits() {
        let root = SyntheticRoot(
            std::env::temp_dir().join(format!("aic-streaming-parity-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir_all(&root.0).unwrap();
        let mut data = vec![0xff, 0xfe];
        for u in "first\n  needle 😀\nmid\nNEEDLE\nlast\n".encode_utf16() {
            data.extend(u.to_le_bytes());
        }
        std::fs::write(root.0.join("fixture.txt"), data).unwrap();
        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        for max in [1, 10] {
            let q = Query::parse(&json!({"contextLines":1}), "needle", "content").unwrap();
            let mut legacy = session(Duration::ZERO);
            legacy.time_ms = 5000;
            legacy.max = max;
            legacy.requested_max = max as u64;
            let mut streaming = session(Duration::ZERO);
            streaming.time_ms = 5000;
            streaming.streaming = true;
            streaming.max = max;
            streaming.requested_max = max as u64;
            assert_eq!(
                scan(&dir, &root.0, Path::new("fixture.txt"), &legacy, &q).unwrap(),
                scan(&dir, &root.0, Path::new("fixture.txt"), &streaming, &q).unwrap()
            );
            assert_eq!(
                legacy.state.lock().unwrap().rows,
                streaming.state.lock().unwrap().rows
            );
        }
        // Explicit configured file cap remains enforced, but a default
        // streaming session sees multi-MiB files with ordinary lines.
        std::fs::write(
            root.0.join("large.txt"),
            "plain\n".repeat(200_000) + "needle\n",
        )
        .unwrap();
        let q = Query::parse(&json!({"contextLines":0}), "needle", "content").unwrap();
        let mut streaming = session(Duration::ZERO);
        streaming.time_ms = 5000;
        streaming.streaming = true;
        streaming.explicit_file_limit = true;
        assert_eq!(
            scan(&dir, &root.0, Path::new("large.txt"), &streaming, &q)
                .unwrap()
                .0,
            "partial"
        );
        assert!(streaming.state.lock().unwrap().rows.is_empty());
        // Overlong regex input is explicit partial, not falsely completed.
        std::fs::write(
            root.0.join("long-line.txt"),
            "x".repeat(STREAM_LINE_BYTES + 1),
        )
        .unwrap();
        streaming.explicit_file_limit = false;
        streaming.started = Instant::now();
        assert_eq!(
            scan(&dir, &root.0, Path::new("long-line.txt"), &streaming, &q)
                .unwrap()
                .0,
            "partial"
        );
    }

    #[test]
    fn streaming_full_buffer_cancels_and_idle_expires() {
        let mut s = session(Duration::ZERO);
        s.streaming = true;
        s.time_ms = 0;
        s.max = usize::MAX;
        {
            let mut state = s.state.lock().unwrap();
            state.rows = vec!["x".repeat(MAX_RESULT_BYTES / 32); 32];
            state.bytes = MAX_RESULT_BYTES;
        }
        std::thread::scope(|scope| {
            let producer = scope.spawn(|| stream_push(&s, "more".into(), true, || Ok(())).unwrap());
            std::thread::sleep(Duration::from_millis(50));
            assert!(!producer.is_finished());
            s.cancel.store(true, Ordering::Release);
            s.changed.notify_all();
            assert!(matches!(
                producer.join().unwrap(),
                FileScanOutcome::Stop("stopped", None)
            ));
        });
        s.cancel.store(false, Ordering::Release);
        assert_eq!(
            stop_with_idle_age(&s, || MAX_SESSION_AGE - Duration::from_millis(1)),
            None
        );
        assert_eq!(
            stop_with_idle_age(&s, || MAX_SESSION_AGE),
            Some("idle_timeout")
        );
        assert_eq!(
            stop_with_idle_age(&s, || MAX_SESSION_AGE + Duration::from_millis(1)),
            Some("idle_timeout")
        );
    }

    #[test]
    #[ignore = "large filesystem integration fixture; run explicitly on an isolated ordinary-account worker"]
    fn streaming_search_large_directory_over_legacy_visit_cap() {
        let root = SyntheticRoot(
            std::env::temp_dir().join(format!("aic-streaming-large-tree-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir_all(&root.0).unwrap();
        for i in 0..MAX_VISITED + 1 {
            std::fs::File::create(root.0.join(format!("skip-{i:06}.bin"))).unwrap();
        }
        std::fs::write(root.0.join("wanted.txt"), "needle").unwrap();
        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        let mut s = session(Duration::ZERO);
        s.streaming = true;
        s.time_ms = 0;
        s.max = usize::MAX;
        s.requested_max = 0;
        let q = Query::parse(&json!({"earlyTermination":false}), "wanted.txt", "files").unwrap();
        assert_eq!(
            scan(&dir, &root.0, Path::new("."), &s, &q).unwrap(),
            ("completed", None)
        );
        assert_eq!(s.state.lock().unwrap().matches, 1);
    }

    #[test]
    fn stop_and_deadline_are_separate() {
        let s = session(Duration::from_secs(1));
        assert_eq!(stop(&s), Some("timed_out"));
        s.cancel.store(true, Ordering::Release);
        assert_eq!(stop(&s), Some("stopped"));
    }
    #[test]
    fn response_pages_fit_relay_even_with_control_characters() {
        let s = session(Duration::ZERO);
        for _ in 0..1000 {
            assert!(push(&s, "\u{0001}".repeat(1000), true));
        }
        let v = s.state.lock().unwrap();
        let a = answer("test", &s, &v, Some((0, 1000)), "");
        assert!(a["structuredContent"]["returnedCount"].as_u64().unwrap() < 1000);
        assert_eq!(a["structuredContent"]["hasMoreResults"], true);
        assert!(serde_json::to_vec(&a).unwrap().len() < 1024 * 1024);
        let b = answer("test", &s, &v, Some((-1000, 1)), "");
        assert_eq!(b["structuredContent"]["hasMoreResults"], false);
        assert!(
            b["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Tail narrowed")
        );
        assert!(serde_json::to_vec(&b).unwrap().len() < 1024 * 1024);
    }
    struct SyntheticRoot(PathBuf);
    impl Drop for SyntheticRoot {
        fn drop(&mut self) {
            // Only the unique synthetic test directory created below.
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn page(searches: &Searches, dir: &Dir, root: &Path, id: &str) -> Value {
        searches.invoke(
            "get_more_search_results",
            &json!({"sessionId":id,"offset":0,"length":100}),
            dir,
            root,
            None,
        )
    }
    fn completed_search(searches: &Searches, dir: &Dir, root: &Path) -> String {
        let start = searches.invoke(
            "start_search",
            &json!({"path":".","pattern":"needle.txt","searchType":"files",
                    "literalSearch":true,"earlyTermination":false}),
            dir,
            root,
            Some(PathBuf::from(".")),
        );
        assert_ne!(start["isError"], true, "{start}");
        let id = start["structuredContent"]["sessionId"]
            .as_str()
            .unwrap()
            .to_owned();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let result = page(searches, dir, root, &id);
            assert_ne!(result["isError"], true, "{result}");
            if result["structuredContent"]["isComplete"] == true {
                assert_eq!(result["structuredContent"]["outcome"], "completed");
                assert_eq!(result["structuredContent"]["totalResults"], 1);
                break;
            }
            assert!(Instant::now() < deadline, "worker never finished");
            std::thread::sleep(Duration::from_millis(2));
        }
        let stop_args = json!({"sessionId":id});
        let stopped = searches.invoke("stop_search", &stop_args, dir, root, None);
        assert_ne!(stopped["isError"], true, "{stopped}");
        assert!(
            stopped["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("terminated successfully")
        );
        id
    }
    #[test]
    fn pagination_null_is_invalid_without_refreshing_retention() {
        let name = format!("aic-search-{}", uuid::Uuid::new_v4());
        let root = SyntheticRoot(std::env::temp_dir().join(name));
        std::fs::create_dir(&root.0).unwrap();
        std::fs::write(root.0.join("needle.txt"), "synthetic fixture").unwrap();
        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        let searches = Searches::new();
        let id = completed_search(&searches, &dir, &root.0);
        let session = searches.sessions.lock().unwrap()[&id].clone();
        let last_read = Instant::now() - Duration::from_secs(1);
        *session.last_read.lock().unwrap() = last_read;
        for (args, message) in [
            (
                json!({"sessionId":id,"offset":null}),
                "offset must be integer",
            ),
            (
                json!({"sessionId":id,"length":null}),
                "length must be an integer",
            ),
            (
                json!({"sessionId":id,"offset":null,"length":null}),
                "offset must be integer",
            ),
        ] {
            let result = searches.invoke("get_more_search_results", &args, &dir, &root.0, None);
            assert_eq!(result["isError"], true);
            assert_eq!(result["content"][0]["text"], message);
            assert!(result.get("structuredContent").is_none());
            assert_eq!(*session.last_read.lock().unwrap(), last_read);
        }
        let default = searches.invoke(
            "get_more_search_results",
            &json!({"sessionId":id}),
            &dir,
            &root.0,
            None,
        );
        assert_eq!(default["structuredContent"]["returnedCount"], 1);
        assert!(*session.last_read.lock().unwrap() > last_read);
    }
    #[test]
    fn sustained_searches_evict_only_least_recently_read_completed_results() {
        let name = format!("aic-search-{}", uuid::Uuid::new_v4());
        let root = SyntheticRoot(std::env::temp_dir().join(name));
        std::fs::create_dir(&root.0).unwrap();
        std::fs::write(root.0.join("needle.txt"), "synthetic fixture").unwrap();
        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        let searches = Searches::new();
        let ids = (0..MAX_SESSIONS)
            .map(|_| completed_search(&searches, &dir, &root.0))
            .collect::<Vec<_>>();
        assert_eq!(searches.sessions.lock().unwrap().len(), MAX_SESSIONS);

        // Refresh the original oldest result: at capacity, admission must
        // retain this result and instead expire the next least-recently read.
        // Seed distinct recency times in this test so it is deterministic even
        // when the local monotonic clock has coarse resolution.
        {
            let sessions = searches.sessions.lock().unwrap();
            let now = Instant::now();
            for (i, id) in ids.iter().enumerate() {
                *sessions[id].last_read.lock().unwrap() =
                    now - Duration::from_millis((MAX_SESSIONS - i) as u64);
            }
        }
        assert_ne!(page(&searches, &dir, &root.0, &ids[0])["isError"], true);
        let newest = completed_search(&searches, &dir, &root.0);
        assert_ne!(page(&searches, &dir, &root.0, &ids[0])["isError"], true);
        let old = page(&searches, &dir, &root.0, &ids[1]);
        assert_eq!(old["isError"], true);
        assert!(
            old["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("expired or evicted")
        );
        assert_ne!(page(&searches, &dir, &root.0, &newest)["isError"], true);

        // This was formerly rejected on the 33rd admission. Exercise 128
        // real asynchronous, completed and explicitly stopped searches on
        // one long-lived instance with the same authorized root.
        let mut last = newest;
        for _ in MAX_SESSIONS + 1..128 {
            last = completed_search(&searches, &dir, &root.0);
            assert_eq!(searches.sessions.lock().unwrap().len(), MAX_SESSIONS);
        }
        assert_ne!(page(&searches, &dir, &root.0, &last)["isError"], true);
        searches.disconnect().unwrap();
        assert!(searches.sessions.lock().unwrap().is_empty());
    }
    #[test]
    fn capacity_never_evicts_an_unconfirmed_running_or_cancelling_worker() {
        let searches = Searches::new();
        let ids = (0..MAX_SESSIONS)
            .map(|i| format!("active-{i}"))
            .collect::<Vec<_>>();
        for id in &ids {
            searches
                .admit(id.clone(), Arc::new(session(Duration::ZERO)))
                .unwrap();
        }
        // Cancellation is not completion: the search can still hold resources.
        let cancelled = searches.sessions.lock().unwrap()[&ids[0]].clone();
        cancelled.cancel.store(true, Ordering::Release);
        assert!(
            searches
                .admit("overflow".into(), Arc::new(session(Duration::ZERO)))
                .is_err()
        );
        {
            let active = searches.sessions.lock().unwrap();
            assert_eq!(active.len(), MAX_SESSIONS);
            assert!(ids.iter().all(|id| active.contains_key(id)));
        }
        // Only after a worker publishes its confirmed final state is its slot
        // available; all other active workers remain in the table.
        {
            let mut state = cancelled.state.lock().unwrap();
            state.outcome = Some("stopped");
            state.ended = Some(Instant::now());
        }
        searches
            .admit("replacement".into(), Arc::new(session(Duration::ZERO)))
            .unwrap();
        let active = searches.sessions.lock().unwrap();
        assert_eq!(active.len(), MAX_SESSIONS);
        assert!(!active.contains_key(&ids[0]));
        assert!(active.contains_key("replacement"));
        assert!(ids[1..].iter().all(|id| active.contains_key(id)));
    }
    #[test]
    fn literal_prefilter_never_skips_a_line_match() {
        let fixtures = [
            "alpha\r\nNEEDLE\r\nbeta",
            "你好\nＫelvin\nKelvin",
            "a\r\nb\n",
            "a\nb",
            "",
            "no match",
            "[x].*?",
        ];
        for pattern in [
            "needle", "Kelvin", "你好", "a\nb", "a\r\nb", "[x].*?", "nomatch",
        ] {
            for insensitive in [false, true] {
                let q = Query::parse(
                    &json!({"literalSearch":true,"ignoreCase":insensitive}),
                    pattern,
                    "content",
                )
                .unwrap();
                for text in fixtures {
                    if q.literal_file_has_no_match(text) {
                        assert!(
                            !text
                                .lines()
                                .any(|line| q.regex.as_ref().unwrap().is_match(line)),
                            "false negative for {pattern:?} in {text:?}"
                        );
                    }
                }
            }
        }
        let q = Query::parse(&json!({"literalSearch":true}), "a\nb", "content").unwrap();
        assert!(!q.literal_file_has_no_match("a\nb"));
        assert!(
            !"a\nb"
                .lines()
                .any(|line| q.regex.as_ref().unwrap().is_match(line))
        );
        // The anchored multiline prefilter must retain a line match.
        let q = Query::parse(&json!({}), "^needle$", "content").unwrap();
        assert!(!q.literal_file_has_no_match("x\nneedle\ny"));
    }
    #[test]
    fn lf_terminated_search_lines_preserve_cr_and_raw_empty_match() {
        let text = "needle\r\nneedle\n\r\n\nneedle\r";
        let lines = text.split_inclusive('\n').collect::<Vec<_>>();
        assert_eq!(lines, ["needle\r\n", "needle\n", "\r\n", "\n", "needle\r"]);
        assert!("".split_inclusive('\n').next().is_none());
        assert_eq!("\n".split_inclusive('\n').collect::<Vec<_>>(), ["\n"]);
        let mut s = session(Duration::ZERO);
        s.time_ms = 5000;
        for (pattern, expected) in [
            ("^needle$", vec![(1, "needle")]),
            (r"^needle\r$", vec![(0, "needle\r"), (4, "needle\r")]),
            ("^$", vec![(3, "")]),
            ("$", vec![(0, ""), (1, ""), (2, ""), (3, ""), (4, "")]),
        ] {
            let re = Regex::new(pattern).unwrap();
            let matches = collect_line_matches(text, &lines, &re, None, 100, &s).unwrap();
            assert_eq!(matches, expected);
        }
        let re = Regex::new("needle").unwrap();
        assert_eq!(
            collect_line_matches(text, &lines, &re, Some(&re), 100, &s).unwrap(),
            collect_line_matches(text, &lines, &re, None, 100, &s).unwrap()
        );
    }
    #[test]
    fn sparse_literal_matches_equal_line_scans() {
        let mut fixtures = vec![
            String::from(""),
            String::from("\r\nneedle\r\n\r\nNEEDLE needle\nlast needle"),
            String::from("你好\nKelvin Kelvin\r\nx\rneedle\r\n\n"),
            String::from("a\r\nb\n[?] [x] needle\n"),
        ];
        fixtures.push(
            (0..1200)
                .map(|i| {
                    if i % 233 == 0 {
                        "needle needle\r\n"
                    } else {
                        "\r\n"
                    }
                })
                .collect(),
        );
        fixtures.push("needle needle\n".repeat(256));
        let s = session(Duration::ZERO);
        for pattern in ["needle", "Kelvin", "你好", "[?]", "a", "nomatch"] {
            for insensitive in [false, true] {
                for limit in [1, 3, 16, 17, 1000] {
                    // Reset timeout for each benchmark of the pure helper.
                    let mut s = session(Duration::ZERO);
                    s.time_ms = 5000;
                    let q = Query::parse(
                        &json!({"literalSearch":true,"ignoreCase":insensitive}),
                        pattern,
                        "content",
                    )
                    .unwrap();
                    assert!(q.single_line_literal);
                    let regex = q.regex.as_ref().unwrap();
                    for text in &fixtures {
                        let lines = text.split_inclusive('\n').collect::<Vec<_>>();
                        assert_eq!(
                            collect_line_matches(text, &lines, regex, Some(regex), limit, &s)
                                .unwrap(),
                            collect_line_matches(text, &lines, regex, None, limit, &s).unwrap(),
                            "pattern={pattern:?}, insensitive={insensitive}, limit={limit}"
                        );
                    }
                }
            }
        }
        let q = Query::parse(&json!({}), "needle", "content").unwrap();
        assert!(q.single_line_literal);
        assert!(q.literal_file_has_no_match("other text"));
        for pattern in [
            "",
            "^needle$",
            "x|y",
            "a\\nb",
            "a\nb",
            "a\rb",
            "\\bneedle\\b",
        ] {
            let q = Query::parse(&json!({}), pattern, "content").unwrap();
            assert!(!q.single_line_literal, "unsafe fast path: {pattern:?}");
        }
        s.cancel.store(true, Ordering::Release);
        let text = "needle";
        let lines = text.split_inclusive('\n').collect::<Vec<_>>();
        assert_eq!(
            collect_line_matches(
                text,
                &lines,
                q.regex.as_ref().unwrap(),
                q.regex.as_ref(),
                5,
                &s
            ),
            Err("stopped")
        );
    }
    #[test]
    fn anchored_literal_whole_search_matches_every_line_span() {
        let fragments = [
            "",
            "\r",
            "needle",
            "needle\r",
            "NEEDLE",
            "x\rneedle",
            "needle\rneedle",
            "Kelvin",
            "Kelvin\r",
            "KELVIN",
            "你好",
            "你好\r",
            "σ",
            "ς",
            "Σ\r",
            "a",
            "a\r",
            "prefix needle",
            "needle suffix",
            "\u{feff}needle",
        ];
        let mut texts = vec![String::new()];
        for a in fragments {
            for b in fragments {
                for suffix in ["", "\n"] {
                    texts.push(format!("{a}\n{b}{suffix}"));
                }
            }
        }
        texts.extend([
            "needle\r\n".repeat(300),
            format!("{}{}", "\n".repeat(112), "needle\r\n".repeat(300)),
            format!("{}{}", "\n".repeat(113), "needle\r\n".repeat(300)),
            "needle\n".to_string(),
            "needle".to_string(),
            (0..1500)
                .map(|i| {
                    if i % 317 == 0 {
                        "needle\r\n"
                    } else {
                        "nothing\r\n"
                    }
                })
                .collect(),
            "needle\r\nneedle\nneedle\r".to_string(),
            "Kelvin\nKelvin\r\nKELVIN".to_string(),
        ]);
        let spans = |text: &str, matches: Vec<(usize, &str)>| -> Vec<(usize, usize, usize)> {
            let base = text.as_ptr() as usize;
            matches
                .into_iter()
                .map(|(n, m)| (n, m.as_ptr() as usize - base, m.len()))
                .collect()
        };
        for token in ["needle", "Kelvin", "你好", "σ", "a", "nonmatch"] {
            for ending in ["", r"\r?"] {
                let pattern = format!("^{token}{ending}$");
                for insensitive in [true, false] {
                    let q = Query::parse(&json!({"ignoreCase":insensitive}), &pattern, "content")
                        .unwrap();
                    let original = q.regex.as_ref().unwrap();
                    let whole = q.anchored_whole.as_ref().unwrap();
                    assert!(!q.single_line_literal);
                    assert!(!original.is_match(""));
                    for text in &texts {
                        let lines = text.split_inclusive('\n').collect::<Vec<_>>();
                        let mut s = session(Duration::ZERO);
                        s.time_ms = 5000;
                        let all =
                            collect_line_matches(text, &lines, original, None, usize::MAX, &s)
                                .unwrap();
                        let a = spans(text, all);
                        let m = whole
                            .find_iter(text)
                            .map(|v| (v.start(), v.len()))
                            .collect::<Vec<_>>();
                        assert_eq!(
                            a.iter()
                                .map(|(_, start, len)| (*start, *len))
                                .collect::<Vec<_>>(),
                            m,
                            "pattern={pattern:?} text={text:?} insensitive={insensitive}"
                        );
                        assert!(a.iter().all(|(_, _, len)| *len > 0));
                        assert_eq!(q.literal_file_has_no_match(text), a.is_empty());
                        for limit in [1, 3, 16, 17, 129, 1000] {
                            let expected = spans(
                                text,
                                collect_line_matches(text, &lines, original, None, limit, &s)
                                    .unwrap(),
                            );
                            let actual = spans(
                                text,
                                collect_line_matches(
                                    text,
                                    &lines,
                                    original,
                                    Some(whole),
                                    limit,
                                    &s,
                                )
                                .unwrap(),
                            );
                            assert_eq!(actual, expected);
                            let actual = spans(
                                text,
                                anchored_prefix_matches(text, original, whole, limit, || stop(&s))
                                    .unwrap(),
                            );
                            assert_eq!(actual, expected);
                        }
                    }
                }
            }
        }
        for excluded in [
            "^$",
            "^a.*$",
            r"^a\d$",
            r"\Aneedle\z",
            "a|b",
            "^a|b$",
            "(?m)^a$",
            "^a\nb$",
            "^a\rb$",
            r"^\r?$",
        ] {
            assert!(
                anchored_literal_whole_regex(excluded, false).is_none(),
                "{excluded:?}"
            );
        }
        let q = Query::parse(&json!({"literalSearch":true}), "^needle$", "content").unwrap();
        assert!(q.anchored_whole.is_none());
        assert!(Query::parse(&json!({}), "^[$", "content").is_err());
        let q = Query::parse(&json!({}), "^needle$", "content").unwrap();
        let mut s = session(Duration::ZERO);
        s.time_ms = 5000;
        s.cancel.store(true, Ordering::Release);
        let text = "needle\nneedle";
        let lines = text.split_inclusive('\n').collect::<Vec<_>>();
        assert_eq!(
            collect_line_matches(
                text,
                &lines,
                q.regex.as_ref().unwrap(),
                q.whole_line_regex(),
                10,
                &s
            ),
            Err("stopped")
        );
    }
    #[test]
    fn anchored_prefix_cancels_between_sparse_matches() {
        let q = Query::parse(&json!({}), "^needle$", "content").unwrap();
        let text = format!("needle\n{}needle\n", "你好\r\n".repeat(25000));
        let mut s = session(Duration::ZERO);
        s.time_ms = 5000;
        let checks = std::cell::Cell::new(0);
        let result = anchored_prefix_matches(
            &text,
            q.regex.as_ref().unwrap(),
            q.anchored_whole.as_ref().unwrap(),
            100,
            || {
                let count = checks.get() + 1;
                checks.set(count);
                // First match has been collected, second whole-file find
                // has returned, but no rows may be committed after cancel.
                if count == 4 {
                    s.cancel.store(true, Ordering::Release);
                }
                stop(&s)
            },
        );
        assert_eq!(result, Err("stopped"));
        assert_eq!(checks.get(), 4);
        s.cancel.store(false, Ordering::Release);
        s.time_ms = 0;
        assert_eq!(
            anchored_prefix_matches(
                &text,
                q.regex.as_ref().unwrap(),
                q.anchored_whole.as_ref().unwrap(),
                100,
                || stop(&s),
            ),
            Err("timed_out")
        );
    }

    #[test]
    fn anchored_prefix_scan_preserves_result_caps() {
        let root = SyntheticRoot(
            std::env::temp_dir().join(format!("aic-anchored-caps-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir(&root.0).unwrap();
        std::fs::write(root.0.join("dense.txt"), "needle\n".repeat(MAX_MATCHES + 1)).unwrap();
        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        let args = json!({"contextLines":0,"ignoreCase":false,"filePattern":"*.txt"});
        let mut old = Query::parse(&args, "^needle$", "content").unwrap();
        old.anchored_whole = None;
        let q = Query::parse(&args, "^needle$", "content").unwrap();
        for (max, requested, pre_matches, pre_bytes, expected) in [
            (17, 17, 0, 0, ("max_results", None)),
            (17, 17, 7, 0, ("max_results", None)),
            (
                MAX_MATCHES,
                0,
                0,
                0,
                ("partial", Some("internal match limit reached".into())),
            ),
            (
                17,
                17,
                0,
                MAX_RESULT_BYTES - 1,
                ("partial", Some("internal result size limit reached".into())),
            ),
        ] {
            let run = |query: &Query| {
                let mut s = session(Duration::ZERO);
                s.time_ms = 5000;
                s.max = max;
                s.requested_max = requested;
                {
                    let mut v = s.state.lock().unwrap();
                    v.rows = vec!["previous fixture match".to_string(); pre_matches];
                    v.matches = pre_matches;
                    v.bytes = pre_bytes + v.rows.iter().map(String::len).sum::<usize>();
                }
                let outcome = scan(&dir, &root.0, Path::new("."), &s, query).unwrap();
                let v = s.state.into_inner().unwrap();
                (outcome, v.rows, v.bytes, v.matches)
            };
            let a = run(&old);
            let b = run(&q);
            assert_eq!(a.0, expected);
            assert_eq!(a.3, if pre_bytes == 0 { max } else { 0 });
            assert_eq!(a, b);
        }
    }

    #[test]
    fn anchored_literal_scan_preserves_full_context_termination_and_decoding() {
        let root = SyntheticRoot(
            std::env::temp_dir().join(format!("aic-anchored-search-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir(&root.0).unwrap();
        let body = "first\nneedle\r\n\nNEEDLE\nnear needle\nneedle\r\nend\nneedle";
        let mut bom = vec![0xef, 0xbb, 0xbf];
        bom.extend_from_slice(body.as_bytes());
        std::fs::write(root.0.join("utf8-bom.txt"), bom).unwrap();
        for (name, le) in [("utf16le.txt", true), ("utf16be.txt", false)] {
            let mut bytes = if le {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for unit in body.encode_utf16() {
                bytes.extend(if le {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            std::fs::write(root.0.join(name), bytes).unwrap();
        }
        std::fs::write(root.0.join("plain.txt"), body).unwrap();
        std::fs::write(root.0.join("binary.txt"), b"\0needle").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("plain.txt", root.0.join("link.txt")).unwrap();
        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        for context in [0, 1, 2, 5] {
            for max in [1, 3, 17, 100] {
                for pattern in ["^needle$", r"^needle\r?$"] {
                    let args =
                        json!({"ignoreCase":true,"contextLines":context,"filePattern":"*.txt"});
                    let mut old = Query::parse(&args, pattern, "content").unwrap();
                    old.anchored_whole = None;
                    let candidate = Query::parse(&args, pattern, "content").unwrap();
                    let mut a = session(Duration::ZERO);
                    a.time_ms = 5000;
                    a.max = max;
                    a.requested_max = max as u64;
                    let mut b = session(Duration::ZERO);
                    b.time_ms = 5000;
                    b.max = max;
                    b.requested_max = max as u64;
                    let ra = scan(&dir, &root.0, Path::new("."), &a, &old).unwrap();
                    let rb = scan(&dir, &root.0, Path::new("."), &b, &candidate).unwrap();
                    assert_eq!(ra, rb);
                    let a = a.state.lock().unwrap();
                    let b = b.state.lock().unwrap();
                    assert_eq!(a.rows, b.rows);
                    assert_eq!((a.bytes, a.matches), (b.bytes, b.matches));
                }
            }
        }
        let mut s = session(Duration::ZERO);
        s.time_ms = 5000;
        s.cancel.store(true, Ordering::Release);
        let q = Query::parse(&json!({}), "^needle$", "content").unwrap();
        assert_eq!(
            scan(&dir, &root.0, Path::new("."), &s, &q).unwrap().0,
            "stopped"
        );
    }

    #[test]
    fn literal_search_cancellation_is_not_reported_as_completion() {
        let root = SyntheticRoot(
            std::env::temp_dir().join(format!("aic-cancel-search-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir(&root.0).unwrap();
        std::fs::write(root.0.join("fixture.txt"), "no matching text").unwrap();
        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        let session = session(Duration::ZERO);
        session.cancel.store(true, Ordering::Release);
        let q = Query::parse(&json!({"literalSearch":true}), "needle", "content").unwrap();
        assert_eq!(
            scan(&dir, &root.0, Path::new("."), &session, &q).unwrap().0,
            "stopped"
        );
    }
    #[test]
    fn bounded_read_keeps_exact_limit_and_no_follow() {
        let root = SyntheticRoot(
            std::env::temp_dir().join(format!("aic-read-search-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir(&root.0).unwrap();
        std::fs::write(root.0.join("empty"), []).unwrap();
        std::fs::write(root.0.join("exact"), b"12345678").unwrap();
        std::fs::write(root.0.join("oversized"), b"123456789").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("exact", root.0.join("link")).unwrap();
        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        assert!(
            bounded_file(&dir, Path::new("empty"), 8)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            bounded_file(&dir, Path::new("exact"), 8).unwrap(),
            b"12345678"
        );
        assert!(bounded_file(&dir, Path::new("oversized"), 8).is_err());
        #[cfg(unix)]
        assert!(bounded_file(&dir, Path::new("link"), 8).is_err());
    }
    #[test]
    fn ordinary_negative_directory_filter_only_prunes_matching_directories() {
        for kind in ["content", "files"] {
            for (pattern, root, nested, upper) in [
                ("!vendor/", true, true, false),
                ("!/vendor/", true, false, false),
                ("!src/vendor/", false, true, false),
                ("!vendor", true, true, false),
                ("vendor/", false, false, false),
            ] {
                let q = Query::parse(
                    &json!({"filePattern":pattern,"ignoreCase":false}),
                    if kind == "files" { "*" } else { "needle" },
                    kind,
                )
                .unwrap();
                assert_eq!(q.prune_dir(Path::new("vendor")), root, "{kind} {pattern}");
                assert_eq!(
                    q.prune_dir(Path::new("src/vendor")),
                    nested,
                    "{kind} {pattern}"
                );
                assert_eq!(q.prune_dir(Path::new("Vendor")), upper, "{kind} {pattern}");
                assert!(!q.prune_dir(Path::new("vendored")));
                if pattern.starts_with('!') {
                    assert_eq!(
                        q.select(Path::new("keep/vendor"), false, false),
                        pattern != "!vendor",
                        "{kind} {pattern}"
                    );
                }
            }
            let q = Query::parse(
                &json!({"filePattern":"*.txt|!vendor/","ignoreCase":true}),
                if kind == "files" { "*" } else { "needle" },
                kind,
            )
            .unwrap();
            assert!(q.prune_dir(Path::new("vendor")));
            assert_eq!(q.prune_dir(Path::new("Vendor")), kind == "files");
            assert!(q.select(Path::new("keep/visible.txt"), false, false));
            assert!(!q.select(Path::new("keep/vendor"), false, false));
        }
        for unproven in ["vendor//", "./vendor/", "../vendor/", "a\\\\/"] {
            if let Ok(rule) = Rule::ordinary_filter(unproven, false, true) {
                assert!(rule.directory_exclusion.is_none(), "{unproven}");
            }
        }
        let q = Query::parse(
            &json!({"filePattern":"!vendor/|vendor","ignoreCase":false}),
            "needle",
            "content",
        )
        .unwrap();
        assert!(!q.prune_dir(Path::new("vendor")));
        let q = Query::parse(
            &json!({"filePattern":"vendor|!vendor/","ignoreCase":false}),
            "needle",
            "content",
        )
        .unwrap();
        assert!(q.prune_dir(Path::new("vendor")));
    }

    #[test]
    fn ordinary_wildcard_directory_exclusions_keep_file_matcher_and_scope() {
        let names = [
            "build",
            "build-cache",
            "src/build-debug",
            "BuildRelease",
            "rebuild",
            "node_modules",
            "src/node_modules",
            "src/deeper/node_modules",
            "other/Node_Modules",
        ];
        for kind in ["content", "files"] {
            for insensitive in [false, true] {
                let case_fold = kind == "files" && insensitive;
                for (pattern, expected) in [
                    (
                        "!build*/",
                        [
                            true, true, true, case_fold, false, false, false, false, false,
                        ],
                    ),
                    (
                        "!/build*/",
                        [
                            true, true, false, case_fold, false, false, false, false, false,
                        ],
                    ),
                    (
                        "!**/node_modules/",
                        [
                            false, false, false, false, false, true, true, true, case_fold,
                        ],
                    ),
                    (
                        "!src/**/node_modules/",
                        [false, false, false, false, false, false, true, true, false],
                    ),
                ] {
                    let q = Query::parse(
                        &json!({"filePattern":pattern,"ignoreCase":insensitive}),
                        if kind == "files" { "*" } else { "needle" },
                        kind,
                    )
                    .unwrap();
                    for (path, prune) in names.iter().zip(expected) {
                        assert_eq!(
                            q.prune_dir(Path::new(path)),
                            prune,
                            "{kind} {insensitive} {pattern} {path}"
                        );
                    }
                    assert!(q.select(Path::new("keep/build-cache"), false, false));
                    assert!(q.select(Path::new("keep/node_modules"), false, false));
                }
            }
        }
        for literal in [
            "build*/",
            "build?/",
            "src/**/build?/",
            "build/*-cache/",
            "build/ca*che/",
            "**/node_modules/",
            "src/**/node_modules/",
        ] {
            assert!(
                Rule::ordinary_filter(literal, false, true)
                    .unwrap()
                    .directory_exclusion
                    .is_some()
            );
            assert!(
                Rule::ordinary_filter(literal, false, false)
                    .unwrap()
                    .directory_exclusion
                    .is_none()
            );
        }
        // Deliberately outside this finite, independently verified syntax
        // scope: old validation/matcher still applies, not a new glob parser.
        for unproven in [
            "*/",
            "**/",
            "build/**/",
            "b**ld/",
            "b*u*ld/",
            "?/",
            "build??/",
            "build?*/",
            "src?/build/",
            "build[12]/",
            "build{1,2}/",
            "build//",
            "a\\\\/",
        ] {
            if let Ok(rule) = Rule::ordinary_filter(unproven, false, true) {
                assert!(rule.directory_exclusion.is_none(), "{unproven}");
            }
        }
    }

    #[test]
    fn ordinary_brace_directory_exclusion_only_prunes_matching_directories() {
        for kind in ["content", "files"] {
            for insensitive in [false, true] {
                for (pattern, root, nested) in [
                    ("!{build,dist}/", true, true),
                    ("!src/{build,dist}/", false, true),
                    ("!{tmp,cache}/", false, false),
                ] {
                    let q = Query::parse(
                        &json!({"filePattern":pattern,"ignoreCase":insensitive}),
                        if kind == "files" { "*" } else { "needle" },
                        kind,
                    )
                    .unwrap();
                    for name in ["build", "dist"] {
                        assert_eq!(q.prune_dir(Path::new(name)), root);
                        assert_eq!(q.prune_dir(Path::new(&format!("src/{name}"))), nested);
                        assert!(q.select(Path::new(&format!("loose/{name}")), false, false));
                    }
                    assert_eq!(
                        q.prune_dir(Path::new("BUILD")),
                        root && kind == "files" && insensitive
                    );
                    assert!(!q.prune_dir(Path::new("builds")));
                    assert!(!q.prune_dir(Path::new("src/dist-old")));
                }
            }
        }
        for pattern in ["{build,dist}/", "src/{build,dist}/"] {
            assert!(
                Rule::ordinary_filter(pattern, false, false)
                    .unwrap()
                    .directory_exclusion
                    .is_none()
            );
        }
        // Brace syntax outside the tested ordinary final component remains
        // on the existing matcher; validation still occurs in Rule::new.
        for pattern in [
            "/{build,dist}/",
            "{build,dist,cache}/",
            "build{1,2}/",
            "src*/{build,dist}/",
            "{build,dist}/cache/",
            "{build*,dist}/",
            "{build?,dist}/",
            "{build,}/",
            "{.,dist}/",
            "src//{build,dist}/",
        ] {
            if let Ok(rule) = Rule::ordinary_filter(pattern, false, true) {
                assert!(rule.directory_exclusion.is_none(), "{pattern}");
            }
        }
        for (pattern, expected) in [
            ("!{build,dist}/|build", false),
            ("build|!{build,dist}/", true),
        ] {
            let q = Query::parse(
                &json!({"filePattern":pattern,"ignoreCase":false}),
                "needle",
                "content",
            )
            .unwrap();
            assert_eq!(q.prune_dir(Path::new("build")), expected);
        }
    }

    #[test]
    fn ordinary_positive_file_question_matches_utf16_only_in_file_postfilter() {
        let names = [
            "a.txt",
            "é.txt",
            "中.txt",
            "😀.txt",
            "e\u{301}.txt",
            "中文.txt",
            "ab.txt",
            "abc.txt",
            "abcd.txt",
            "nested/中.txt",
            "nested/ab.txt",
        ];
        for (pattern, expected) in [
            (
                "?.txt",
                [
                    true, true, true, false, false, false, false, false, false, true, false,
                ],
            ),
            (
                "??.txt",
                [
                    false, false, false, true, true, true, true, false, false, false, true,
                ],
            ),
            (
                "???.txt",
                [
                    false, false, false, false, false, false, false, true, false, false, false,
                ],
            ),
            (
                "????.txt",
                [
                    false, false, false, false, false, false, false, false, true, false, false,
                ],
            ),
            (
                "nested/?.txt",
                [
                    false, false, false, false, false, false, false, false, false, true, false,
                ],
            ),
        ] {
            let q = Query::parse(
                &json!({"filePattern":pattern,"ignoreCase":false}),
                "*",
                "files",
            )
            .unwrap();
            for (name, expected) in names.iter().zip(expected) {
                assert_eq!(
                    q.select(Path::new(name), false, false),
                    expected,
                    "{pattern} {name}"
                );
                assert_eq!(
                    q.explicit_file(Path::new(name)),
                    expected,
                    "{pattern} {name}"
                );
            }
        }
        let q = Query::parse(
            &json!({"filePattern":"NESTED/?.TXT","ignoreCase":true}),
            "*",
            "files",
        )
        .unwrap();
        assert!(q.select(Path::new("nested/中.txt"), false, false));
        assert!(!q.select(Path::new("nested/中文.txt"), false, false));
        assert!(!q.select(Path::new("nested/sub/中.txt"), false, false));
        assert!(!q.select(Path::new("other/中.txt"), false, false));
        for (kind, pattern) in [
            ("files", "!?.txt"),
            ("content", "?.txt"),
            ("content", "!?.txt"),
            ("files", "*.txt"),
            ("files", "中.txt"),
            ("files", "*?.txt"),
            ("files", "[ab]?.txt"),
            ("files", "{a,b}?.txt"),
            ("files", "/?.txt"),
            ("files", "nested?/?.txt"),
            ("files", "nested//?.txt"),
            ("files", "../?.txt"),
            ("files", "?.txt/"),
            ("files", "nested/中?.txt"),
        ] {
            if let Ok(q) = Query::parse(
                &json!({"filePattern":pattern,"ignoreCase":false}),
                if kind == "files" { "*" } else { "needle" },
                kind,
            ) {
                assert!(
                    q.filters
                        .iter()
                        .all(|rule| rule.positive_file_question.is_none()),
                    "{kind} {pattern}"
                );
            }
        }
        let q = Query::parse(
            &json!({"filePattern":"??.txt","ignoreCase":false}),
            "*",
            "files",
        )
        .unwrap();
        let r = &q.filters[0];
        for name in [
            "ascii.txt",
            "a\né.txt",
            "a\ré.txt",
            "a\u{2028}é.txt",
            "a\u{2029}é.txt",
        ] {
            assert_eq!(
                r.matches_positive_file(Path::new(name)),
                r.matches(Path::new(name))
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let path = Path::new(std::ffi::OsStr::from_bytes(b"\xffa.txt"));
            assert_eq!(r.matches_positive_file(path), r.matches(path));
        }
    }

    #[test]
    fn ordinary_question_directory_exclusion_is_scoped_and_directory_only() {
        for kind in ["content", "files"] {
            for case in [false, true] {
                for (pattern, nested, deep) in [
                    ("!build?/", true, true),
                    ("!/build?/", false, false),
                    ("!src/**/build?/", true, true),
                ] {
                    let q = Query::parse(
                        &json!({"filePattern":pattern,"ignoreCase":case}),
                        if kind == "files" { "*" } else { "needle" },
                        kind,
                    )
                    .unwrap();
                    assert_eq!(q.prune_dir(Path::new("src/build1")), nested);
                    assert_eq!(q.prune_dir(Path::new("src/deep/build2")), deep);
                    assert_eq!(
                        q.prune_dir(Path::new("Build3")),
                        kind == "files" && case && pattern != "!src/**/build?/"
                    );
                    assert!(!q.prune_dir(Path::new("src/build")));
                    assert!(!q.prune_dir(Path::new("src/buildxy")));
                    assert!(q.select(Path::new("keep/build1"), false, false));
                }
            }
        }
    }

    #[test]
    fn bounded_ignore_bom_is_first_line_only() {
        let root = SyntheticRoot(
            std::env::temp_dir().join(format!("aic-ignore-bom-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir_all(&root.0).unwrap();
        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        for name in [".gitignore", ".ignore", ".rgignore"] {
            std::fs::write(
                root.0.join(name),
                "\u{feff}blocked.txt\nsecond.txt\n\u{feff}later.txt\n",
            )
            .unwrap();
            let rules = load_ignore(&dir, Path::new("."), name).unwrap().unwrap();
            for n in ["blocked.txt", "second.txt", "\u{feff}later.txt"] {
                assert!(rules.matched(Path::new(n), false).is_ignore());
            }
            for n in ["\u{feff}blocked.txt", "later.txt", "visible.txt"] {
                assert!(rules.matched(Path::new(n), false).is_none());
            }
            std::fs::write(root.0.join(name), "\u{feff}x\n".repeat(513)).unwrap();
            assert!(load_ignore(&dir, Path::new("."), name).is_err());
            std::fs::write(root.0.join(name), "x".repeat(64 * 1024 + 1)).unwrap();
            assert!(load_ignore(&dir, Path::new("."), name).is_err());
        }
    }

    #[test]
    fn ordinary_git_directory_boundary_preserves_pre_descent_prune_and_non_git_rules() {
        let root = SyntheticRoot(
            std::env::temp_dir().join(format!("aic-git-boundary-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir_all(root.0.join(".git")).unwrap();
        for name in ["nested", "blocked"] {
            std::fs::create_dir_all(root.0.join(name).join(".git")).unwrap();
        }
        std::fs::write(root.0.join(".gitignore"), "*.log\nblocked/\n").unwrap();
        std::fs::write(root.0.join(".ignore"), "skip.txt\n").unwrap();
        std::fs::write(root.0.join(".rgignore"), "rgskip.txt\n").unwrap();
        for name in [
            "outer.log",
            "nested/inner.log",
            "nested/skip.txt",
            "nested/rgskip.txt",
            "blocked/inner.log",
        ] {
            std::fs::write(root.0.join(name), "needle\n").unwrap();
        }
        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        let q = Query::parse(
            &json!({"literalSearch":true,"contextLines":0}),
            "needle",
            "content",
        )
        .unwrap();
        let mut s = session(Duration::ZERO);
        s.time_ms = 5000;
        assert_eq!(
            scan(&dir, &root.0, Path::new("."), &s, &q).unwrap().0,
            "completed"
        );
        let rows = &s.state.lock().unwrap().rows;
        assert_eq!(
            rows,
            &[format!(
                "📄 {}:1 - needle",
                root.0.join("nested").join("inner.log").display()
            )]
        );
    }

    #[test]
    fn query_argument_validation() {
        assert!(Query::parse(&json!({"contextLines":101}), "a", "content").is_err());
        assert!(Query::parse(&json!({"ignoreCase":"false"}), "a", "files").is_err());
        assert!(Query::parse(&json!({}), "[", "content").is_err());
    }

    #[test]
    fn bytes_prefilter_preserves_multiline_unicode_and_anchor_fallbacks() {
        assert!(!safe_for_multiline_prefilter(""));
        assert!(!safe_for_multiline_prefilter(r"\Aneedle"));
        assert!(!safe_for_multiline_prefilter(r"needle\z"));
        assert!(!safe_for_multiline_prefilter("(?-m)^needle$"));
        assert!(!safe_for_multiline_prefilter("(?i-m)needle"));
        assert!(safe_for_multiline_prefilter("^needle_[0-9]+$"));
        assert!(safe_for_multiline_prefilter("(?i)foo-bar"));

        let samples: &[&[u8]] = &[
            b"alpha\nNEEDLE_42\nomega\n",
            b"\xef\xbb\xbfNEEDLE_42\n",
            "你好\nKelvin_7\n".as_bytes(),
            b"\xff\xfeN\x00E\x00E\x00D\x00L\x00E\x00_\x004\x002\x00",
            b"\x00NEEDLE_42\n",
            b"no hit anywhere\n",
        ];
        for (pattern, literal, insensitive) in [
            ("NEEDLE_42", true, false),
            ("needle_42", true, true),
            ("kelvin_7", false, true),
            (r"^NEEDLE_[0-9]+$", false, false),
            (r"\Aneedle_42", false, true),
            ("(?-m)^needle_42$", false, true),
        ] {
            let q = Query::parse(
                &json!({"literalSearch":literal,"ignoreCase":insensitive}),
                pattern,
                "content",
            )
            .unwrap();
            let re = q.regex.as_ref().unwrap();
            for raw in samples {
                if q.raw_bytes_have_no_match(raw) {
                    if let Ok(Some(text)) = searchable_text(raw) {
                        assert!(
                            !text
                                .split_inclusive('\n')
                                .any(|line| re.is_match(line.strip_suffix('\n').unwrap_or(line))),
                            "bytes_prefilter false negative for {pattern:?} on {raw:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn parallel_content_scan_enforces_exact_max_results_and_ignores() {
        let root = SyntheticRoot(
            std::env::temp_dir().join(format!("aic-parallel-search-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir_all(root.0.join(".git")).unwrap();
        std::fs::write(root.0.join(".gitignore"), "ignored/\n").unwrap();
        std::fs::create_dir_all(root.0.join("ignored")).unwrap();
        std::fs::write(root.0.join("ignored/skip.txt"), "PAR_HIT_001\n").unwrap();
        for d in 0..6 {
            let sub = root.0.join(format!("dir_{d}"));
            std::fs::create_dir_all(&sub).unwrap();
            for f in 0..20 {
                let p = sub.join(format!("f_{f:02}.txt"));
                if f % 5 == 0 {
                    std::fs::write(p, format!("before\nPAR_HIT_{d}_{f}\nafter\n")).unwrap();
                } else {
                    std::fs::write(p, "plain text without match\n".repeat(40)).unwrap();
                }
            }
        }
        // Binary file with matching ASCII bytes must still be excluded.
        std::fs::write(root.0.join("dir_0/bin.txt"), b"\x00PAR_HIT_BIN\n").unwrap();
        // UTF-16LE file must still be decoded and matched.
        let mut utf16 = vec![0xff, 0xfe];
        for u in "PAR_HIT_UTF16\n".encode_utf16() {
            utf16.extend(u.to_le_bytes());
        }
        std::fs::write(root.0.join("dir_1/utf16.txt"), utf16).unwrap();

        let dir = Dir::open_ambient_dir(&root.0, cap_std::ambient_authority()).unwrap();
        // Total matching files: 6 * 4 = 24 + 1 UTF-16 = 25 matches.
        let q = Query::parse(&json!({"contextLines":1}), r"PAR_HIT_[A-Z0-9_]+", "content").unwrap();
        let mut full = session(Duration::ZERO);
        full.time_ms = 5000;
        full.max = 1000;
        full.requested_max = 0;
        assert_eq!(
            scan(&dir, &root.0, Path::new("."), &full, &q).unwrap(),
            ("completed", None)
        );
        let full_state = full.state.lock().unwrap();
        assert_eq!(full_state.matches, 25);
        assert!(full_state.rows.iter().any(|r| r.contains("utf16.txt")));
        assert!(!full_state.rows.iter().any(|r| r.contains("bin.txt")));
        assert!(!full_state.rows.iter().any(|r| r.contains("skip.txt")));

        // Capped search must stop at exact maxResults (7) across parallel workers.
        let mut capped_session = session(Duration::ZERO);
        capped_session.time_ms = 5000;
        capped_session.max = 7;
        capped_session.requested_max = 7;
        assert_eq!(
            scan(&dir, &root.0, Path::new("."), &capped_session, &q).unwrap(),
            ("max_results", None)
        );
        assert_eq!(capped_session.state.lock().unwrap().matches, 7);

        // Parallel filename search across subdirectories honors ignores, exact
        // early termination, and maxResults cap.
        let fq = Query::parse(&json!({}), "f_00.txt", "files").unwrap();
        let mut f_full = session(Duration::ZERO);
        f_full.time_ms = 5000;
        f_full.max = 1000;
        f_full.requested_max = 0;
        let fq_all =
            Query::parse(&json!({"earlyTermination": false}), "f_00.txt", "files").unwrap();
        assert_eq!(
            scan(&dir, &root.0, Path::new("."), &f_full, &fq_all).unwrap(),
            ("completed", None)
        );
        assert_eq!(f_full.state.lock().unwrap().matches, 6);

        let mut f_early = session(Duration::ZERO);
        f_early.time_ms = 5000;
        f_early.max = 1000;
        f_early.requested_max = 0;
        assert_eq!(
            scan(&dir, &root.0, Path::new("."), &f_early, &fq).unwrap(),
            ("completed", None)
        );
        assert_eq!(f_early.state.lock().unwrap().matches, 1);

        let mut f_cap = session(Duration::ZERO);
        f_cap.time_ms = 5000;
        f_cap.max = 3;
        f_cap.requested_max = 3;
        assert_eq!(
            scan(&dir, &root.0, Path::new("."), &f_cap, &fq_all).unwrap(),
            ("max_results", None)
        );
        assert_eq!(f_cap.state.lock().unwrap().matches, 3);
    }
}
