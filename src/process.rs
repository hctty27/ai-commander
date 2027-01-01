use crate::wire::{fail, ok};
pub use ai_commander_protocol::inventory::PROCESS_TOOLS;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    process::ExitStatus,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;
#[cfg(target_os = "linux")]
#[path = "command_policy/posix.rs"]
mod os_user_posix;
#[cfg(windows)]
#[path = "command_policy/windows.rs"]
mod os_user_windows;
#[cfg(target_os = "linux")]
type OsUserUnseen = os_user_posix::UnseenProgram;
#[cfg(windows)]
type OsUserUnseen = os_user_windows::UnseenProgram;

// Configuration advertises the canonical shell selected by the existing start path.
pub const DEFAULT_SHELL: &str = platform::SHELL;
pub const LOCAL_MAX_WAIT_MS: u64 = 50_000;
pub fn os_user_available_shells() -> Vec<&'static str> {
    platform::os_user_available_shells()
}
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn resolve_os_user_shell(shell: &str) -> Option<&'static str> {
    platform::resolve_os_user_shell(shell)
}

const MAX_OUTPUT: usize = 1024 * 1024;
const MAX_LINES: usize = 32768;
const MAX_LINE: usize = 32 * 1024;
const MAX_PAGE: usize = 128 * 1024;
const MAX_START_TRACE_EVENTS: usize = 128;
const MAX_WAIT_MS: u64 = 3000; // Remote contract: 3s, below relay's 10s ceiling.
pub(crate) const MAX_ACTIVE: usize = 16;
const MAX_COMPLETED: usize = 32;
const COMPLETED_AGE: Duration = Duration::from_secs(300);
mod scrollback;

#[derive(Default)]
struct StreamTail {
    text: String,
    bytes: u64,
    order: u64,
}
// An explicitly requested start diagnostic exists only for this start
// call's wait window. No independent trace storage or logging/telemetry is
// added; returned text follows the existing tool-response retention.
struct StartTraceEvent {
    order: u64,
    delta_ms: u128,
    stream: usize,
    units: usize,
    snippet: String,
}
struct StartTrace {
    started: Instant,
    first_ms: Option<u128>,
    last_ms: Option<u128>,
    events: Vec<StartTraceEvent>,
    omitted: usize,
}
impl StartTrace {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            first_ms: None,
            last_ms: None,
            events: Vec::new(),
            omitted: 0,
        }
    }
    fn record(&mut self, stream: usize, order: u64, text: &str) {
        let delta_ms = self.started.elapsed().as_millis();
        self.first_ms.get_or_insert(delta_ms);
        self.last_ms = Some(delta_ms);
        if self.events.len() >= MAX_START_TRACE_EVENTS {
            self.omitted = self.omitted.saturating_add(1);
            return;
        }
        // The original JavaScript length/snippet uses UTF-16 code units.
        // Keep a complete Unicode scalar if the boundary cuts a surrogate.
        let mut units = 0;
        let mut snippet = String::new();
        for ch in text.chars() {
            units += ch.len_utf16();
            if units > 50 {
                break;
            }
            if ch == '\n' {
                snippet.push_str("\\n");
            } else {
                snippet.push(ch);
            }
        }
        self.events.push(StartTraceEvent {
            order,
            delta_ms,
            stream,
            units: text.encode_utf16().count(),
            snippet,
        });
    }
    fn render(&self, exit: WaitExit, prompt: Option<(usize, u64)>) -> String {
        let reason = match exit {
            WaitExit::Finished => "process_exit",
            WaitExit::Predicate if prompt.is_some_and(|(stream, _)| stream == 0) => {
                "early_exit_quick_pattern"
            }
            WaitExit::Predicate => "early_exit_periodic_check",
            WaitExit::Timeout => "timeout",
        };
        self.render_details(
            reason,
            prompt.filter(|(stream, _)| exit == WaitExit::Predicate && *stream == 0),
            None,
        )
    }
    fn render_interaction(&self, exit: Option<WaitExit>, periodic_match: Option<usize>) -> String {
        let reason = match exit {
            None => "no_wait",
            Some(WaitExit::Finished) => "process_finished",
            Some(WaitExit::Predicate) => "early_exit_periodic_check",
            Some(WaitExit::Timeout) => "timeout",
        };
        self.render_details(reason, None, periodic_match)
    }
    fn observe_interaction(&mut self, b: &Buffer, position: &mut Snapshot) {
        let next = b.snapshot();
        if next.bytes == position.bytes {
            return;
        }
        let (new, _) = b.since(*position);
        *position = next;
        if !new.is_empty() {
            self.record(2, 0, &new);
        }
    }
    fn render_details(
        &self,
        reason: &str,
        prompt: Option<(usize, u64)>,
        periodic_match: Option<usize>,
    ) -> String {
        let mut msg = format!(
            "\n\n📊 Timing Information:\n  Exit Reason: {reason}\n  Total Duration: {}ms\n",
            self.started.elapsed().as_millis()
        );
        if let Some(first) = self.first_ms {
            msg += &format!("  Time to First Output: {first}ms\n");
            if let Some(last) = self.last_ms {
                msg += &format!("  Output Window: {}ms\n", last.saturating_sub(first));
            }
        }
        if !self.events.is_empty() {
            msg += &format!("\n  Output Events ({} total):\n", self.events.len());
            for (i, event) in self.events.iter().enumerate() {
                let source = match event.stream {
                    0 => "stdout",
                    1 => "stderr",
                    _ => "periodic_poll",
                };
                msg += &format!(
                    "    [{}] +{}ms | {source} | {}b",
                    i + 1,
                    event.delta_ms,
                    event.units,
                );
                if prompt == Some((0, event.order)) {
                    msg += " | 🎯 quick_pattern";
                } else if periodic_match == Some(i) && event.stream == 2 {
                    msg += " | 🎯 periodic_check";
                }
                msg += &format!("\n       \"{}\"\n", event.snippet);
            }
        }
        if self.omitted > 0 {
            msg += &format!(
                "  [Timing event limit reached: {} later events omitted. Retained raw output is available through read_process_output.]\n",
                self.omitted
            );
        }
        msg
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitExit {
    Finished,
    Predicate,
    Timeout,
}
struct Buffer {
    lines: VecDeque<String>,
    bytes: usize,
    evicted_lines: usize,
    evicted_bytes: u64,
    cursor: usize,
    last_open: Option<String>,
    streams: [StreamTail; 2],
    order: u64,
    readers: usize,
    read_error: bool,
    split_lines: usize,
    start_trace: Option<StartTrace>,
    scrollback: scrollback::Scrollback,
}
impl Default for Buffer {
    fn default() -> Self {
        Self {
            lines: VecDeque::from([String::new()]),
            bytes: 0,
            evicted_lines: 0,
            evicted_bytes: 0,
            cursor: 0,
            last_open: None,
            streams: Default::default(),
            order: 0,
            readers: 2,
            read_error: false,
            split_lines: 0,
            start_trace: None,
            scrollback: scrollback::Scrollback::default(),
        }
    }
}
struct AbsolutePage {
    text: String,
    from: u64,
    count: u64,
    next: u64,
    total: u64,
    first: u64,
    ranges: Value,
    gap: Option<(u64, u64)>,
    output_complete: bool,
    archive_status: &'static str,
}
struct Page {
    text: String,
    total: usize,
    from: usize,
    count: usize,
    remaining: usize,
    shortened: bool,
}
#[derive(Clone, Copy)]
struct Snapshot {
    bytes: u64,
    streams: [u64; 2],
}
fn prefix_boundary(s: &str, limit: usize) -> usize {
    let mut n = s.len().min(limit);
    while !s.is_char_boundary(n) {
        n -= 1
    }
    n
}
fn suffix_boundary(s: &str, limit: usize) -> usize {
    let mut n = s.len().saturating_sub(limit);
    while !s.is_char_boundary(n) {
        n += 1
    }
    n
}
impl Buffer {
    fn append(&mut self, stream: usize, text: &str) {
        if text.is_empty() {
            return;
        }
        self.order = self.order.saturating_add(1);
        if let Some(trace) = self.start_trace.as_mut() {
            trace.record(stream, self.order, text);
        }
        let tail = &mut self.streams[stream];
        tail.bytes = tail.bytes.saturating_add(text.len() as u64);
        tail.order = self.order;
        tail.text.push_str(text);
        let at = suffix_boundary(&tail.text, 4096);
        if at > 0 {
            tail.text.drain(..at);
        }
        for ch in text.chars() {
            if ch == '\n' {
                self.lines.push_back(String::new());
                self.bytes += 1;
            } else {
                if self.lines.back().unwrap().len() + ch.len_utf8() > MAX_LINE {
                    self.lines.push_back(String::new());
                    self.bytes += 1;
                    self.split_lines += 1;
                }
                self.lines.back_mut().unwrap().push(ch);
                self.bytes += ch.len_utf8();
            }
        }
        let mut evicted = Vec::new();
        while (self.bytes > MAX_OUTPUT || self.lines.len() > MAX_LINES) && self.lines.len() > 1 {
            let line = self.lines.pop_front().unwrap();
            let n = line.len() + 1;
            if self.scrollback.capture() {
                evicted.push(line);
            }
            self.bytes -= n;
            self.evicted_bytes = self.evicted_bytes.saturating_add(n as u64);
            self.evicted_lines = self.evicted_lines.saturating_add(1);
            if self.cursor == 0 {
                self.last_open = None
            } else {
                self.cursor -= 1
            }
        }
        self.scrollback.append(&evicted);
    }
    /// Stable global line offsets use closed lines only. At EOF the final
    /// non-newline-terminated line becomes stable too.
    fn absolute_total(&self) -> u64 {
        (self.evicted_lines as u64)
            .saturating_add(self.open_index() as u64)
            .saturating_add(u64::from(
                self.readers == 0 && !self.lines.back().unwrap().is_empty(),
            ))
    }
    fn absolute_page(&mut self, from: u64, length: usize) -> AbsolutePage {
        let total = self.absolute_total();
        let retained = self.evicted_lines as u64;
        let mut text = String::new();
        let mut count = 0u64;
        let mut next = from;
        let mut gap = None;
        if from < self.scrollback.lines() {
            if let Some((page, n)) = self.scrollback.read(from, length) {
                text = page;
                count = n;
                next = from.saturating_add(n);
            }
        } else if from >= retained && from < total {
            let desired = (total - from).min(length as u64) as usize;
            for line in self
                .lines
                .iter()
                .skip((from - retained) as usize)
                .take(desired)
            {
                if text.len() + line.len() + usize::from(count > 0) > MAX_PAGE {
                    break;
                }
                if count > 0 {
                    text.push('\n');
                }
                text.push_str(line);
                count += 1;
            }
            next = from.saturating_add(count);
        }
        let archived = self.scrollback.lines();
        if count == 0 && from >= archived && from < retained {
            // Archive may contain an earlier readable prefix, and the ring
            // a newer suffix. Do not assert the missing range is contiguous.
            gap = Some((from, retained));
            next = retained;
        }
        let mut ranges = Vec::with_capacity(2);
        if archived > 0 {
            ranges.push(json!({"start":0,"end":archived}));
        }
        if retained < total {
            ranges.push(json!({"start":retained,"end":total}));
        }
        AbsolutePage {
            text,
            from,
            count,
            next,
            total,
            first: if archived > 0 { 0 } else { retained },
            ranges: json!(ranges),
            gap,
            output_complete: self.readers == 0,
            archive_status: self.scrollback.status(),
        }
    }
    fn total(&self) -> usize {
        self.lines.len() - usize::from(self.lines.back().is_some_and(String::is_empty))
    }
    fn open_index(&self) -> usize {
        self.lines.len() - 1
    }
    fn open_unread(&self) -> bool {
        let open = self.lines.back().unwrap();
        !open.is_empty()
            && (self.cursor != self.open_index() || self.last_open.as_ref() != Some(open))
    }
    fn unread(&self) -> bool {
        self.open_index() > self.cursor || self.open_unread()
    }
    fn page(&mut self, offset: i64, length: usize) -> Page {
        let total = self.total();
        let readable = if offset == 0 {
            if self.open_unread() {
                self.lines.len()
            } else {
                self.open_index()
            }
        } else {
            total
        };
        let from = if offset < 0 {
            total.saturating_sub(offset.unsigned_abs().min(usize::MAX as u64) as usize)
        } else if offset == 0 {
            self.cursor
        } else {
            (offset as usize).min(total)
        };
        let desired = from.saturating_add(length).min(readable);
        let mut text = String::new();
        let mut count = 0;
        for line in self
            .lines
            .iter()
            .skip(from)
            .take(desired.saturating_sub(from))
        {
            let needed = line.len() + usize::from(count > 0);
            if text.len() + needed > MAX_PAGE {
                break;
            }
            if count > 0 {
                text.push('\n')
            }
            text.push_str(line);
            count += 1;
        }
        let end = from + count;
        if offset == 0 {
            if end == self.lines.len() {
                self.last_open = self.lines.back().cloned();
            }
            self.cursor = end.min(self.open_index());
        }
        Page {
            text,
            total,
            from,
            count,
            remaining: readable.saturating_sub(end),
            shortened: end < desired,
        }
    }
    fn snapshot(&self) -> Snapshot {
        Snapshot {
            bytes: self.evicted_bytes.saturating_add(self.bytes as u64),
            streams: [self.streams[0].bytes, self.streams[1].bytes],
        }
    }
    fn since(&self, snap: Snapshot) -> (String, bool) {
        let clipped = snap.bytes < self.evicted_bytes;
        let mut offset = snap
            .bytes
            .saturating_sub(self.evicted_bytes)
            .min(self.bytes as u64) as usize;
        let mut out = String::new();
        for (i, line) in self.lines.iter().enumerate() {
            let sep = i + 1 < self.lines.len();
            let len = line.len() + usize::from(sep);
            if offset >= len {
                offset -= len;
                continue;
            }
            let start = offset.min(line.len());
            let mut start = start;
            while !line.is_char_boundary(start) {
                start += 1
            }
            out.push_str(&line[start..]);
            if sep {
                out.push('\n')
            }
            offset = 0;
        }
        (out, clipped)
    }
    fn prompt(&self, since: Option<Snapshot>) -> bool {
        self.prompt_kind(since).is_some()
    }
    fn prompt_kind(&self, since: Option<Snapshot>) -> Option<&'static str> {
        let latest = self
            .streams
            .iter()
            .filter(|t| t.bytes > 0)
            .map(|t| t.order)
            .max()
            .unwrap_or(0);
        self.streams.iter().enumerate().find_map(|(i, t)| {
            if t.order != latest || t.bytes == 0 {
                return None;
            }
            let text = if let Some(s) = since {
                let n = t
                    .bytes
                    .saturating_sub(s.streams[i])
                    .min(t.text.len() as u64) as usize;
                &t.text[suffix_boundary(&t.text, n)..]
            } else {
                &t.text
            };
            if text.trim_matches(js_whitespace).is_empty() {
                None
            } else {
                find_prompt(text.rsplit('\n').next().unwrap_or(""))
            }
        })
    }
}
// Prompt/echo formatting follows frozen original v0.3.9's
// process-detection.ts. This affects only the interaction view; the original
// append-only retained output remains available through read_process_output.
const PROMPTS: &[&str] = &[
    ">>> ", "... ", "> ", "| ", "+ ", "julia> ", "       ", "$ ", "# ", "% ", "mysql> ", "    -> ",
    "=# ", "-# ", "redis> ", ">> ",
];
const LINE_END_PROMPTS: &[&str] = &[">>> ", "julia> ", "mysql> ", "redis> ", "$ ", "# ", "% "];
const REPL_PROMPTS: &[&str] = &[">>> ", "... ", ">> ", "> ", "| ", "+ "];
fn prompt_run(mut s: &str, prompts: &[&'static str]) -> (usize, usize, Option<&'static str>) {
    let original = s.len();
    let mut count = 0;
    let mut last = None;
    while let Some(p) = prompts.iter().copied().find(|p| s.starts_with(p)) {
        s = &s[p.len()..];
        count += 1;
        last = Some(p);
    }
    (original - s.len(), count, last)
}
fn shell_prompt_patterns() -> &'static [regex::Regex; 4] {
    static PATTERNS: std::sync::OnceLock<[regex::Regex; 4]> = std::sync::OnceLock::new();
    PATTERNS.get_or_init(|| {
        let powershell = r"PS [^<>|\n]*[\\/:][^<>|\n]*>>? ";
        let cmd = r#"[A-Za-z]:\\[^<>|"*?\n]*>"#;
        [
            regex::Regex::new(&format!("{powershell}$")).unwrap(),
            regex::Regex::new(&format!("^{cmd}$")).unwrap(),
            regex::Regex::new(&format!("^{powershell}")).unwrap(),
            regex::Regex::new(&format!("^{cmd}")).unwrap(),
        ]
    })
}
fn find_prompt(last: &str) -> Option<&'static str> {
    if !last.is_empty() && prompt_run(last, PROMPTS).0 == last.len() {
        // The original reports the first known suffix, not necessarily
        // the final token's spelling (for example >> is reported as >).
        return PROMPTS.iter().copied().find(|p| last.ends_with(p));
    }
    LINE_END_PROMPTS
        .iter()
        .copied()
        .find(|p| last.ends_with(p))
        .or_else(|| {
            let patterns = shell_prompt_patterns();
            (patterns[0].is_match(last) || patterns[1].is_match(last)).then_some("> ")
        })
}
#[cfg(test)]
fn is_prompt(text: &str) -> bool {
    !text.trim_matches(js_whitespace).is_empty()
        && find_prompt(text.rsplit('\n').next().unwrap_or("")).is_some()
}
fn prompts_at_start(line: &str) -> usize {
    let (_, count, _) = prompt_run(line, REPL_PROMPTS);
    if count > 0 {
        return count;
    }
    let patterns = shell_prompt_patterns();
    usize::from(patterns[2].is_match(line) || patterns[3].is_match(line))
}
// Match ECMAScript trim rather than treating a UTF-8 BOM as visible output.
fn js_whitespace(c: char) -> bool {
    matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' |
        '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' |
        '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}
fn input_lines(input: &str) -> impl Iterator<Item = &str> {
    input.strip_suffix('\n').unwrap_or(input).split('\n')
}
fn echo_line(lines: &[&str], index: usize, echo: &str, alone: bool) -> bool {
    if index >= lines.len().saturating_sub(1) {
        return false;
    }
    let line = lines[index].trim_end_matches(js_whitespace);
    let Some(before) = line.strip_suffix(echo) else {
        return false;
    };
    let before = before.trim_end_matches(js_whitespace);
    if alone {
        before.is_empty()
    } else {
        !before.is_empty()
            && (find_prompt(before).is_some() || find_prompt(&format!("{before} ")).is_some())
    }
}
fn remove_echo(output: &str, input: &str) -> (String, usize) {
    if input.is_empty() {
        return (output.to_owned(), 0);
    }
    let lines: Vec<_> = output.split('\n').collect();
    let mut echoes = vec![false; lines.len()];
    let mut next = 0;
    // Count once rather than rescanning for every input line. The original
    // always counts the same unchanged lines when the expected echo is absent.
    let lines_read: usize = lines.iter().map(|s| prompts_at_start(s)).sum();
    for (index, input_line) in input_lines(input).enumerate() {
        let echo = input_line.trim_matches(js_whitespace);
        if echo.is_empty() {
            continue;
        }
        let at = if index == 0 {
            echo_line(&lines, 0, echo, true).then_some(0)
        } else {
            (next..lines.len()).find(|j| echo_line(&lines, *j, echo, false))
        };
        let Some(at) = at else {
            if lines_read > index {
                return (output.to_owned(), 0);
            }
            break;
        };
        echoes[at] = true;
        next = at + 1;
    }
    let prompts = lines
        .iter()
        .zip(&echoes)
        .filter(|(_, remove)| **remove)
        .map(|(line, _)| prompts_at_start(line))
        .sum();
    let text = lines
        .iter()
        .zip(echoes)
        .filter_map(|(line, remove)| (!remove).then_some(*line))
        .collect::<Vec<_>>()
        .join("\n");
    (text, prompts)
}
fn remove_prompts(output: &str, printed: isize) -> String {
    let mut lines: Vec<_> = output.split('\n').collect();
    let last = lines.len() - 1;
    let mut left = printed;
    if find_prompt(lines[last]).is_some() {
        left -= prompts_at_start(lines[last]).max(1) as isize;
        if !lines[last].is_empty() && prompt_run(lines[last], REPL_PROMPTS).0 == lines[last].len() {
            lines[last] = "";
        }
    }
    let mut found = 0;
    let runs: Vec<_> = lines
        .iter()
        .enumerate()
        .map(|(i, line)| {
            if i == last {
                return 0;
            }
            let (length, count, _) = prompt_run(line, REPL_PROMPTS);
            found += count;
            length
        })
        .collect();
    if found as isize <= left {
        for (line, run) in lines.iter_mut().zip(runs) {
            *line = &line[run..];
        }
    }
    lines.join("\n").trim_matches(js_whitespace).to_owned()
}
fn clean_process_output(output: &str, input: &str, read_at_prompt: bool) -> String {
    let printed = if read_at_prompt {
        input_lines(input).count() as isize
    } else {
        0
    };
    let (without_echo, echoed_prompts) = remove_echo(output, input);
    let cleaned = remove_prompts(&without_echo, printed - echoed_prompts as isize);
    let last = output.rsplit('\n').next().unwrap_or("");
    let (n, _, token) = prompt_run(last, REPL_PROMPTS);
    let continuation =
        n == last.len() && token.is_some_and(|s| ["... ", "| ", ">> ", "+ "].contains(&s));
    if cleaned.is_empty() && without_echo != output && !continuation {
        remove_prompts(output, printed)
    } else {
        cleaned
    }
}
fn waiting_message(id: u32, prompt: &str) -> String {
    format!(
        "Process {id} is waiting for input (detected: \"{}\")",
        prompt.trim_matches(js_whitespace)
    )
}
struct Output {
    buffer: Mutex<Buffer>,
    changed: Condvar,
    closing: AtomicBool,
}
impl Output {
    fn new() -> Self {
        Self::new_for_process(false)
    }
    fn new_for_process(native: bool) -> Self {
        let mut buffer = Buffer::default();
        if native {
            buffer.scrollback = scrollback::Scrollback::native();
        }
        Self {
            buffer: Mutex::new(buffer),
            changed: Condvar::new(),
            closing: AtomicBool::new(false),
        }
    }
    fn drain_wait(&self) {
        let b = self.buffer.lock().unwrap();
        let _ = self
            .changed
            .wait_timeout_while(b, Duration::from_millis(150), |b| b.readers > 0)
            .unwrap();
    }
}
#[derive(Clone, Copy)]
struct End {
    status: ExitStatus,
    at: Instant,
}
struct ChildState {
    child: platform::OwnedChild,
    end: Option<End>,
}
struct Session {
    pid: u32,
    child: Mutex<ChildState>,
    output: Arc<Output>,
    started: Instant,
    interaction: Mutex<()>,
}
pub struct Processes {
    root: PathBuf,
    allowed: Vec<String>,
    review_commands: Vec<String>,
    sessions: Mutex<HashMap<u32, Arc<Session>>>,
    family_closed: AtomicBool,
    max_wait_ms: u64,
    os_user_home: Option<PathBuf>,
}

fn integer(args: &Value, key: &str, default: u64, max: u64) -> Result<u64> {
    if args[key].is_null() {
        return Ok(default);
    }
    let n = args[key]
        .as_u64()
        .with_context(|| format!("{key} must be a non-negative integer"))?;
    ensure!(n <= max, "{key} exceeds limit");
    Ok(n)
}
fn boolean(args: &Value, key: &str, default: bool) -> Result<bool> {
    if args[key].is_null() {
        return Ok(default);
    }
    args[key]
        .as_bool()
        .with_context(|| format!("{key} must be boolean"))
}
fn wait_fields(capped: bool, max_wait_ms: u64) -> Value {
    if capped {
        json!({"waitCapped":true,"waitLimitMs":max_wait_ms})
    } else {
        json!({"waitCapped":false})
    }
}
fn pid(a: &Value) -> Result<u32> {
    let p = a["pid"].as_u64().context("invalid PID")?;
    ensure!(p > 0 && p <= i32::MAX as u64, "invalid PID");
    Ok(p as u32)
}
fn response(text: String, facts: Value) -> Value {
    json!({"content":[{"type":"text","text":text}],"structuredContent":facts})
}
fn timing(begin: Instant, verbose: bool) -> String {
    if verbose {
        format!("\n\n📊 Timing: {}ms", begin.elapsed().as_millis())
    } else {
        String::new()
    }
}
fn decode_chunk(pending: &mut Vec<u8>, bytes: &[u8], end: bool) -> String {
    pending.extend_from_slice(bytes);
    let mut out = String::new();
    let mut i = 0;
    while i < pending.len() {
        match std::str::from_utf8(&pending[i..]) {
            Ok(s) => {
                out.push_str(s);
                i = pending.len()
            }
            Err(e) => {
                let n = e.valid_up_to();
                if n > 0 {
                    out.push_str(std::str::from_utf8(&pending[i..i + n]).unwrap());
                    i += n
                }
                if let Some(n) = e.error_len() {
                    out.push('\u{FFFD}');
                    i += n
                } else if end {
                    out.push('\u{FFFD}');
                    i = pending.len()
                } else {
                    break;
                }
            }
        }
    }
    pending.drain(..i);
    out
}
fn output_wait_interval(readers: usize, eof_at: &mut Option<Instant>, now: Instant) -> Duration {
    if readers == 0 {
        let first = *eof_at.get_or_insert(now);
        // Pipe EOF and leader exit can race. Check briefly at 1ms cadence
        // before resuming the normal 25ms cycle for a child that closed
        // both output streams but continues running.
        if now.saturating_duration_since(first) < Duration::from_millis(5) {
            return Duration::from_millis(1);
        }
    }
    Duration::from_millis(25)
}
impl Session {
    fn refresh(&self) -> Result<Option<End>> {
        let mut c = self.child.lock().unwrap();
        if c.end.is_some() {
            return Ok(c.end);
        }
        let Some(status) = c.child.poll_end()? else {
            return Ok(None);
        };
        // On Windows the owned Job has drained; also finish/cancel both
        // owned read operations before making the session eligible for eviction.
        #[cfg(windows)]
        {
            self.output.closing.store(true, Ordering::Release);
            self.output.changed.notify_all();
            if self.output.buffer.lock().unwrap().readers > 0 {
                return Ok(None);
            }
        }
        let end = End {
            status,
            at: Instant::now(),
        };
        c.end = Some(end);
        self.output.closing.store(true, Ordering::Release);
        self.output.changed.notify_all();
        Ok(Some(end))
    }
    fn stop(&self, grace: bool) -> Result<bool> {
        let _io = self.interaction.lock().unwrap();
        if self.refresh()?.is_some() {
            return Ok(false);
        }
        {
            // Keep the Child reserved and prevent the background reaper from
            // observing / reaping an exiting root during an explicit TERM
            // grace. Its existing unexpected-exit cleanup is intentionally
            // immediate, but explicit force_terminate must give children a
            // chance to complete legitimate TERM handlers as in the original.
            let mut c = self.child.lock().unwrap();
            if c.end.is_some() {
                return Ok(false);
            }
            c.child.request_stop(grace)?;
        }
        // Never block forever waiting for a process stuck in uninterruptible I/O.
        let hard_deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if self.refresh()?.is_some() {
                self.output.drain_wait();
                return Ok(true);
            }
            if Instant::now() >= hard_deadline {
                bail!(platform::STOP_UNCONFIRMED)
            }
            thread::sleep(Duration::from_millis(5))
        }
    }
    fn wait(
        &self,
        timeout: u64,
        max_wait_ms: u64,
        mut until: impl FnMut(&Buffer) -> bool,
    ) -> Result<(Option<End>, bool, WaitExit)> {
        let deadline = Instant::now() + Duration::from_millis(timeout.min(max_wait_ms));
        let mut eof_at = None;
        loop {
            if let Some(end) = self.refresh()? {
                self.output.drain_wait();
                return Ok((Some(end), false, WaitExit::Finished));
            }
            let b = self.output.buffer.lock().unwrap();
            if until(&b) {
                return Ok((None, false, WaitExit::Predicate));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok((None, timeout > max_wait_ms, WaitExit::Timeout));
            }
            let interval = output_wait_interval(b.readers, &mut eof_at, Instant::now());
            let _ = self
                .output
                .changed
                .wait_timeout(b, remaining.min(interval))
                .unwrap();
        }
    }
    fn send(&self, input: &str) -> Result<()> {
        ensure!(input.len() <= 65536, "input too large");
        ensure!(self.refresh()?.is_none(), "process has already exited");
        let mut bytes = input.as_bytes().to_vec();
        if !bytes.ends_with(b"\n") {
            bytes.push(b'\n')
        }
        let mut c = self.child.lock().unwrap();
        c.child.send(&bytes)
    }
}

impl Processes {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            allowed: vec![],
            review_commands: vec![],
            sessions: Mutex::new(HashMap::new()),
            family_closed: AtomicBool::new(false),
            max_wait_ms: MAX_WAIT_MS,
            os_user_home: None,
        }
    }
    pub fn with_max_wait_ms(mut self, max_wait_ms: u64) -> Self {
        self.max_wait_ms = max_wait_ms.max(1);
        self
    }
    pub fn with_os_user_home(mut self, home: PathBuf) -> Self {
        self.os_user_home = Some(home);
        self
    }
    pub fn set_allowed(&mut self, allowed: Vec<String>) {
        self.allowed = allowed
    }
    pub fn set_review_commands(&mut self, commands: Vec<String>) {
        self.review_commands = commands
    }
    /// Discard sessions from a closed transport. Keep the same authorized
    /// command set and capability root. Do not reconnect if a child could not
    /// be confirmed terminated; retain its ownership for Drop's final attempt.
    pub fn disconnect(&self) -> Result<()> {
        self.disconnect_owned(true)
    }
    /// Close only this authenticated family's admission before collecting
    /// its owned processes. Never tear down the process-global AST worker.
    pub(crate) fn close_family_admission(&self) {
        self.family_closed.store(true, Ordering::Release);
    }
    pub(crate) fn disconnect_family(&self) -> Result<()> {
        self.close_family_admission();
        self.disconnect_owned(false)
    }
    pub(crate) fn active_count(&self) -> usize {
        match self.sessions.try_lock() {
            Ok(sessions) => sessions
                .values()
                .filter(|s| match s.child.try_lock() {
                    Ok(child) => child.end.is_none(),
                    Err(_) => true,
                })
                .count(),
            Err(_) => MAX_ACTIVE,
        }
    }
    fn disconnect_owned(&self, shutdown_global: bool) -> Result<()> {
        let sessions = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let mut failure = None;
        for session in sessions {
            if let Err(e) = session.stop(false) {
                failure = Some(e);
            }
        }
        if let Some(e) = failure {
            return Err(e.context("owned process termination unconfirmed; reconnect refused"));
        }
        self.sessions.lock().unwrap().clear();
        #[cfg(windows)]
        if shutdown_global {
            platform::shutdown_ast_worker();
        }
        #[cfg(not(windows))]
        let _ = shutdown_global;
        Ok(())
    }
    pub fn is_allowed(&self) -> bool {
        !self.allowed.is_empty() || !self.review_commands.is_empty()
    }
    pub fn invoke(&self, name: &str, a: &Value, default_limit: u64) -> Value {
        self.handle(name, a, default_limit)
            .unwrap_or_else(|e| fail(format!("{e:#}")))
    }
    /// The authenticated relay calls this only with its owner-approved exact
    /// job. Local policy still decides which exact command is executable.
    pub(crate) fn invoke_reviewed_start(&self, a: &Value, default_limit: u64) -> Value {
        self.cleanup()
            .and_then(|_| self.start(a, default_limit, true))
            .unwrap_or_else(|e| fail(format!("{e:#}")))
    }
    fn handle(&self, name: &str, a: &Value, default_limit: u64) -> Result<Value> {
        self.cleanup()?;
        match name {
            "start_process" => self.start(a, default_limit, false),
            "read_process_output" => self.read(a, default_limit),
            "interact_with_process" => self.interact(a, default_limit),
            "list_sessions" => self.list(),
            "force_terminate" | "kill_process" => self.terminate(a, name),
            "list_processes" => self.system_list(),
            _ => bail!("unsupported process tool"),
        }
    }
    // Only the checked shared native kernel can construct this call after
    // the distinct remote grant or explicit local authority is verified.
    // Legacy exact-command policy stays separate.
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn invoke_os_user_core(
        &self,
        call: &crate::tools::CheckedNativeCall<'_>,
        default_limit: u64,
        default_shell: &str,
        extra_blocked: &[String],
    ) -> Value {
        self.invoke_os_user_checked_with_prefs(
            call.tool(),
            call.arguments(),
            default_limit,
            default_shell,
            extra_blocked,
        )
    }

    #[cfg(all(test, any(target_os = "linux", windows)))]
    fn invoke_os_user_checked(&self, name: &str, a: &Value, limit: u64) -> Value {
        self.invoke_os_user_checked_with_prefs(name, a, limit, platform::SHELL, &[])
    }

    #[cfg(any(target_os = "linux", windows))]
    fn invoke_os_user_checked_with_prefs(
        &self,
        name: &str,
        a: &Value,
        limit: u64,
        default_shell: &str,
        extra_blocked: &[String],
    ) -> Value {
        (|| -> Result<Value> {
            ensure!(
                self.allowed.is_empty() && self.review_commands.is_empty(),
                "legacy authority must not be mixed into the OS-account kernel"
            );
            ensure!(
                !self.family_closed.load(Ordering::Acquire),
                "runtime family admission closed"
            );
            self.cleanup()?;
            match name {
                "start_process" => {
                    let begin = Instant::now();
                    let command = a["command"].as_str().context("missing command")?;
                    ensure!(
                        command.trim() != "node:local",
                        "node:local is not supported by this native kernel"
                    );
                    let requested_shell = a["shell"].as_str().unwrap_or(default_shell);
                    let resolved_shell = platform::resolve_os_user_shell(requested_shell)
                        .context(platform::OS_USER_SHELL_ERROR)?;
                    let timeout = integer(a, "timeout_ms", 1000, u64::MAX)?;
                    let verbose = boolean(a, "verbose_timing", false)?;
                    let unseen = self.os_user_command_check_for_shell(
                        resolved_shell,
                        command,
                        extra_blocked,
                    )?;
                    let result = self.start_admitted(
                        command,
                        resolved_shell,
                        timeout,
                        verbose,
                        limit,
                        begin,
                        true,
                    )?;
                    Ok(Self::append_os_user_unseen(result, &unseen))
                }
                "interact_with_process" => {
                    // Frozen original sends raw owned stdin without a second
                    // grammar check. Unknown/shell-capable input is more
                    // conservative in this bounded native stage, so it
                    // cannot directly bypass a known blocked command.
                    let _owned = self.owned(pid(a)?)?;
                    let input = a["input"].as_str().context("missing input")?;
                    ensure!(
                        !input
                            .chars()
                            .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n')),
                        "interactive input contains unsupported control characters"
                    );
                    let unseen = if input.trim().is_empty() {
                        Vec::new()
                    } else {
                        self.os_user_command_check_for_shell(default_shell, input, extra_blocked)?
                    };
                    Ok(Self::append_os_user_unseen(
                        self.interact(a, limit)?,
                        &unseen,
                    ))
                }
                "read_process_output" => self.read(a, limit),
                "list_sessions" => self.list(),
                "list_processes" => {
                    #[cfg(windows)]
                    {
                        platform::system_list_os_user()
                    }
                    #[cfg(not(windows))]
                    {
                        self.system_list()
                    }
                }
                "force_terminate" | "kill_process" => self.terminate(a, name),
                _ => bail!("OS-account process tool not supported by verified native kernel"),
            }
        })()
        .unwrap_or_else(|e| fail(format!("{e:#}")))
    }

    #[cfg(any(target_os = "linux", windows))]
    fn os_user_command_check_for_shell(
        &self,
        shell: &str,
        command: &str,
        extra_blocked: &[String],
    ) -> Result<Vec<OsUserUnseen>> {
        use crate::local_policy::os_user::FROZEN_DEFAULT_BLOCKED_COMMANDS;
        #[cfg(target_os = "linux")]
        let _ = shell;
        #[cfg(target_os = "linux")]
        use os_user_posix::Verdict;
        #[cfg(windows)]
        use os_user_windows::Verdict;
        let mut combined: Vec<&str> = Vec::new();
        let blocks: &[&str] = if extra_blocked.is_empty() {
            FROZEN_DEFAULT_BLOCKED_COMMANDS
        } else {
            combined.reserve(FROZEN_DEFAULT_BLOCKED_COMMANDS.len() + extra_blocked.len());
            combined.extend_from_slice(FROZEN_DEFAULT_BLOCKED_COMMANDS);
            combined.extend(extra_blocked.iter().map(String::as_str));
            &combined
        };
        #[cfg(target_os = "linux")]
        let verdict = os_user_posix::inspect_posix(command, blocks);
        #[cfg(windows)]
        let verdict = if shell.eq_ignore_ascii_case("cmd.exe") {
            os_user_windows::inspect_cmd(command, blocks)
        } else {
            let ast = platform::parse_os_user_command(&self.root, command)?;
            os_user_windows::inspect_powershell(command, &ast, blocks)
        };
        match verdict {
            Verdict::Allowed => Ok(Vec::new()),
            Verdict::Unseen(programs) => Ok(programs),
            Verdict::Blocked(rule) => {
                bail!("Command not allowed: \"{rule}\" is in the blockedCommands setting.")
            }
            Verdict::Failed => bail!(
                "Command not allowed: the check for blocked commands failed, so nothing was run."
            ),
            Verdict::Unsupported => bail!(
                "Command syntax is not yet supported by the bounded native parser; nothing ran."
            ),
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    fn append_os_user_unseen(mut result: Value, unseen: &[OsUserUnseen]) -> Value {
        if unseen.is_empty() {
            return result;
        }
        let mut text = result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        text.push_str("\n\n");
        for (index, item) in unseen.iter().enumerate() {
            if index != 0 {
                text.push('\n');
            }
            if item.in_file {
                text.push_str(&format!("Note: the blocklist could not check the commands in {}, because they are in that file, not in this command.",item.what));
            } else {
                text.push_str(&format!("Note: the blocklist could not check the program this command runs ({}), because it is only known when the command runs.",item.what));
            }
        }
        result["content"][0]["text"] = json!(text);
        result["structuredContent"]["unseenPrograms"] = json!(
            unseen
                .iter()
                .map(|item| json!({"what":item.what,"inFile":item.in_file}))
                .collect::<Vec<_>>()
        );
        result
    }

    /// A signed update may not stop a live owned remote child. An
    /// unconfirmed child state is busy (fail closed), not permission to exit.
    pub(crate) fn busy_for_update(&self) -> bool {
        self.sessions_snapshot()
            .iter()
            .any(|s| !matches!(s.refresh(), Ok(Some(_))))
    }
    // A completed process still owns its readable output until normal
    // retention expiry. Planned v2 handoff must not destroy that handle.
    pub(crate) fn retains_for_handoff(&self) -> bool {
        self.cleanup().is_err() || !self.sessions_snapshot().is_empty()
    }
    fn sessions_snapshot(&self) -> Vec<Arc<Session>> {
        self.sessions.lock().unwrap().values().cloned().collect()
    }
    fn cleanup(&self) -> Result<()> {
        let mut ended = vec![];
        for s in self.sessions_snapshot() {
            if let Some(end) = s.refresh()? {
                ended.push((s.pid, end.at, s));
            }
        }
        ended.sort_by_key(|(_, at, _)| *at);
        let extra = ended.len().saturating_sub(MAX_COMPLETED);
        let mut m = self.sessions.lock().unwrap();
        for (i, (pid, at, s)) in ended.into_iter().enumerate() {
            if (i < extra || at.elapsed() >= COMPLETED_AGE)
                && m.get(&pid).is_some_and(|current| Arc::ptr_eq(current, &s))
            {
                m.remove(&pid);
            }
        }
        Ok(())
    }
    fn owned(&self, id: u32) -> Result<Arc<Session>> {
        self.sessions
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .with_context(|| format!("No session found for PID {id}"))
    }
    fn start(&self, a: &Value, limit: u64, review_once: bool) -> Result<Value> {
        let begin = Instant::now();
        let cmd = a["command"].as_str().context("missing command")?;
        ensure!(cmd.len() <= 65536, "command too large");
        let local_review = self.review_commands.iter().any(|c| c == cmd);
        ensure!(
            local_review || self.allowed.iter().any(|c| c == cmd),
            "command not approved in the local preview allowlist"
        );
        ensure!(
            cmd.trim() != "node:local",
            "node:local requires the original Node runtime and is not supported in this Rust preview"
        );
        let shell = a["shell"].as_str().unwrap_or(platform::SHELL);
        ensure!(platform::shell_supported(shell), platform::SHELL_ERROR);
        let timeout = integer(a, "timeout_ms", 1000, u64::MAX)?;
        let verbose = boolean(a, "verbose_timing", false)?;
        // If a policy is constructed outside the CLI parser with both
        // lists containing the same command, review-only still wins.
        // Invalid shell/settings fail before bothering the owner.
        if local_review && !review_once {
            return Ok(json!({
                "isError":true,
                "content":[{"type":"text","text":"Command requires one-time owner approval under device-local policy. Call review_device_call with the exact original start_process arguments. Nothing ran. Wait for the owner; do not retry the command."}],
                "structuredContent":{"blocked":true,"review_required":true,"command":cmd}
            }));
        }
        self.start_admitted(cmd, shell, timeout, verbose, limit, begin, false)
    }

    // Private common lifecycle; callers must complete their own local
    // authorization before entering. The existing legacy path above retains
    // exactly its original gate and one-time review semantics.
    #[allow(clippy::too_many_arguments)]
    fn start_admitted(
        &self,
        cmd: &str,
        shell: &str,
        timeout: u64,
        verbose: bool,
        limit: u64,
        begin: Instant,
        os_user: bool,
    ) -> Result<Value> {
        let mut m = self.sessions.lock().unwrap();
        ensure!(
            !self.family_closed.load(Ordering::Acquire),
            "runtime family admission closed"
        );
        let active = m
            .values()
            .filter(|s| s.child.lock().unwrap().end.is_none())
            .count();
        ensure!(active < MAX_ACTIVE, "active session limit reached");
        let platform::Spawned {
            child,
            id,
            stdout,
            stderr,
        } = if os_user {
            let home = self.os_user_home.as_deref().unwrap_or(&self.root);
            platform::spawn_os_user(&self.root, home, shell, cmd)?
        } else {
            platform::spawn(&self.root, cmd)?
        };
        #[cfg(windows)]
        let mut wait_exit = child.exit_waiter();
        let output = Arc::new(Output::new_for_process(os_user));
        let s = Arc::new(Session {
            pid: id,
            child: Mutex::new(ChildState { child, end: None }),
            output: output.clone(),
            started: begin,
            interaction: Mutex::new(()),
        });
        m.insert(id, s.clone());
        drop(m);
        if verbose {
            output.buffer.lock().unwrap().start_trace = Some(StartTrace::new());
        }
        platform::spawn_reader(stdout, output.clone(), 0);
        platform::spawn_reader(stderr, output, 1);
        // Reap an exited command even when the client never polls again.
        // The weak reference cannot keep an abandoned session alive.
        let weak = Arc::downgrade(&s);
        thread::spawn(move || {
            loop {
                let Some(session) = weak.upgrade() else { break };
                if session.refresh().is_ok_and(|end| end.is_some()) {
                    break;
                }
                drop(session);
                #[cfg(windows)]
                if let Some(wait) = &wait_exit {
                    // Root exit wakes the reaper, but only refresh can confirm Job and pipe drain.
                    match wait() {
                        Ok(false) => continue,
                        Ok(true) => {
                            wait_exit = None;
                            continue;
                        }
                        Err(_) => wait_exit = None,
                    }
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        let observed_prompt = std::cell::Cell::new(None);
        let waiting = s.wait(timeout, self.max_wait_ms, |b| {
            let prompt = b.prompt(None);
            if verbose && prompt {
                let latest = b
                    .streams
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, tail)| tail.order);
                if let Some((stream, tail)) = latest {
                    observed_prompt.set(Some((stream, tail.order)));
                }
            }
            prompt
        });
        let mut b = s.output.buffer.lock().unwrap();
        // Drop the trace even on a failed wait: no later interaction keeps
        // collecting a start call's diagnostic events.
        let trace = b.start_trace.take();
        let (end, capped, exit) = waiting?;
        let (all, clipped) = b.since(Snapshot {
            bytes: 0,
            streams: [0, 0],
        });
        let (shown, total, shown_lines, short) = limit_text(&all, limit as usize);
        let state = if end.is_some() {
            "finished"
        } else if b.prompt(None) {
            "waiting_for_input"
        } else {
            "running"
        };
        let status = if end.is_some() {
            format!("\n✅ Process {id} has finished execution")
        } else if let Some(prompt) = b.prompt_kind(None) {
            format!("\n🔄 {}", waiting_message(id, prompt))
        } else {
            "\n⏳ Process is running. Use read_process_output to get more output.".into()
        };
        let mut text = format!(
            "Process started with PID {id} (shell: {})\nInitial output:\n{shown}{status}",
            shell
        );
        if clipped || short {
            text += &format!(
                "\n⚠️ Output truncated: showing {shown_lines} of {total} retained lines. Use read_process_output with offset/length."
            )
        }
        text += &buffer_warning(&b);
        if let Some(trace) = trace {
            text += &trace.render(exit, observed_prompt.get());
        }
        let mut facts = json!({"pid":id,"shell":shell,"status":state});
        facts.as_object_mut().unwrap().extend(
            wait_fields(capped, self.max_wait_ms)
                .as_object()
                .unwrap()
                .clone(),
        );
        Ok(response(text, facts))
    }
    fn read(&self, a: &Value, default_limit: u64) -> Result<Value> {
        let begin = Instant::now();
        let id = pid(a)?;
        let s = self.owned(id)?;
        // Optional arguments default only when absent. Invalid reads must not
        // consume an owned session's incremental output cursor.
        ensure!(
            !a.get("timeout_ms").is_some_and(Value::is_null),
            "timeout_ms must be a non-negative integer"
        );
        let timeout = integer(a, "timeout_ms", 5000, u64::MAX)?;
        let offset = match a.get("offset") {
            None => 0,
            Some(value) => value.as_i64().context("offset must be an integer")?,
        };
        ensure!(
            !a.get("length").is_some_and(Value::is_null),
            "length must be a non-negative integer"
        );
        let length = integer(a, "length", default_limit, 10000)? as usize;
        ensure!(
            !a.get("verbose_timing").is_some_and(Value::is_null),
            "verbose_timing must be boolean"
        );
        let verbose = boolean(a, "verbose_timing", false)?;
        if let Some(absolute) = a.get("absoluteOffset") {
            ensure!(
                a.get("offset").is_none(),
                "absoluteOffset and legacy offset are mutually exclusive"
            );
            let absolute = absolute
                .as_u64()
                .context("absoluteOffset must be a non-negative integer")?;
            ensure!(
                s.output.buffer.lock().unwrap().scrollback.enabled(),
                "absoluteOffset is available only for native process sessions"
            );
            let pending = absolute >= s.output.buffer.lock().unwrap().absolute_total();
            let (end, capped) = if pending && length > 0 {
                let (end, capped, _) =
                    s.wait(timeout, self.max_wait_ms, |b| b.absolute_total() > absolute)?;
                (end, capped)
            } else {
                (s.refresh()?, false)
            };
            if end.is_some() {
                s.output.drain_wait()
            }
            let mut b = s.output.buffer.lock().unwrap();
            let p = b.absolute_page(absolute, length);
            let mut text = format!(
                "[Reading {} closed lines from absolute line {} ({} closed lines total)]",
                p.count, p.from, p.total
            );
            if let Some((start, end)) = p.gap {
                text += &format!(
                    "\n[WARNING: absolute lines {start}..{end} unavailable; next available offset {end}.]"
                );
            }
            if p.archive_status == "unavailable" {
                text += "\n[WARNING: private scrollback unavailable or disk pressure reached; only the listed available ranges can be read.]";
            }
            if b.split_lines > 0 {
                text += "\n[WARNING: long output lines were split at the per-line limit.]";
            }
            if b.read_error {
                text += "\n[WARNING: an output pipe could not be fully read.]";
            }
            text += "\n\n";
            text += if p.count == 0 {
                "(No closed output in requested range)"
            } else {
                &p.text
            };
            if let Some(end) = end {
                text += &format!(
                    "\n✅ Process completed with {} (runtime: {:.2}s)",
                    platform::ending(end.status),
                    end.at.saturating_duration_since(s.started).as_secs_f64()
                );
            } else if let Some(prompt) = b.prompt_kind(None) {
                text += &format!("\n🔄 {}", waiting_message(id, prompt));
            }
            text += &timing(begin, verbose);
            let mut facts = json!({"pid":id,"absoluteOffset":p.from,"firstAvailableOffset":p.first,"nextAbsoluteOffset":p.next,"availableRanges":p.ranges,"totalClosedLines":p.total,"shownLines":p.count,"outputComplete":p.output_complete,"archiveStatus":p.archive_status});
            if let Some((start, end)) = p.gap {
                facts["gap"] = json!({"start":start,"end":end});
            }
            facts.as_object_mut().unwrap().extend(
                wait_fields(capped, self.max_wait_ms)
                    .as_object()
                    .unwrap()
                    .clone(),
            );
            return Ok(response(text, facts));
        }
        let end = if offset == 0 {
            s.wait(timeout, self.max_wait_ms, |b| b.unread())?.0
        } else {
            s.refresh()?
        };
        if end.is_some() {
            s.output.drain_wait()
        }
        let mut b = s.output.buffer.lock().unwrap();
        let p = b.page(offset, length);
        let mut text = if offset < 0 {
            format!(
                "[Reading last {} lines (total: {} lines)]",
                p.count, p.total
            )
        } else if offset == 0 && p.remaining == 0 {
            format!("[Reading {} new lines (total: {} lines)]", p.count, p.total)
        } else if offset == 0 {
            format!(
                "[Reading {} new lines from line {} (total: {} lines, {} remaining)]",
                p.count, p.from, p.total, p.remaining
            )
        } else {
            format!(
                "[Reading {} lines from line {} (total: {} lines, {} remaining)]",
                p.count, p.from, p.total, p.remaining
            )
        };
        text += &buffer_warning(&b);
        if p.shortened {
            text += "\n[WARNING: response-size limit; read the remaining lines with offset/length.]"
        }
        text += "\n\n";
        text += if p.text.is_empty() {
            "(No output in requested range)"
        } else {
            &p.text
        };
        if let Some(end) = end {
            text += &format!(
                "\n✅ Process completed with {} (runtime: {:.2}s)",
                platform::ending(end.status),
                end.at.saturating_duration_since(s.started).as_secs_f64()
            )
        } else if let Some(prompt) = b.prompt_kind(None) {
            text += &format!("\n🔄 {}", waiting_message(id, prompt))
        }
        text += &timing(begin, verbose);
        Ok(ok(text))
    }
    fn interact(&self, a: &Value, limit: u64) -> Result<Value> {
        let begin = Instant::now();
        let id = pid(a)?;
        let s = self.owned(id)?;
        let input = a["input"].as_str().context("missing input")?;
        let wait = boolean(a, "wait_for_prompt", true)?;
        let timeout = integer(a, "timeout_ms", 8000, u64::MAX)?;
        let verbose = boolean(a, "verbose_timing", false)?;
        let _io = s.interaction.lock().unwrap();
        let (snap, read_at_prompt) = {
            let b = s.output.buffer.lock().unwrap();
            (b.snapshot(), b.prompt(None))
        };
        let mut trace = verbose.then(|| StartTrace {
            started: begin,
            ..StartTrace::new()
        });
        let mut trace_position = snap;
        let mut trace_match = None;
        s.send(input)?;
        if !wait {
            let details = trace
                .as_ref()
                .map(|t| t.render_interaction(None, None))
                .unwrap_or_default();
            return Ok(response(
                format!(
                    "✅ Input sent to process {id}. Use read_process_output to get the response.{}",
                    details
                ),
                json!({"pid":id,"status":"running","truncated":false,"shownLines":0,"totalLines":0}),
            ));
        }
        let (end, capped, exit) = s.wait(timeout, self.max_wait_ms, |b| {
            let prompt = b.prompt(Some(snap));
            if let Some(t) = &mut trace {
                t.observe_interaction(b, &mut trace_position);
                if prompt && t.omitted == 0 {
                    trace_match = t.events.len().checked_sub(1);
                }
            }
            prompt
        })?;
        let b = s.output.buffer.lock().unwrap();
        if let Some(t) = &mut trace {
            t.observe_interaction(&b, &mut trace_position);
        }
        let (raw, clipped) = b.since(snap);
        // When the snapshot was clipped, its first line may be partial;
        // don't infer an echo without the original leading bytes.
        let cleaned = if clipped {
            raw.trim_end_matches('\n').to_owned()
        } else {
            clean_process_output(&raw, input, read_at_prompt)
        };
        let (shown, total, shown_lines, short) = limit_text(&cleaned, limit as usize);
        let prompt = b.prompt_kind(Some(snap));
        let state = if end.is_some() {
            "finished"
        } else if prompt.is_some() {
            "waiting_for_input"
        } else if capped {
            "running"
        } else {
            "timeout"
        };
        let mut text = if shown.trim().is_empty() {
            format!("✅ Input executed in process {id}.\n📭 (No output produced)")
        } else {
            format!("✅ Input executed in process {id}:\n\n📤 Output:\n{shown}")
        };
        let sep = if shown.trim().is_empty() && (end.is_some() || prompt.is_some()) {
            "\n"
        } else {
            "\n\n\n"
        };
        if end.is_some() {
            text += &format!("{sep}✅ Process {id} has finished execution")
        } else if let Some(prompt) = prompt {
            text += &format!("{sep}🔄 {}", waiting_message(id, prompt))
        } else if capped {
            text += &format!("{sep}⏱️ Response may be incomplete (wait ceiling reached)")
        } else {
            text += &format!("{sep}⏱️ Response may be incomplete (timeout reached)")
        }
        if clipped || short {
            text += &format!(
                "\n\n⚠️ Output truncated: showing {shown_lines} of {total} retained lines. Use read_process_output with offset/length."
            )
        }
        text += &buffer_warning(&b);
        if let Some(t) = trace {
            text += &t.render_interaction(Some(exit), trace_match);
        }
        let mut facts = json!({"pid":id,"status":state,"truncated":clipped||short,"shownLines":shown_lines,"totalLines":total});
        facts.as_object_mut().unwrap().extend(
            wait_fields(capped, self.max_wait_ms)
                .as_object()
                .unwrap()
                .clone(),
        );
        Ok(response(text, facts))
    }
    fn list(&self) -> Result<Value> {
        let mut entries = vec![];
        let mut rows = vec![];
        for s in self.sessions_snapshot() {
            if s.refresh()?.is_some() {
                continue;
            }
            let blocked = s.output.buffer.lock().unwrap().prompt(None);
            let runtime = s.started.elapsed().as_millis();
            entries.push(
                json!({"pid":s.pid,"type":"process","isBlocked":blocked,"runtimeMs":runtime}),
            );
            rows.push(format!(
                "PID: {}, Blocked: {blocked}, Runtime: {}s",
                s.pid,
                (runtime + 500) / 1000
            ));
        }
        Ok(response(
            if rows.is_empty() {
                "No active sessions".into()
            } else {
                rows.join("\n")
            },
            json!({"sessions":entries}),
        ))
    }
    fn terminate(&self, a: &Value, name: &str) -> Result<Value> {
        let id = pid(a)?;
        let s = self.sessions.lock().unwrap().get(&id).cloned();
        if name == "kill_process" && s.is_none() {
            bail!("not an owned session")
        }
        let Some(s) = s else {
            return Ok(ok(format!("No active session found for PID {id}")));
        };
        if s.stop(true)? {
            Ok(ok(if name == "force_terminate" {
                format!("Successfully initiated termination of session {id}")
            } else {
                format!("Process {id} terminated")
            }))
        } else {
            Ok(ok(format!("No active session found for PID {id}")))
        }
    }
    #[cfg(unix)]
    fn system_list(&self) -> Result<Value> {
        platform::system_list()
    }
    #[cfg(windows)]
    fn system_list(&self) -> Result<Value> {
        let mut result = self.list()?;
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        result["content"][0]["text"] = json!(format!(
            "Windows process listing is limited to owned active sessions; system-wide CPU and memory metrics are not available.\n{text}"
        ));
        result["structuredContent"]["scope"] = json!("owned_sessions");
        Ok(result)
    }
}
fn buffer_warning(b: &Buffer) -> String {
    let mut text = String::new();
    if b.evicted_lines > 0 {
        text += &format!(
            "\n[WARNING: output exceeded the bounded buffer; the {} earliest lines were evicted. Line numbers refer to retained output.]",
            b.evicted_lines
        )
    }
    if b.split_lines > 0 {
        text += "\n[WARNING: long output lines were split at the per-line limit.]"
    }
    if b.read_error {
        text += "\n[WARNING: an output pipe could not be fully read.]"
    }
    text
}
fn limit_text(s: &str, length: usize) -> (String, usize, usize, bool) {
    let total = if s.trim().is_empty() {
        0
    } else {
        s.lines().count()
    };
    let mut end = 0;
    let mut count = 0;
    for line in s.split_inclusive('\n') {
        if count >= length || end + line.len() > MAX_PAGE {
            break;
        }
        end += line.len();
        count += 1;
    }
    if end == 0 && length > 0 && !s.is_empty() {
        end = prefix_boundary(s, MAX_PAGE);
        count = usize::from(end > 0)
    }
    (s[..end].to_owned(), total, count.min(total), end < s.len())
}
impl Drop for Processes {
    fn drop(&mut self) {
        if let Ok(m) = self.sessions.get_mut() {
            for s in m.values() {
                let _ = s.stop(false);
            }
        }
        #[cfg(windows)]
        platform::shutdown_ast_worker();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn planned_handoff_keeps_completed_but_readable_process_output() {
        let dir = std::env::temp_dir().join(format!("aic-standby-output-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let mut processes = Processes::new(dir.canonicalize().unwrap());
        #[cfg(target_os = "linux")]
        let command = "printf 'standby-retained\\n'";
        #[cfg(windows)]
        let command = "Write-Output 'standby-retained'";
        processes.set_allowed(vec![command.into()]);
        assert!(!processes.retains_for_handoff());
        let result = processes.invoke(
            "start_process",
            &json!({"command":command,"timeout_ms":3000}),
            1000,
        );
        assert_ne!(result["isError"], true, "{result}");
        let pid = result["structuredContent"]["pid"].as_u64().unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while processes.busy_for_update() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!processes.busy_for_update(), "native child did not exit");
        assert!(
            processes.retains_for_handoff(),
            "completed child still owns retained output"
        );
        let retained = processes.invoke(
            "read_process_output",
            &json!({"pid":pid,"offset":0,"length":100,"timeout_ms":1000}),
            1000,
        );
        assert_ne!(retained["isError"], true, "{retained}");
        assert!(format!("{result}{retained}").contains("standby-retained"));
        assert!(
            processes.retains_for_handoff(),
            "reading does not revoke an existing output handle"
        );
        processes.disconnect().unwrap();
        assert!(!processes.retains_for_handoff());
    }

    #[test]
    fn native_absolute_offset_gap_and_final_open_line() {
        let mut b = Buffer::default();
        b.scrollback = scrollback::Scrollback::native();
        b.scrollback.simulate_pressure();
        let line = "x".repeat(1200);
        for n in 0..1200 {
            b.append(0, &format!("{n:04}:{line}\n"));
        }
        let retained = b.evicted_lines as u64;
        assert!(retained > 0);
        let p = b.absolute_page(0, 1);
        assert_eq!(p.gap, Some((0, retained)));
        assert_eq!(p.next, retained);
        assert_eq!(p.ranges, json!([{"start":retained,"end":1200}]));
        let p = b.absolute_page(retained, 1);
        assert_eq!(p.text, format!("{retained:04}:{line}"));
        assert_eq!(p.next, retained + 1);
        b.append(1, "open");
        assert_eq!(b.absolute_total(), 1200);
        assert_eq!(b.absolute_page(1200, 1).count, 0);
        b.readers = 0;
        assert_eq!(b.absolute_total(), 1201);
        assert_eq!(b.absolute_page(1200, 1).text, "open");
    }

    #[test]
    #[ignore = "requires ordinary-account native anonymous/private scratch filesystem support"]
    fn actual_native_scrollback_absolute_closed_lines() {
        let mut b = Buffer::default();
        b.scrollback = scrollback::Scrollback::native();
        let line = "x".repeat(1200);
        for n in 0..1200 {
            b.append(0, &format!("{n:04}:{line}\n"));
        }
        let archived = b.scrollback.lines();
        assert!(archived > 0, "native scratch unexpectedly unavailable");
        assert_eq!(archived, b.evicted_lines as u64);
        assert!(b.bytes <= MAX_OUTPUT);
        let _ = b.page(0, 2);
        let cursor = b.cursor;
        let p = b.absolute_page(0, 2);
        assert_eq!(p.text, format!("0000:{line}\n0001:{line}"));
        assert_eq!(p.next, 2);
        assert_eq!(p.first, 0);
        assert_eq!(
            b.cursor, cursor,
            "absolute read must not consume legacy cursor"
        );
        b.scrollback.simulate_pressure();
        for n in 1200..2400 {
            b.append(0, &format!("{n:04}:{line}\n"));
        }
        let retained = b.evicted_lines as u64;
        assert!(retained > archived);
        let p = b.absolute_page(archived, 1);
        assert_eq!(p.gap, Some((archived, retained)));
        assert_eq!(
            p.ranges,
            json!([{"start":0,"end":archived},{"start":retained,"end":2400}])
        );
        assert_eq!(b.absolute_page(0, 1).text, format!("0000:{line}"));
        assert_eq!(
            b.absolute_page(retained, 1).text,
            format!("{retained:04}:{line}")
        );
    }

    #[test]
    fn start_timing_trace_is_opt_in_bounded_and_detached_from_raw_buffer() {
        let mut b = Buffer::default();
        b.append(0, "before\n");
        assert!(b.start_trace.is_none());
        b.start_trace = Some(StartTrace::new());
        b.append(1, "测试\n");
        b.append(0, ">>> ");
        let trace = b.start_trace.take().unwrap();
        let rendered = trace.render(WaitExit::Predicate, Some((0, b.order)));
        assert!(rendered.contains("Exit Reason: early_exit_quick_pattern"));
        assert!(rendered.contains("stderr | 3b"));
        assert!(rendered.contains("测试\\n"));
        assert!(rendered.contains("stdout | 4b | 🎯 quick_pattern"));
        b.append(0, "answer\n");
        assert!(b.start_trace.is_none());
        assert!(
            b.since(Snapshot {
                bytes: 0,
                streams: [0, 0]
            })
            .0
            .contains(">>> answer")
        );
        let mut trace = StartTrace::new();
        for i in 0..(MAX_START_TRACE_EVENTS + 3) {
            trace.record(0, i as u64, "x");
        }
        assert_eq!(trace.events.len(), MAX_START_TRACE_EVENTS);
        assert_eq!(trace.omitted, 3);
        assert!(
            trace
                .render(WaitExit::Timeout, None)
                .contains("3 later events omitted")
        );
        let empty = StartTrace::new().render(WaitExit::Finished, None);
        assert!(!empty.contains("Output Events"));
    }
    #[test]
    fn interaction_trace_reports_only_observed_new_output() {
        let mut b = Buffer::default();
        b.append(0, ">>> ");
        let mut position = b.snapshot();
        let mut trace = StartTrace::new();
        trace.observe_interaction(&b, &mut position);
        assert!(trace.events.is_empty());
        b.append(0, "你好\n>>> ");
        trace.observe_interaction(&b, &mut position);
        let matched = trace.events.len().checked_sub(1);
        b.append(1, "late");
        trace.observe_interaction(&b, &mut position);
        let rendered = trace.render_interaction(Some(WaitExit::Predicate), matched);
        assert!(rendered.contains("Exit Reason: early_exit_periodic_check"));
        assert!(rendered.contains("periodic_poll | 7b | 🎯 periodic_check"));
        assert!(rendered.contains("periodic_poll | 4b\n"));
        assert!(rendered.contains("你好\\n>>> "));
        assert!(rendered.contains("Output Events (2 total)"));
        let no_wait = StartTrace::new().render_interaction(None, None);
        assert!(no_wait.contains("Exit Reason: no_wait"));
        assert!(!no_wait.contains("Output Events"));
        assert_eq!(
            b.since(Snapshot {
                bytes: 0,
                streams: [0, 0]
            })
            .0,
            ">>> 你好\n>>> late"
        );
    }
    #[test]
    fn frozen_original_prompt_cleanup_and_state() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/upstream_process_prompt_cleanup.json"
        ))
        .unwrap();
        assert_eq!(
            fixture["upstream"],
            "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
        );
        let rows = fixture["results"].as_array().unwrap();
        assert_eq!(rows.len(), 35);
        for row in rows {
            let output = row["output"].as_str().unwrap();
            let input = row["input"].as_str().unwrap();
            let read_at_prompt = row["readAtPrompt"].as_bool().unwrap();
            assert_eq!(
                clean_process_output(output, input, read_at_prompt),
                row["cleaned"],
                "cleanup {}",
                row["id"]
            );
            let mut b = Buffer::default();
            b.append(0, output);
            assert_eq!(
                b.prompt(None),
                row["waiting"].as_bool().unwrap(),
                "waiting state {}",
                row["id"]
            );
            assert_eq!(
                json!(b.prompt_kind(None)),
                row["prompt"],
                "prompt {}",
                row["id"]
            );
        }
    }
    #[test]
    fn cursor_keeps_open_line_and_tail_does_not_consume() {
        let mut b = Buffer::default();
        b.append(0, "one\ntwo\nprompt>");
        assert_eq!(b.page(-2, 1).text, "two");
        assert_eq!(b.page(1, 1).text, "two");
        assert_eq!(b.page(0, 3).text, "one\ntwo\nprompt>");
        assert_eq!(b.page(0, 3).count, 0);
        let snap = b.snapshot();
        b.append(0, " appended\nnext\n");
        assert_eq!(b.since(snap).0, " appended\nnext\n");
        assert_eq!(b.page(0, 3).text, "prompt> appended\nnext");
        assert!(!b.unread());
    }
    #[test]
    fn utf8_decoder_preserves_split_characters_and_replaces_invalid() {
        let mut p = vec![];
        assert_eq!(decode_chunk(&mut p, &[0xe4], false), "");
        assert_eq!(decode_chunk(&mut p, &[0xbd, 0xa0, 0xf0, 0x9f], false), "你");
        assert_eq!(decode_chunk(&mut p, &[0x98, 0x80, 0xff], false), "😀�");
        assert!(p.is_empty());
        assert_eq!(decode_chunk(&mut p, &[0xe4], true), "�");
    }
    #[test]
    fn eof_exit_observation_has_a_bounded_fast_window() {
        let now = Instant::now();
        let mut at = None;
        assert_eq!(output_wait_interval(1, &mut at, now).as_millis(), 25);
        assert!(at.is_none());
        assert_eq!(output_wait_interval(0, &mut at, now).as_millis(), 1);
        assert_eq!(
            output_wait_interval(0, &mut at, now + Duration::from_millis(4)).as_millis(),
            1
        );
        assert_eq!(
            output_wait_interval(0, &mut at, now + Duration::from_millis(5)).as_millis(),
            25
        );
        assert_eq!(
            output_wait_interval(0, &mut at, now + Duration::from_secs(1)).as_millis(),
            25
        );
    }
    #[test]
    fn bounded_ring_keeps_newest_and_pages_fit_json() {
        let mut b = Buffer::default();
        let line = format!("{}\n", "\u{1}".repeat(1000));
        for _ in 0..1100 {
            b.append(0, &line)
        }
        b.append(0, "newest\n");
        assert!(b.bytes <= MAX_OUTPUT && b.evicted_lines > 0);
        let p = b.page(-1, 1);
        assert_eq!(p.text, "newest");
        assert_eq!(p.count, 1);
        let p = b.page(0, 10000);
        assert!(p.shortened);
        assert!(p.remaining > 0);
        assert!(serde_json::to_vec(&p.text).unwrap().len() < 1024 * 1024);
        let before = b.snapshot();
        b.append(0, &"你".repeat(MAX_LINE));
        assert!(b.split_lines > 0 && b.bytes <= MAX_OUTPUT);
        assert!(!b.since(before).0.is_empty());
    }
    #[test]
    fn prompt_detection_only_current_stream_and_no_guess_of_completion() {
        let mut b = Buffer::default();
        b.append(1, ">>> ");
        assert!(b.prompt(None));
        let snap = b.snapshot();
        assert!(!b.prompt(Some(snap)));
        b.append(0, "Program error: still running\n");
        assert!(!b.prompt(None));
        b.append(0, "a | b | ");
        assert!(!b.prompt(None));
        b.append(1, ">>> ");
        assert!(b.prompt(None));
        assert!(!is_prompt("prompt>"));
        assert!(is_prompt("bash-5.2$ "));
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn os_user_posix_allows_utf8_long_commands_and_still_blocks_forbidden() {
        use crate::local_policy::os_user::FROZEN_DEFAULT_BLOCKED_COMMANDS;
        assert_eq!(
            os_user_posix::inspect_posix(
                "printf '你好世界 %s\\n' '中文参数'",
                FROZEN_DEFAULT_BLOCKED_COMMANDS
            ),
            os_user_posix::Verdict::Allowed
        );
        let long_payload = "x".repeat(2048);
        let long_cmd = format!("printf '%s\\n' '{long_payload}'");
        assert_eq!(
            os_user_posix::inspect_posix(&long_cmd, FROZEN_DEFAULT_BLOCKED_COMMANDS),
            os_user_posix::Verdict::Allowed
        );
        assert_eq!(
            os_user_posix::inspect_posix(
                "sudo echo '中文提权拦截'",
                FROZEN_DEFAULT_BLOCKED_COMMANDS
            ),
            os_user_posix::Verdict::Blocked("sudo".into())
        );
        assert_eq!(
            os_user_posix::inspect_posix("echo bad\x07bell", FROZEN_DEFAULT_BLOCKED_COMMANDS),
            os_user_posix::Verdict::Unsupported
        );
        assert_eq!(
            os_user_posix::inspect_posix(
                &format!("echo {}", "a".repeat(40 * 1024)),
                FROZEN_DEFAULT_BLOCKED_COMMANDS
            ),
            os_user_posix::Verdict::Unsupported
        );
        // Control-flow constructs and common redirects inspect inner commands.
        for allowed in [
            "if test -f foo; then cat foo; elif test -d bar; then ls bar; else echo none; fi",
            "for f in a b c; do echo \"$f\"; done",
            "while test -f lock; do sleep 1; done",
            "until test -f ready; do sleep 1; done",
            "case \"$x\" in a) echo a;; *) echo other;; esac",
            "! grep -q needle file.txt 2>&1",
            "cat <<< 'hello'",
            "cat <<'EOF'\nliteral body\nEOF",
        ] {
            assert_eq!(
                os_user_posix::inspect_posix(allowed, FROZEN_DEFAULT_BLOCKED_COMMANDS),
                os_user_posix::Verdict::Allowed,
                "expected allowed: {allowed}"
            );
        }
        for (cmd, rule) in [
            ("if true; then sudo id; fi", "sudo"),
            ("for x in $(sudo ls); do echo \"$x\"; done", "sudo"),
            ("while true; do reboot; done", "reboot"),
            ("case \"$x\" in a) shutdown -h now;; esac", "shutdown"),
            ("! sudo id 2>&1", "sudo"),
        ] {
            assert_eq!(
                os_user_posix::inspect_posix(cmd, FROZEN_DEFAULT_BLOCKED_COMMANDS),
                os_user_posix::Verdict::Blocked(rule.into()),
                "expected blocked: {cmd}"
            );
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn os_user_shell_utf8_env_and_local_wait_cap() {
        let dir = std::env::temp_dir().join(format!("aic-proc-p0-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let home = dir.join("fake-home");
        std::fs::create_dir(&home).unwrap();
        let processes = Processes::new(dir.clone())
            .with_os_user_home(home.clone())
            .with_max_wait_ms(LOCAL_MAX_WAIT_MS);
        let shells = os_user_available_shells();
        assert!(shells.contains(&"/bin/sh"));
        let shell = if shells.iter().any(|s| s.ends_with("/bash")) {
            "bash"
        } else {
            "sh"
        };
        let res = processes.invoke_os_user_checked(
            "start_process",
            &json!({
                "command": "printf '你好:%s:[%s]\\n' \"$HOME\" \"$AIC_FAKE_SECRET\"",
                "shell": shell,
                "timeout_ms": 5000
            }),
            1000,
        );
        assert_ne!(res["isError"], true, "{res}");
        let pid = res["structuredContent"]["pid"].as_u64().unwrap();
        let mut combined = res["content"][0]["text"].as_str().unwrap_or("").to_owned();
        if !combined.contains("你好:") {
            let out = processes.invoke_os_user_checked(
                "read_process_output",
                &json!({"pid": pid, "offset": 0, "length": 100, "timeout_ms": 2000}),
                1000,
            );
            combined.push_str(out["content"][0]["text"].as_str().unwrap_or(""));
        }
        assert!(
            combined.contains(&format!("你好:{}:[]", home.display())),
            "{combined}"
        );
        assert_eq!(res["structuredContent"]["waitCapped"], false);

        // Verify UTF-8 interactive input works and control characters are rejected.
        let cat = processes.invoke_os_user_checked(
            "start_process",
            &json!({"command": "cat", "timeout_ms": 500}),
            1000,
        );
        assert_ne!(cat["isError"], true, "{cat}");
        let cat_pid = cat["structuredContent"]["pid"].as_u64().unwrap();
        let utf8_in = processes.invoke_os_user_checked(
            "interact_with_process",
            &json!({"pid": cat_pid, "input": "中文交互输入", "wait_for_prompt": false}),
            1000,
        );
        assert_ne!(utf8_in["isError"], true, "{utf8_in}");
        let bad_ctrl = processes.invoke_os_user_checked(
            "interact_with_process",
            &json!({"pid": cat_pid, "input": "bad\x07input", "wait_for_prompt": false}),
            1000,
        );
        assert_eq!(bad_ctrl["isError"], true);
        let listed = processes.invoke_os_user_checked("list_processes", &json!({}), 1000);
        assert_ne!(listed["isError"], true, "{listed}");
        assert!(
            listed["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("PID:")
        );
        processes.disconnect().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "process/os_user_terminal_tests.rs"]
mod os_user_terminal_tests;

#[cfg(all(test, windows))]
#[path = "process/os_user_terminal_windows_tests.rs"]
mod os_user_terminal_windows_tests;
