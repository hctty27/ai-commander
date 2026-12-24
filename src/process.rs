use crate::wire::{fail, ok};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
const MAX_OUTPUT: usize = 1024 * 1024;
const MAX_LINES: usize = 32768;
const MAX_LINE: usize = 32 * 1024;
const MAX_PAGE: usize = 128 * 1024;
const MAX_START_TRACE_EVENTS: usize = 128;
const MAX_WAIT_MS: u64 = 2000; // relay has a 10s request ceiling, keep device responsive.
const MAX_ACTIVE: usize = 16;
const MAX_COMPLETED: usize = 32;
const COMPLETED_AGE: Duration = Duration::from_secs(300);
pub const PROCESS_TOOLS: &[&str] = &[
    "start_process",
    "read_process_output",
    "interact_with_process",
    "force_terminate",
    "list_sessions",
    "list_processes",
    "kill_process",
];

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
                let source = if event.stream == 0 {
                    "stdout"
                } else {
                    "stderr"
                };
                msg += &format!(
                    "    [{}] +{}ms | {source} | {}b",
                    i + 1,
                    event.delta_ms,
                    event.units,
                );
                if exit == WaitExit::Predicate && prompt == Some((0, event.order)) {
                    msg += " | 🎯 quick_pattern";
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
        }
    }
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
        while (self.bytes > MAX_OUTPUT || self.lines.len() > MAX_LINES) && self.lines.len() > 1 {
            let n = self.lines.pop_front().unwrap().len() + 1;
            self.bytes -= n;
            self.evicted_bytes = self.evicted_bytes.saturating_add(n as u64);
            self.evicted_lines = self.evicted_lines.saturating_add(1);
            if self.cursor == 0 {
                self.last_open = None
            } else {
                self.cursor -= 1
            }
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
        Self {
            buffer: Mutex::new(Buffer::default()),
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
    child: Child,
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
fn wait_fields(capped: bool) -> Value {
    if capped {
        json!({"waitCapped":true,"waitLimitMs":MAX_WAIT_MS})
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
fn nonblocking(fd: i32) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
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
fn wait_readable(fd: i32) -> std::io::Result<bool> {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // Keep the existing 5ms closure check interval, but wake immediately
    // for output or hangup. Reads remain nonblocking; HUP is drained to EOF.
    let rc = unsafe { libc::poll(&mut p, 1, 5) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if p.revents & libc::POLLNVAL != 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EBADF));
    }
    if p.revents & libc::POLLERR != 0 && p.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EIO));
    }
    Ok(rc > 0)
}
fn spawn_reader<R: Read + AsRawFd + Send + 'static>(mut r: R, output: Arc<Output>, stream: usize) {
    thread::spawn(move || {
        let mut bytes = [0u8; 4096];
        let mut pending = Vec::new();
        let mut closing_at = None;
        let mut error = false;
        loop {
            if output.closing.load(Ordering::Acquire) {
                let at = *closing_at.get_or_insert_with(Instant::now);
                if at.elapsed() >= Duration::from_millis(100) {
                    break;
                }
            }
            match r.read(&mut bytes) {
                Ok(0) => break,
                Ok(n) => {
                    let decoded = decode_chunk(&mut pending, &bytes[..n], false);
                    if !decoded.is_empty() {
                        output.buffer.lock().unwrap().append(stream, &decoded);
                        output.changed.notify_all()
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if closing_at.is_some() {
                        break;
                    }
                    match wait_readable(r.as_raw_fd()) {
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            error = true;
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    error = true;
                    break;
                }
            }
        }
        let last = decode_chunk(&mut pending, &[], true);
        let mut b = output.buffer.lock().unwrap();
        b.append(stream, &last);
        b.readers = b.readers.saturating_sub(1);
        b.read_error |= error;
        drop(b);
        output.changed.notify_all()
    });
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
// A read-only, bounded /proc optimization for the original one-second TERM
// grace. It never selects signal targets: the existing reserved group ID
// remains the only target. Unknown process metadata waits the full grace.
fn proc_group_state(stat: &[u8]) -> Option<(u32, bool)> {
    // comm may contain spaces, right parentheses or invalid UTF-8. Everything
    // after its last ')' is the ASCII stat fields (state, ppid, pgrp, ...).
    let end = stat.iter().rposition(|b| *b == b')')?;
    let tail = std::str::from_utf8(&stat[end + 1..]).ok()?;
    let mut fields = tail.split_ascii_whitespace();
    let state = fields.next()?;
    if state.len() != 1 {
        return None;
    }
    fields.next()?; // ppid
    let group = fields.next()?.parse::<u32>().ok()?;
    Some((group, !matches!(state, "Z" | "X" | "x")))
}
fn procfs_scan_available() -> bool {
    // hidepid=2 can omit other-owner entries without giving a read error.
    // On such a mount absence isn't evidence that the group is finished.
    const MOUNTINFO_LIMIT: u64 = 256 * 1024;
    let mut mountinfo = String::new();
    if std::fs::File::open("/proc/self/mountinfo")
        .and_then(|f| f.take(MOUNTINFO_LIMIT + 1).read_to_string(&mut mountinfo))
        .is_err()
        || mountinfo.len() as u64 > MOUNTINFO_LIMIT
    {
        return false;
    }
    procfs_mountinfo_visible(&mountinfo)
}
fn procfs_mountinfo_visible(mountinfo: &str) -> bool {
    let mut seen = false;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let columns: Vec<_> = left.split_ascii_whitespace().collect();
        if columns.get(4) != Some(&"/proc") {
            continue;
        }
        let mut after = right.split_ascii_whitespace();
        if after.next() != Some("proc") {
            return false;
        }
        seen = true;
        after.next(); // mount source
        let Some(super_options) = after.next() else {
            return false;
        };
        let Some(mount_options) = columns.get(5) else {
            return false;
        };
        if mount_options
            .split(',')
            .chain(super_options.split(','))
            .any(|v| {
                v.strip_prefix("hidepid=")
                    .is_some_and(|value| !matches!(value, "0" | "off"))
            })
        {
            return false;
        }
    }
    seen
}
fn owned_group_live(group: u32) -> Option<bool> {
    let entries = std::fs::read_dir("/proc").ok()?;
    // No unbounded procfs sweep on a busy device. A failed or incomplete
    // snapshot cannot justify shortening the grace period.
    let deadline = Instant::now() + Duration::from_millis(25);
    let mut saw_leader = false;
    let mut uncertain = false;
    for entry in entries {
        if Instant::now() >= deadline {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        // The kernel stat fields are small. No cmdline, environment, file
        // content or unrelated process details are retained or exposed.
        let mut data = Vec::new();
        match std::fs::File::open(entry.path().join("stat"))
            .and_then(|f| f.take(4097).read_to_end(&mut data))
        {
            Ok(_) if data.len() <= 4096 => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            _ => {
                uncertain = true;
                continue;
            }
        }
        let Some((pgrp, live)) = proc_group_state(&data) else {
            uncertain = true;
            continue;
        };
        if pgrp != group {
            continue;
        }
        if pid == group {
            saw_leader = true;
        }
        if live {
            return Some(true);
        }
    }
    // The root Child is held unreaped by the caller. Without observing that
    // leader in this procfs namespace, the group membership is not known.
    (!uncertain && saw_leader).then_some(false)
}
impl Session {
    fn refresh(&self) -> Result<Option<End>> {
        let mut c = self.child.lock().unwrap();
        if c.end.is_some() {
            return Ok(c.end);
        }
        let pid = self.pid;
        // WNOWAIT reserves the exited leader's PID until the owned group
        // is cleaned up. Never signal an arbitrary PID or an already-reaped group.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if unsafe { info.si_pid() } == 0 {
            return Ok(None);
        }
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
        let end = End {
            status: c.child.wait()?,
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
            let c = self.child.lock().unwrap();
            if c.end.is_some() {
                return Ok(false);
            }
            if grace {
                let rc = unsafe { libc::kill(-(self.pid as i32), libc::SIGTERM) };
                if rc < 0 {
                    let error = std::io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::ESRCH) {
                        return Err(error.into());
                    }
                }
                let deadline = Instant::now() + Duration::from_secs(1);
                let scan_available = procfs_scan_available();
                while Instant::now() < deadline {
                    if scan_available && owned_group_live(self.pid) == Some(false) {
                        break;
                    }
                    thread::sleep(
                        Duration::from_millis(10)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    );
                }
            }
            // Final signal while the original Child still reserves the
            // group identity, even if the root exited during grace. No new
            // individual PID or escaped-group termination authority.
            let rc = unsafe { libc::kill(-(self.pid as i32), libc::SIGKILL) };
            if rc < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error.into());
                }
            }
        }
        // Never block forever waiting for a process stuck in uninterruptible I/O.
        let hard_deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if self.refresh()?.is_some() {
                self.output.drain_wait();
                return Ok(true);
            }
            if Instant::now() >= hard_deadline {
                bail!(
                    "process termination not confirmed after SIGKILL; session retained for follow-up"
                )
            }
            thread::sleep(Duration::from_millis(5))
        }
    }
    fn wait(
        &self,
        timeout: u64,
        until: impl Fn(&Buffer) -> bool,
    ) -> Result<(Option<End>, bool, WaitExit)> {
        let deadline = Instant::now() + Duration::from_millis(timeout.min(MAX_WAIT_MS));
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
                return Ok((None, timeout > MAX_WAIT_MS, WaitExit::Timeout));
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
        let stdin = c.child.stdin.as_mut().context("process stdin closed")?;
        let deadline = Instant::now() + Duration::from_millis(400);
        let mut sent = 0usize;
        while sent < bytes.len() {
            if Instant::now() >= deadline {
                bail!(
                    "process input write deadline reached after {sent}/{} bytes; outcome may be partial, do not retry automatically",
                    bytes.len()
                )
            }
            match stdin.write(&bytes[sent..]) {
                Ok(0) => bail!(
                    "process stdin closed after {sent}/{} bytes; do not retry automatically",
                    bytes.len()
                ),
                Ok(n) => sent += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => bail!(
                    "process input failed after {sent}/{} bytes: {e}; do not retry automatically",
                    bytes.len()
                ),
            }
        }
        Ok(())
    }
}

impl Processes {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            allowed: vec![],
            review_commands: vec![],
            sessions: Mutex::new(HashMap::new()),
        }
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
        let shell = a["shell"].as_str().unwrap_or("/bin/sh");
        ensure!(
            shell == "/bin/sh" || shell == "sh",
            "only /bin/sh supported in preview"
        );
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
        let mut m = self.sessions.lock().unwrap();
        let active = m
            .values()
            .filter(|s| s.child.lock().unwrap().end.is_none())
            .count();
        ensure!(active < MAX_ACTIVE, "active session limit reached");
        let mut child = Command::new("/bin/sh")
            .args(["-c", cmd])
            .current_dir(&self.root)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("HOME", &self.root)
            .env("LANG", "C.UTF-8")
            .env("TERM", "dumb")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()?;
        let id = child.id();
        let output = Arc::new(Output::new());
        let setup = (|| -> Result<_> {
            let stdout = child.stdout.take().context("missing stdout")?;
            let stderr = child.stderr.take().context("missing stderr")?;
            let stdin = child.stdin.as_ref().context("missing stdin")?;
            nonblocking(stdout.as_raw_fd())?;
            nonblocking(stderr.as_raw_fd())?;
            nonblocking(stdin.as_raw_fd())?;
            Ok((stdout, stderr))
        })();
        let (stdout, stderr) = match setup {
            Ok(t) => t,
            Err(e) => {
                unsafe {
                    libc::kill(-(id as i32), libc::SIGKILL);
                }
                let _ = child.wait();
                return Err(e);
            }
        };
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
        spawn_reader(stdout, output.clone(), 0);
        spawn_reader(stderr, output, 1);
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
                thread::sleep(Duration::from_millis(50));
            }
        });
        let observed_prompt = std::cell::Cell::new(None);
        let waiting = s.wait(timeout, |b| {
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
            "Process started with PID {id} (shell: /bin/sh)\nInitial output:\n{shown}{status}"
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
        let mut facts = json!({"pid":id,"shell":"/bin/sh","status":state});
        facts
            .as_object_mut()
            .unwrap()
            .extend(wait_fields(capped).as_object().unwrap().clone());
        Ok(response(text, facts))
    }
    fn read(&self, a: &Value, default_limit: u64) -> Result<Value> {
        let begin = Instant::now();
        let id = pid(a)?;
        let s = self.owned(id)?;
        let timeout = integer(a, "timeout_ms", 5000, u64::MAX)?;
        let offset = if a["offset"].is_null() {
            0
        } else {
            a["offset"].as_i64().context("offset must be an integer")?
        };
        let length = integer(a, "length", default_limit, 10000)? as usize;
        let verbose = boolean(a, "verbose_timing", false)?;
        let end = if offset == 0 {
            s.wait(timeout, |b| b.unread())?.0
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
                ending(end.status),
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
        s.send(input)?;
        if !wait {
            return Ok(response(
                format!(
                    "✅ Input sent to process {id}. Use read_process_output to get the response.{}",
                    timing(begin, verbose)
                ),
                json!({"pid":id,"status":"running","truncated":false,"shownLines":0,"totalLines":0}),
            ));
        }
        let (end, capped, _) = s.wait(timeout, |b| b.prompt(Some(snap)))?;
        let b = s.output.buffer.lock().unwrap();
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
        text += &timing(begin, verbose);
        let mut facts = json!({"pid":id,"status":state,"truncated":clipped||short,"shownLines":shown_lines,"totalLines":total});
        facts
            .as_object_mut()
            .unwrap()
            .extend(wait_fields(capped).as_object().unwrap().clone());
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
    fn system_list(&self) -> Result<Value> {
        let uid = unsafe { libc::geteuid() }.to_string();
        let out = Command::new("/bin/ps")
            .args(["-u", &uid, "-o", "pid=,pcpu=,pmem=,comm="])
            .output()?;
        ensure!(out.status.success(), "ps could not list processes");
        Ok(ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .take(1000)
            .filter_map(|l| {
                let mut f = l.split_whitespace();
                let pid = f.next()?;
                let cpu = f.next()?;
                let mem = f.next()?;
                let name = f.collect::<Vec<_>>().join(" ");
                Some(format!(
                    "PID: {pid}, Command: {name}, CPU: {cpu}, Memory: {mem}"
                ))
            })
            .collect::<Vec<_>>()
            .join("\n")))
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
fn ending(status: ExitStatus) -> String {
    if let Some(code) = status.code() {
        format!("exit code {code}")
    } else {
        let sig = status.signal().unwrap_or(0);
        let name = match sig {
            libc::SIGTERM => "SIGTERM",
            libc::SIGKILL => "SIGKILL",
            libc::SIGINT => "SIGINT",
            libc::SIGHUP => "SIGHUP",
            libc::SIGPIPE => "SIGPIPE",
            libc::SIGSEGV => "SIGSEGV",
            _ => return format!("signal {sig}"),
        };
        format!("signal {name}")
    }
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn procfs_scan_requires_visible_process_mount() {
        let visible = "10 9 0:1 / /proc rw - proc proc rw,hidepid=0";
        let hidden = "11 10 0:2 / /proc rw - proc proc rw,hidepid=2";
        let not_proc = "10 9 0:1 / /proc rw - tmpfs tmpfs rw";
        assert!(procfs_mountinfo_visible(visible));
        assert!(!procfs_mountinfo_visible(hidden));
        assert!(!procfs_mountinfo_visible(&format!("{visible}\n{hidden}")));
        assert!(!procfs_mountinfo_visible(not_proc));
        assert!(!procfs_mountinfo_visible(""));
    }
    #[test]
    fn proc_stat_group_reader_handles_process_names_and_zombies() {
        assert_eq!(
            proc_group_state(b"12 (ordinary) S 1 12 12 0"),
            Some((12, true))
        );
        assert_eq!(
            proc_group_state(b"12 (has ) spaces \xff) Z 1 12 12 0"),
            Some((12, false))
        );
        assert_eq!(proc_group_state(b"12 (name) X 1 4 12 0"), Some((4, false)));
        assert_eq!(proc_group_state(b"12 (name) R 1"), None);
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
    fn pipe_readiness_preserves_data_and_hangup() {
        use std::os::unix::net::UnixStream;
        let (mut r, mut w) = UnixStream::pair().unwrap();
        r.set_nonblocking(true).unwrap();
        assert!(!wait_readable(r.as_raw_fd()).unwrap());
        w.write_all("你".as_bytes()).unwrap();
        assert!(wait_readable(r.as_raw_fd()).unwrap());
        let mut buf = [0; 3];
        r.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, "你".as_bytes());
        drop(w);
        assert!(wait_readable(r.as_raw_fd()).unwrap());
        assert_eq!(r.read(&mut buf).unwrap(), 0);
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
}
