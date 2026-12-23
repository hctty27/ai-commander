use crate::wire::{fail, ok};
use anyhow::{Context, Result, bail, ensure};
use cap_std::fs::Dir;
use globset::{Glob, GlobMatcher};
use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
pub const SEARCH_TOOLS: &[&str] = &[
    "start_search",
    "get_more_search_results",
    "stop_search",
    "list_searches",
];
struct Session {
    pattern: String,
    kind: String,
    rows: Mutex<Vec<String>>,
    status: Mutex<String>,
    cancel: AtomicBool,
    started: Instant,
}
pub struct Searches {
    sessions: Mutex<HashMap<String, Arc<Session>>>,
}
impl Searches {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }
    pub fn invoke(&self, name: &str, a: &Value, dir: &Dir, root: Option<PathBuf>) -> Value {
        self.handle(name, a, dir, root)
            .unwrap_or_else(|e| fail(format!("{e:#}")))
    }
    fn handle(&self, name: &str, a: &Value, dir: &Dir, root: Option<PathBuf>) -> Result<Value> {
        match name {
            "start_search" => {
                let root = root.context("missing authorized search path")?;
                let p = a["pattern"].as_str().context("missing search pattern")?;
                ensure!(!p.is_empty() && p.len() <= 4096, "invalid pattern");
                let kind = a["searchType"].as_str().unwrap_or("files");
                ensure!(matches!(kind, "files" | "content"), "invalid searchType");
                let regex = RegexBuilder::new(&if a["literalSearch"].as_bool().unwrap_or(false) {
                    regex::escape(p)
                } else {
                    p.to_owned()
                })
                .case_insensitive(a["ignoreCase"].as_bool().unwrap_or(true))
                .size_limit(1 << 20)
                .build()?;
                let glob = match a["filePattern"].as_str() {
                    Some(g) => Some(Glob::new(g)?.compile_matcher()),
                    None => None,
                };
                let mut sessions = self.sessions.lock().unwrap();
                ensure!(sessions.len() < 32, "preview search session limit");
                let session_id = format!("search_{}", uuid::Uuid::new_v4());
                let s = Arc::new(Session {
                    pattern: p.to_owned(),
                    kind: kind.into(),
                    rows: Mutex::new(vec![]),
                    status: Mutex::new("running".into()),
                    cancel: AtomicBool::new(false),
                    started: Instant::now(),
                });
                sessions.insert(session_id.clone(), s.clone());
                drop(sessions);
                let dc = dir.try_clone()?;
                let worker = s.clone();
                let max = a["maxResults"].as_u64().unwrap_or(0);
                let max = if max == 0 { 10000 } else { max.min(10000) } as usize;
                let include_hidden = a["includeHidden"].as_bool().unwrap_or(false);
                let time = a["timeout_ms"].as_u64().unwrap_or(30000);
                let limit = Duration::from_millis(if time == 0 { 30000 } else { time.min(30000) });
                let context = a["contextLines"].as_u64().unwrap_or(5).min(20) as usize;
                std::thread::spawn(move || {
                    let outcome = scan(
                        &dc,
                        &root,
                        &regex,
                        glob.as_ref(),
                        &worker,
                        max,
                        include_hidden,
                        limit,
                        context,
                    );
                    *worker.status.lock().unwrap() =
                        outcome.unwrap_or_else(|e| format!("partial: {e}"));
                });
                Ok(
                    json!({"content":[{"type":"text","text":format!("Started {} search session: {}\nPattern: {}\nStatus: RUNNING",kind,session_id,p)}],"structuredContent":{"sessionId":session_id,"isComplete":false,"outcome":"running","totalResults":0}}),
                )
            }
            "list_searches" => {
                let m = self.sessions.lock().unwrap();
                let out=m.iter().map(|(id,s)|json!({"sessionId":id,"pattern":s.pattern,"searchType":s.kind,"outcome":s.status.lock().unwrap().clone(),"totalResults":s.rows.lock().unwrap().len()})).collect::<Vec<_>>();
                Ok(ok(json!(out).to_string()))
            }
            "stop_search" => {
                let id = a["sessionId"].as_str().context("missing sessionId")?;
                let s = self
                    .sessions
                    .lock()
                    .unwrap()
                    .get(id)
                    .cloned()
                    .context("search session not found")?;
                s.cancel.store(true, Ordering::Release);
                Ok(ok(format!("Search session {id} termination requested.")))
            }
            "get_more_search_results" => {
                let id = a["sessionId"].as_str().context("missing sessionId")?;
                let s = self
                    .sessions
                    .lock()
                    .unwrap()
                    .get(id)
                    .cloned()
                    .context("search session not found")?;
                let status = s.status.lock().unwrap().clone();
                let rows = s.rows.lock().unwrap();
                let off = a["offset"].as_i64().unwrap_or(0);
                let start = if off < 0 {
                    rows.len()
                        .saturating_sub(off.unsigned_abs().min(usize::MAX as u64) as usize)
                } else {
                    (off as usize).min(rows.len())
                };
                let end = (start + a["length"].as_u64().unwrap_or(100).clamp(1, 1000) as usize)
                    .min(rows.len());
                let text = format!(
                    "Search session: {id}\nStatus: {status}\nTotal results: {}\n{}",
                    rows.len(),
                    rows[start..end].join("\n")
                );
                Ok(
                    json!({"content":[{"type":"text","text":text}],"structuredContent":{"sessionId":id,"isComplete":status!="running","outcome":status,"totalResults":rows.len(),"returnedCount":end-start,"hasMoreResults":end<rows.len()||status=="running"}}),
                )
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
            }
        }
    }
}
fn scan(
    dir: &Dir,
    root: &Path,
    re: &Regex,
    glob: Option<&GlobMatcher>,
    s: &Session,
    max: usize,
    hidden: bool,
    limit: Duration,
    context: usize,
) -> Result<String> {
    let mut dirs = vec![root.to_owned()];
    let mut visited = 0;
    let mut partial = false;
    while let Some(p) = dirs.pop() {
        if s.cancel.load(Ordering::Acquire) {
            return Ok("stopped".into());
        }
        if s.started.elapsed() > limit {
            return Ok("timed_out".into());
        }
        let list = match dir.read_dir(&p) {
            Ok(l) => l,
            Err(_) => {
                partial = true;
                continue;
            }
        };
        for e in list {
            if s.cancel.load(Ordering::Acquire) {
                return Ok("stopped".into());
            }
            if s.started.elapsed() > limit {
                return Ok("timed_out".into());
            }
            visited += 1;
            if visited > 20000 {
                return Ok("partial: preview file limit reached".into());
            }
            let e = match e {
                Ok(e) => e,
                Err(_) => {
                    partial = true;
                    continue;
                }
            };
            let name = e.file_name();
            let name_str = name.to_string_lossy();
            if !hidden && name_str.starts_with('.') {
                continue;
            }
            let path = p.join(&name);
            let ty = match e.file_type() {
                Ok(t) => t,
                Err(_) => {
                    partial = true;
                    continue;
                }
            };
            if ty.is_symlink() {
                continue;
            }
            if ty.is_dir() {
                dirs.push(path);
                continue;
            }
            if !ty.is_file() {
                continue;
            }
            if glob.is_some_and(|g| !g.is_match(&path) && !g.is_match(Path::new(&name))) {
                continue;
            }
            let mut found = vec![];
            if s.kind == "files" {
                if re.is_match(&name_str) {
                    found.push(format!("📁 {}", path.display()));
                }
            } else {
                let file = match dir.open(&path) {
                    Ok(f) => f,
                    Err(_) => {
                        partial = true;
                        continue;
                    }
                };
                let mut bytes = Vec::new();
                if file.take(1024 * 1024 + 1).read_to_end(&mut bytes).is_err()
                    || bytes.len() > 1024 * 1024
                {
                    partial = true;
                    continue;
                }
                let Ok(text) = String::from_utf8(bytes) else {
                    continue;
                };
                let lines = text.lines().collect::<Vec<_>>();
                for (n, line) in lines.iter().enumerate() {
                    if re.is_match(line) {
                        let shown = line.chars().take(1000).collect::<String>();
                        found.push(format!("📄 {}:{} - {}", path.display(), n + 1, shown));
                        if context > 0 {
                            let end = (n + context + 1).min(lines.len());
                            for (k, l) in lines[n.saturating_sub(context)..end].iter().enumerate() {
                                let row = n.saturating_sub(context) + k;
                                if row != n {
                                    found.push(format!(
                                        "   {}:{} · {}",
                                        path.display(),
                                        row + 1,
                                        l.chars().take(1000).collect::<String>()
                                    ));
                                }
                            }
                        }
                        if found.len() >= max {
                            break;
                        }
                    }
                }
            }
            if !found.is_empty() {
                let mut rows = s.rows.lock().unwrap();
                let remaining = max.saturating_sub(rows.len());
                rows.extend(found.into_iter().take(remaining));
                if rows.len() >= max {
                    return Ok("max_results".into());
                }
            }
        }
    }
    Ok(if partial { "partial" } else { "completed" }.into())
}
