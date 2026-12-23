use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io::{Read, Write},
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
const MAX_OUTPUT: usize = 1024 * 1024;
pub const PROCESS_TOOLS: &[&str] = &[
    "start_process",
    "read_process_output",
    "interact_with_process",
    "force_terminate",
    "list_sessions",
    "list_processes",
    "kill_process",
];
struct Session {
    child: Child,
    output: Arc<Mutex<Vec<u8>>>,
    cursor: usize,
    exit: Option<ExitStatus>,
}
pub struct Processes {
    root: PathBuf,
    allowed: Vec<String>,
    sessions: Mutex<HashMap<u32, Session>>,
}
impl Processes {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            allowed: vec![],
            sessions: Mutex::new(HashMap::new()),
        }
    }
    pub fn set_allowed(&mut self, allowed: Vec<String>) {
        self.allowed = allowed;
    }
    pub fn is_allowed(&self) -> bool {
        !self.allowed.is_empty()
    }
    pub fn invoke(&self, name: &str, a: &Value) -> Result<String> {
        match name {
            "start_process" => self.start(a),
            "list_sessions" => self.list(),
            "read_process_output" => self.read(a, false),
            "interact_with_process" => self.read(a, true),
            "force_terminate" => self.terminate(a),
            "kill_process" => self.terminate(a),
            "list_processes" => self.system_list(),
            _ => bail!("unsupported process tool"),
        }
    }
    fn start(&self, a: &Value) -> Result<String> {
        let cmd = a["command"].as_str().context("missing command")?;
        ensure!(
            self.allowed.iter().any(|c| c == cmd),
            "command not approved in the local preview allowlist"
        );
        ensure!(
            a["shell"]
                .as_str()
                .is_none_or(|s| s == "/bin/sh" || s == "sh"),
            "only /bin/sh supported in preview"
        );
        let mut sessions = self.sessions.lock().unwrap();
        ensure!(sessions.len() < 16, "session limit reached");
        let mut child = Command::new("/bin/sh")
            .args(["-c", cmd])
            .current_dir(&self.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()?;
        let pid = child.id();
        let output = Arc::new(Mutex::new(vec![]));
        let stdout = child.stdout.take().context("missing output pipe")?;
        let stderr = child.stderr.take().context("missing error pipe")?;
        spawn_reader(stdout, output.clone());
        spawn_reader(stderr, output.clone());
        sessions.insert(
            pid,
            Session {
                child,
                output,
                cursor: 0,
                exit: None,
            },
        );
        drop(sessions);
        thread::sleep(Duration::from_millis(
            a["timeout_ms"].as_u64().unwrap_or(100).min(1000),
        ));
        self.read(&json!({"pid":pid}), false)
    }
    fn read(&self, a: &Value, interact: bool) -> Result<String> {
        let pid = pid(a)?;
        let mut sessions = self.sessions.lock().unwrap();
        let s = sessions.get_mut(&pid).context("not an owned session")?;
        if interact {
            let input = a["input"].as_str().context("missing input")?;
            ensure!(input.len() <= 65536, "input too large");
            let mut bytes = input.as_bytes().to_vec();
            if !bytes.ends_with(b"\n") {
                bytes.push(b'\n');
            }
            s.child
                .stdin
                .as_mut()
                .context("process stdin closed")?
                .write_all(&bytes)?;
        }
        thread::sleep(Duration::from_millis(
            a["timeout_ms"].as_u64().unwrap_or(100).min(1000),
        ));
        let status = completed_status(s)?;
        let out = s.output.lock().unwrap();
        let txt = String::from_utf8_lossy(&out);
        let lines = txt.lines().collect::<Vec<_>>();
        let offset = a["offset"].as_i64().unwrap_or(0);
        let start = if offset < 0 {
            lines
                .len()
                .saturating_sub(offset.unsigned_abs().min(usize::MAX as u64) as usize)
        } else if offset == 0 {
            s.cursor.min(lines.len())
        } else {
            (offset as usize).min(lines.len())
        };
        let end = (start + a["length"].as_u64().unwrap_or(1000).clamp(1, 10000) as usize)
            .min(lines.len());
        let chunk = lines[start..end].join("\n");
        s.cursor = if status.is_none() && end == lines.len() && !txt.ends_with('\n') {
            end.saturating_sub(1)
        } else {
            end
        };

        Ok(json!({"pid":pid,"output":chunk,"status":if status.is_some(){"completed"}else{"running"},"exitCode":status.and_then(|s|s.code()),"truncated":out.len()>=MAX_OUTPUT}).to_string())
    }
    fn list(&self) -> Result<String> {
        let mut m = self.sessions.lock().unwrap();
        let mut out = vec![];
        for (pid, s) in m.iter_mut() {
            let st = completed_status(s)?;
            out.push(json!({"pid":pid,"status":if st.is_some(){"completed"}else{"running"}}));
        }
        Ok(json!(out).to_string())
    }
    fn system_list(&self) -> Result<String> {
        let uid = unsafe { libc::geteuid() }.to_string();
        let out = Command::new("/bin/ps")
            .args(["-u", &uid, "-o", "pid=,pcpu=,pmem=,comm="])
            .output()?;
        ensure!(out.status.success(), "ps could not list processes");
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text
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
            .join("\n"))
    }
    fn terminate(&self, a: &Value) -> Result<String> {
        let pid = pid(a)?;
        let mut m = self.sessions.lock().unwrap();
        let mut s = m.remove(&pid).context("not an owned session")?;
        kill_owned(&mut s)?;
        Ok(format!("Process {pid} terminated"))
    }
}
fn pid(a: &Value) -> Result<u32> {
    let p = a["pid"].as_u64().context("invalid PID")?;
    ensure!(p > 0 && p <= i32::MAX as u64, "invalid PID");
    Ok(p as u32)
}
fn spawn_reader<R: Read + Send + 'static>(mut r: R, output: Arc<Mutex<Vec<u8>>>) {
    thread::spawn(move || {
        let mut b = [0; 4096];
        while let Ok(n) = r.read(&mut b) {
            if n == 0 {
                break;
            }
            let mut out = output.lock().unwrap();
            let room = MAX_OUTPUT.saturating_sub(out.len());
            out.extend_from_slice(&b[..n.min(room)]);
        }
    });
}
fn completed_status(s: &mut Session) -> Result<Option<ExitStatus>> {
    if s.exit.is_some() {
        return Ok(s.exit);
    }
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let pid = s.child.id();
    // WNOWAIT keeps the exited leader unreaped until its owned process group is cleaned up.
    // The PID cannot be recycled before our wait, avoiding a PID-reuse signal.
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
    s.exit = Some(s.child.wait()?);
    Ok(s.exit)
}
fn kill_owned(s: &mut Session) -> Result<()> {
    if completed_status(s)?.is_none() {
        let pid = s.child.id() as i32;
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        };
        s.exit = Some(s.child.wait()?);
    }
    Ok(())
}
impl Drop for Processes {
    fn drop(&mut self) {
        if let Ok(m) = self.sessions.get_mut() {
            for s in m.values_mut() {
                let _ = kill_owned(s);
            }
        }
    }
}
