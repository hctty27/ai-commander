//! Intent-level accident prevention for native MCP calls. This is NOT a
//! sandbox: arbitrary programs still have the installing OS user's rights.
use anyhow::{Result, ensure};
use std::path::{Component, Path, PathBuf};

const MESSAGE: &str = "AI Commander cannot manage its own installation from MCP. Use the local CLI/tray or signed web update.";

pub(crate) fn startup_paths(home: &Path, protected: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let shim = home.join(".local/bin/ai-commander");
        if shim
            .canonicalize()
            .ok()
            .is_some_and(|p| protected.iter().any(|r| p.starts_with(r)))
        {
            paths.push(shim);
        }
        let unit = PathBuf::from("/etc/systemd/system/ai-commander.service");
        // Only reserve the actual installed unit, not a coincidentally named
        // third-party service. Its generated ExecStart identifies the binary.
        if std::fs::read_to_string(&unit).ok().is_some_and(|body| {
            protected.iter().any(|r| {
                let binary = if r.is_dir() {
                    r.join("agent")
                } else {
                    r.clone()
                };
                body.lines().any(|line| {
                    line.strip_prefix("ExecStart=").is_some_and(|value| {
                        let quoted = format!("\"{}\"", binary.display());
                        value
                            .strip_prefix(quoted.as_str())
                            .or_else(|| binary.to_str().and_then(|p| value.strip_prefix(p)))
                            .is_some_and(|tail| tail.is_empty() || tail.starts_with(' '))
                    })
                })
            })
        }) {
            paths.extend([
                unit,
                PathBuf::from("/etc/systemd/system/multi-user.target.wants/ai-commander.service"),
                PathBuf::from("/etc/systemd/system/ai-commander.service.d"),
            ]);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(subject) = crate::os_user_identity::actual_subject(false) {
            if let Some(sid) = subject.as_str().strip_prefix("sid:") {
                for root in protected {
                    if !root.is_dir() || !root.join("agent-tray.exe").is_file() {
                        continue;
                    }
                    let name = task_name(sid, root);
                    if let Some(windir) = std::env::var_os("WINDIR") {
                        paths.push(PathBuf::from(windir).join("System32/Tasks").join(&name));
                    }
                    let leaf = name.replace("AI-Commander-Boot-", "AI-Commander-Startup-") + ".lnk";
                    paths.push(
                        home.join("AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup")
                            .join(leaf),
                    );
                }
            }
        }
    }
    paths
}

#[cfg(windows)]
fn task_name(sid: &str, prefix: &Path) -> String {
    use sha2::{Digest, Sha256};
    let prefix = prefix.to_string_lossy();
    let canonical = if prefix.starts_with(r"\\?\") {
        prefix.into_owned()
    } else {
        format!(r"\\?\{prefix}")
    };
    let digest = Sha256::digest(format!("{sid}|{canonical}").as_bytes());
    format!(
        "AI-Commander-Boot-{}",
        digest[..12]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>()
    )
}

fn normalized(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            _ => result.push(c.as_os_str()),
        }
    }
    result
}

pub(crate) fn within(root: &Path, candidate: &Path) -> bool {
    #[cfg(windows)]
    {
        let clean = |p: &Path| {
            p.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .replace('/', "\\")
                .to_ascii_lowercase()
        };
        let root = clean(root);
        let candidate = clean(candidate);
        candidate == root
            || candidate
                .strip_prefix(root.as_str())
                .is_some_and(|tail| tail.starts_with('\\'))
    }
    #[cfg(not(windows))]
    {
        candidate.starts_with(root)
    }
}

// Small literal-word scanner for direct, accidental calls only. It never
// executes/expands script text, and deliberately does not claim to interpret
// arbitrary shell programs. Separators and redirections are recognized only
// outside quotes.
fn words(command: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let mut line = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let flush = |word: &mut String, line: &mut Vec<String>| {
        if !word.is_empty() {
            line.push(std::mem::take(word));
        }
    };
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else {
                word.push(c);
            }
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '\\' if !cfg!(windows) => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            ';' | '\n' | '|' | '&' => {
                flush(&mut word, &mut line);
                if !line.is_empty() {
                    commands.push(std::mem::take(&mut line));
                }
            }
            '>' => {
                flush(&mut word, &mut line);
                if chars.peek() == Some(&'>') {
                    chars.next();
                }
                line.push("\0redirect".into());
            }
            c if c.is_whitespace() => flush(&mut word, &mut line),
            _ => word.push(c),
        }
    }
    flush(&mut word, &mut line);
    if !line.is_empty() {
        commands.push(line);
    }
    commands
}

pub(super) struct AgentSelfProtection {
    cwd: PathBuf,
    home: PathBuf,
    controls: Vec<PathBuf>,
    startup: Vec<PathBuf>,
    executables: Vec<PathBuf>,
    pid: u32,
}
impl AgentSelfProtection {
    pub(super) fn new(cwd: &Path, home: &Path, protected: &[PathBuf]) -> Self {
        let mut executables = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            executables.push(exe);
        }
        for p in protected {
            if p.is_dir() {
                for name in if cfg!(windows) {
                    &["agent.exe", "agent-tray.exe"][..]
                } else {
                    &["agent"][..]
                } {
                    executables.push(p.join(name));
                }
            }
        }
        let startup = startup_paths(home, protected);
        Self {
            cwd: cwd.to_owned(),
            home: home.to_owned(),
            controls: protected.to_vec(),
            startup,
            executables,
            pid: std::process::id(),
        }
    }

    fn literal_path(&self, value: &str) -> PathBuf {
        let path = if let Some(p) = value
            .strip_prefix("~/")
            .or_else(|| value.strip_prefix("$HOME/"))
        {
            self.home.join(p)
        } else if cfg!(windows) {
            let value = value.replace('/', "\\");
            let lower = value.to_ascii_lowercase();
            if let Some(rest) = lower
                .strip_prefix("$env:localappdata\\")
                .or_else(|| lower.strip_prefix("%localappdata%\\"))
            {
                self.home.join("AppData/Local").join(rest)
            } else {
                PathBuf::from(value)
            }
        } else {
            PathBuf::from(value)
        };
        normalized(&if path.is_absolute() {
            path
        } else {
            self.cwd.join(path)
        })
    }

    fn owns_path(&self, value: &str, ancestors: bool) -> bool {
        let literal = self.literal_path(value);
        let effective = literal.canonicalize().unwrap_or_else(|_| literal.clone());
        self.controls.iter().chain(&self.startup).any(|p| {
            within(p, &literal)
                || within(p, &effective)
                || (ancestors && (within(&literal, p) || within(&effective, p)))
        })
    }

    fn owns_exe(&self, value: &str) -> bool {
        let path = self.literal_path(value);
        let mut candidates = if value.contains(['/', '\\']) {
            vec![path]
        } else {
            Vec::new()
        };
        // Respect first matching PATH executable, not an unrelated program
        // merely called "agent". Direct full paths are checked separately.
        if !value.contains(['/', '\\']) {
            if let Some(paths) = std::env::var_os("PATH") {
                for directory in std::env::split_paths(&paths) {
                    let candidate = directory.join(value);
                    let exe = if cfg!(windows) && candidate.extension().is_none() {
                        candidate.with_extension("exe")
                    } else {
                        candidate
                    };
                    if exe.is_file() {
                        candidates.push(exe);
                        break;
                    }
                }
            }
        }
        candidates.iter().any(|candidate| {
            let effective = candidate
                .canonicalize()
                .unwrap_or_else(|_| candidate.clone());
            self.executables.iter().any(|p| {
                let p = p.canonicalize().unwrap_or_else(|_| p.clone());
                within(&p, &effective) && within(&effective, &p)
            })
        })
    }

    pub(super) fn check(&self, tool: &str, args: &serde_json::Value) -> Result<()> {
        if matches!(tool, "kill_process" | "force_terminate") {
            ensure!(args["pid"].as_u64() != Some(self.pid as u64), MESSAGE);
        }
        let value = match tool {
            "start_process" => args["command"].as_str(),
            "interact_with_process" => args["input"].as_str(),
            _ => None,
        };
        if let Some(command) = value {
            for line in words(command) {
                ensure!(!self.mutates_self(&line), MESSAGE);
            }
        }
        Ok(())
    }

    fn mutates_self(&self, line: &[String]) -> bool {
        let line = line.iter().map(String::as_str).collect::<Vec<_>>();
        let mut first = 0;
        while line
            .get(first)
            .is_some_and(|w| matches!(*w, "sudo" | "command" | "exec" | "nohup"))
        {
            first += 1;
        }
        let Some(executable) = line.get(first) else {
            return false;
        };
        let name = executable
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(executable)
            .to_ascii_lowercase();
        let name = name.strip_suffix(".exe").unwrap_or(&name);
        let args = &line[first + 1..];
        let lower = args
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect::<Vec<_>>();
        if self.owns_exe(executable) {
            let read_only = matches!(
                lower.first().map(String::as_str),
                Some("version" | "--version" | "--help" | "status")
            ) || lower.first().is_some_and(|s| s == "remote")
                && matches!(
                    lower.get(1).map(String::as_str),
                    Some("--status-os-user-pair" | "--web-update-status")
                );
            if !read_only {
                return true;
            }
        }

        #[cfg(target_os = "linux")]
        if self
            .startup
            .iter()
            .any(|p| p == Path::new("/etc/systemd/system/ai-commander.service"))
        {
            let unit = args
                .iter()
                .any(|s| matches!(*s, "ai-commander" | "ai-commander.service"));
            if unit
                && ((name == "systemctl"
                    && lower.iter().any(|s| {
                        matches!(
                            s.as_str(),
                            "start"
                                | "stop"
                                | "restart"
                                | "try-restart"
                                | "reload"
                                | "reload-or-restart"
                                | "reload-or-try-restart"
                                | "enable"
                                | "disable"
                                | "mask"
                                | "unmask"
                                | "kill"
                                | "edit"
                                | "revert"
                                | "reenable"
                        )
                    }))
                    || (name == "service"
                        && lower.iter().any(|s| {
                            matches!(
                                s.as_str(),
                                "start" | "stop" | "restart" | "reload" | "force-reload"
                            )
                        })))
            {
                return true;
            }
        }
        #[cfg(windows)]
        {
            let own_task = self
                .startup
                .iter()
                .filter_map(|p| p.file_name()?.to_str())
                .any(|name| {
                    name.starts_with("AI-Commander-Boot-")
                        && args
                            .iter()
                            .any(|v| name.eq_ignore_ascii_case(v.trim_start_matches('\\')))
                });
            if own_task
                && (matches!(
                    name,
                    "stop-scheduledtask"
                        | "unregister-scheduledtask"
                        | "disable-scheduledtask"
                        | "enable-scheduledtask"
                        | "set-scheduledtask"
                        | "start-scheduledtask"
                        | "register-scheduledtask"
                ) || name == "schtasks"
                    && lower.iter().any(|s| {
                        matches!(
                            s.as_str(),
                            "/end" | "/delete" | "/change" | "/run" | "/create"
                        )
                    }))
            {
                return true;
            }
        }
        if matches!(name, "kill" | "taskkill" | "stop-process")
            && args.iter().any(|s| s.parse::<u32>().ok() == Some(self.pid))
        {
            return true;
        }

        if args
            .windows(2)
            .any(|pair| pair[0] == "\0redirect" && self.owns_path(pair[1], false))
        {
            return true;
        }
        match name {
            "rm" | "rmdir" | "mv" | "unlink" | "truncate" | "touch" | "chmod" | "chown" | "tee"
            | "remove-item" | "ri" | "del" | "erase" | "move-item" | "rename-item" => args
                .iter()
                .filter(|s| !s.starts_with('-'))
                .any(|s| self.owns_path(s, true)),
            "cp" | "copy" | "copy-item" => {
                args.last().is_some_and(|s| self.owns_path(s, false))
                    || args.windows(2).any(|p| {
                        p[0].eq_ignore_ascii_case("-Destination") && self.owns_path(p[1], false)
                    })
            }
            "set-content" | "add-content" | "out-file" | "new-item" => {
                args.first().is_some_and(|s| self.owns_path(s, false))
                    || args.windows(2).any(|p| {
                        matches!(
                            p[0].to_ascii_lowercase().as_str(),
                            "-path" | "-literalpath" | "-filepath"
                        ) && self.owns_path(p[1], false)
                    })
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn direct_protection_targets_only_own_state() {
        let tmp =
            std::env::temp_dir().join(format!("aic-self-protection-{}", uuid::Uuid::new_v4()));
        let prefix = tmp.join("installed");
        std::fs::create_dir_all(&prefix).unwrap();
        let own = prefix.join(if cfg!(windows) { "agent.exe" } else { "agent" });
        std::fs::write(&own, "").unwrap();
        let other = tmp.join(if cfg!(windows) { "agent.exe" } else { "agent" });
        std::fs::write(&other, "").unwrap();
        let mut guard = AgentSelfProtection::new(&tmp, &tmp, &[prefix.clone()]);
        #[cfg(target_os = "linux")]
        {
            guard
                .startup
                .push(PathBuf::from("/etc/systemd/system/ai-commander.service"));
            assert!(
                guard
                    .check(
                        "start_process",
                        &json!({"command":"systemctl restart ai-commander.service"})
                    )
                    .is_err()
            );
            assert!(
                guard
                    .check(
                        "start_process",
                        &json!({"command":"systemctl status ai-commander.service"})
                    )
                    .is_ok()
            );
            assert!(
                guard
                    .check(
                        "start_process",
                        &json!({"command":"systemctl restart unrelated.service"})
                    )
                    .is_ok()
            );
        }
        #[cfg(windows)]
        {
            let task = task_name("S-1-5-21-123", &prefix);
            guard.startup.push(tmp.join(&task));
            assert!(
                guard
                    .check(
                        "start_process",
                        &json!({"command":format!("schtasks /end /tn \\{task}")})
                    )
                    .is_err()
            );
            assert!(
                guard
                    .check(
                        "start_process",
                        &json!({"command":format!("schtasks /query /tn \\{task}")})
                    )
                    .is_ok()
            );
            assert!(
                guard
                    .check(
                        "start_process",
                        &json!({"command":"schtasks /end /tn unrelated"})
                    )
                    .is_ok()
            );
        }
        let call = |command: String| guard.check("start_process", &json!({"command": command}));
        assert!(call(format!("\"{}\" update", own.display())).is_err());
        assert!(call(format!("\"{}\" version", own.display())).is_ok());
        assert!(call(format!("\"{}\" update", other.display())).is_ok());
        assert!(call(format!("echo hi; rm \"{}\"", prefix.display())).is_err());
        assert!(call(format!("echo \"rm {}\"", prefix.display())).is_ok());
        assert!(call(format!("echo \"> \" \"{}\"", prefix.display())).is_ok());
        assert!(call(format!("echo hi > \"{}\"", own.display())).is_err());
        assert!(call(format!("kill {}", guard.pid)).is_err());
        assert!(
            guard
                .check(
                    "interact_with_process",
                    &json!({"input": format!("\"{}\" uninstall", own.display())})
                )
                .is_err()
        );
        assert!(
            guard
                .check("force_terminate", &json!({"pid": guard.pid}))
                .is_err()
        );
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
