//! Synthetic local-only actual execution proof for the dormant OS-user kernel.
//! This module is compiled only under cfg(test); never remotely reachable.
use super::*;
use crate::local_policy::os_user::{LegacyScope, OsUserReceiptV3, OsUserSubject};
use std::path::Path;

const ORIGIN: &str = "https://synthetic.invalid";

#[cfg(target_os = "linux")]
fn current_subject() -> Result<OsUserSubject> {
    let effective = unsafe { libc::geteuid() };
    ensure!(
        effective == unsafe { libc::getuid() }
            && unsafe { libc::getegid() } == unsafe { libc::getgid() },
        "fixture must use ordinary current UID/GID"
    );
    OsUserSubject::linux_uid(effective)
}

#[cfg(windows)]
fn current_subject() -> Result<OsUserSubject> {
    use std::{
        mem::size_of,
        os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let mut handle = null_mut();
    ensure!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } != 0,
        "open current token"
    );
    let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut size = 0;
    ensure!(
        unsafe {
            GetTokenInformation(
                owned.as_raw_handle(),
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut size,
            )
        } != 0,
        "read token elevation"
    );
    ensure!(
        elevation.TokenIsElevated == 0,
        "fixture requires actual non-elevated ordinary account"
    );
    let exe = PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot unavailable")?)
        .join("System32/whoami.exe");
    let out = std::process::Command::new(exe)
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    ensure!(out.status.success(), "whoami failed");
    let text = String::from_utf8_lossy(&out.stdout);
    let sid = text
        .split('"')
        .find(|s| s.starts_with("S-1-"))
        .context("missing actual token SID")?;
    OsUserSubject::windows_sid(sid)
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Result<Self> {
        let path =
            std::env::temp_dir().join(format!("aic-actual-admission-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path)?;
        Ok(Self(path.canonicalize()?))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Deliberately not a product grant type. Real relay/device principal proof
// remains separate. This fixture checks exact local receipt/current token and
// models one authenticated, one-use job approval without fabricating TLS proof.
struct SyntheticGrant {
    receipt: OsUserReceiptV3,
    subject: OsUserSubject,
    cwd: PathBuf,
    nonce: uuid::Uuid,
}
struct SyntheticApprovedJob {
    grant: uuid::Uuid,
    tool: String,
    args: Value,
}
impl SyntheticGrant {
    fn for_fixture(cwd: &Path) -> Result<Self> {
        let subject = current_subject()?;
        let receipt = OsUserReceiptV3::from_confirmed_local_install(&subject, cwd, ORIGIN)?;
        Ok(Self {
            receipt,
            subject,
            cwd: cwd.to_owned(),
            nonce: uuid::Uuid::new_v4(),
        })
    }
    fn approve_fixture_job(&self, a: &Value) -> SyntheticApprovedJob {
        self.approve_fixture_tool("start_process", a)
    }
    fn approve_fixture_tool(&self, tool: &str, a: &Value) -> SyntheticApprovedJob {
        SyntheticApprovedJob {
            grant: self.nonce,
            tool: tool.to_owned(),
            args: a.clone(),
        }
    }
    fn validate(
        &self,
        processes: &Processes,
        tool: &str,
        a: &Value,
        approved: SyntheticApprovedJob,
    ) -> Result<()> {
        ensure!(
            approved.grant == self.nonce && approved.tool == tool && approved.args == *a,
            "synthetic authenticated job mismatch"
        );
        ensure!(
            processes.root == self.cwd && self.subject == current_subject()?,
            "fixture current token/cwd mismatch"
        );
        self.receipt
            .validate_launch(3, &self.subject, &self.cwd, ORIGIN, LegacyScope::default())
    }
}

fn invoke_fixture(
    processes: &Processes,
    grant: &SyntheticGrant,
    name: &str,
    a: &Value,
    approved: SyntheticApprovedJob,
) -> Value {
    match grant.validate(processes, name, a, approved) {
        Ok(()) => processes.invoke_os_user_checked(name, a, 1000),
        Err(error) => fail(format!("{error:#}")),
    }
}
fn invoke_fixture_start(
    processes: &Processes,
    grant: &SyntheticGrant,
    a: &Value,
    approved: SyntheticApprovedJob,
) -> Value {
    invoke_fixture(processes, grant, "start_process", a, approved)
}

fn actual_start(processes: &Processes, grant: &SyntheticGrant, cmd: &str) -> Result<Value> {
    let args = json!({"command":cmd,"timeout_ms":3000});
    let result = invoke_fixture_start(processes, grant, &args, grant.approve_fixture_job(&args));
    ensure!(
        result["isError"] != true,
        "actual admitted start refused: {result}"
    );
    Ok(result)
}

fn complete_output(processes: &Processes, start: &Value) -> Result<String> {
    let id = start["structuredContent"]["pid"]
        .as_u64()
        .context("missing actual session id")? as u32;
    let session = processes.owned(id)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(end) = session.refresh()? {
            ensure!(
                end.status.success(),
                "actual fixture command exited nonzero: {:?}",
                end.status
            );
            let buffer = session.output.buffer.lock().unwrap();
            if buffer.readers == 0 {
                return Ok(buffer
                    .since(Snapshot {
                        bytes: 0,
                        streams: [0, 0],
                    })
                    .0);
            }
            drop(buffer);
        }
        ensure!(
            Instant::now() < deadline,
            "actual fixture command timed out"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
#[ignore = "requires actual ordinary isolated account; run explicit native proof"]
fn actual_os_user_native_terminal_lifecycle() -> Result<()> {
    let fixture = Fixture::new()?;
    let grant = SyntheticGrant::for_fixture(&fixture.0)?;
    println!("ACTUAL_OS_USER_SUBJECT {}", grant.subject.as_str());
    let processes = Processes::new(fixture.0.clone());
    assert!(
        !processes.retains_for_handoff(),
        "empty native runtime must permit planned handoff"
    );
    assert!(!processes.is_allowed(), "legacy lists must stay empty");
    #[cfg(target_os = "linux")]
    let (write, list, read, unseen, script, blocked, unsupported, malformed) = (
        "printf '%s\\n' alpha > sample.txt",
        "ls -1",
        "cat sample.txt | grep alpha",
        "sh ./unseen.sh",
        "unseen.sh",
        "sudo printf unexpected > BLOCKED_MUST_NOT_EXIST",
        "env -S 'printf unexpected' > UNSUPPORTED_MUST_NOT_EXIST",
        "printf 'unterminated",
    );
    #[cfg(windows)]
    let (write, list, read, unseen, script, blocked, unsupported, malformed) = (
        "Set-Content -LiteralPath 'sample.txt' -Value 'alpha'",
        "Get-ChildItem -Name",
        "Get-Content 'sample.txt' | Select-String 'alpha'",
        "& .\\unseen.ps1",
        "unseen.ps1",
        "net.exe help > BLOCKED_MUST_NOT_EXIST",
        "Invoke-Expression 'Write-Output unexpected' > UNSUPPORTED_MUST_NOT_EXIST",
        "Write-Output 'unterminated",
    );
    #[cfg(target_os = "linux")]
    std::fs::write(fixture.0.join(script), "printf '%s\\n' unseen-ok\n")?;
    #[cfg(windows)]
    std::fs::write(fixture.0.join(script), "Write-Output 'unseen-ok'\r\n")?;
    // Existing preview path still refuses this same ordinary command:
    let legacy = processes.invoke("start_process", &json!({"command":write}), 1000);
    assert_eq!(legacy["isError"], true);
    assert!(!fixture.0.join("sample.txt").exists());
    let start = actual_start(&processes, &grant, write)?;
    complete_output(&processes, &start)?;
    assert!(
        processes.retains_for_handoff(),
        "completed native output remains readable and must not be cleared by standby handoff"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.0.join("sample.txt"))?.trim(),
        "alpha"
    );
    let listing = actual_start(&processes, &grant, list)?;
    assert!(complete_output(&processes, &listing)?.contains("sample.txt"));
    let read = actual_start(&processes, &grant, read)?;
    assert!(complete_output(&processes, &read)?.contains("alpha"));
    println!("ACTUAL_ORDINARY_WRITE_LIST_READ_PIPELINE_OK");
    let warned = actual_start(&processes, &grant, unseen)?;
    assert!(
        warned["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("blocklist could not check")
    );
    assert_eq!(
        warned["structuredContent"]["unseenPrograms"][0]["inFile"],
        true
    );
    assert!(complete_output(&processes, &warned)?.contains("unseen-ok"));
    println!(
        "ACTUAL_UNSEEN_WARNING {}",
        warned["structuredContent"]["unseenPrograms"]
    );
    // Real product tool lifecycle: ordinary shell-owned data reader,
    // verified tool invocation, input, result page, session list, both owned
    // termination names and non-owned PID refusal. Commands are synthetic.
    let cat = actual_start(&processes, &grant, "cat")?;
    let pid = cat["structuredContent"]["pid"]
        .as_u64()
        .context("missing owned cat pid")?;
    let call = |name: &str, args: Value| -> Value {
        invoke_fixture(
            &processes,
            &grant,
            name,
            &args,
            grant.approve_fixture_tool(name, &args),
        )
    };
    let sent = call(
        "interact_with_process",
        json!({"pid":pid,"input":"hello fixture","wait_for_prompt":false}),
    );
    ensure!(
        sent["isError"] != true,
        "owned ordinary input refused: {sent}"
    );
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let page = call(
            "read_process_output",
            json!({"pid":pid,"offset":0,"length":100}),
        );
        ensure!(page["isError"] != true, "owned output read refused: {page}");
        if page["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("hello fixture")
        {
            break;
        }
        ensure!(Instant::now() < until, "owned ordinary input not echoed");
        thread::sleep(Duration::from_millis(30));
    }
    let denied = call(
        "interact_with_process",
        json!({"pid":pid,"input":"sudo BLOCKED_INPUT_MUST_NOT_BE_SENT","wait_for_prompt":false}),
    );
    assert_eq!(denied["isError"], true);
    let page = call(
        "read_process_output",
        json!({"pid":pid,"offset":0,"length":100}),
    );
    assert!(
        !page["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("BLOCKED_INPUT_MUST_NOT_BE_SENT")
    );
    let listed = call("list_sessions", json!({}));
    ensure!(
        listed["isError"] != true
            && listed["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .contains(&pid.to_string()),
        "owned session list missing pid"
    );
    let killed = call("kill_process", json!({"pid":pid}));
    ensure!(killed["isError"] != true, "owned kill failed");
    let cat2 = actual_start(&processes, &grant, "cat")?;
    let id2 = cat2["structuredContent"]["pid"]
        .as_u64()
        .context("missing second pid")?;
    let stopped = call("force_terminate", json!({"pid":id2}));
    ensure!(stopped["isError"] != true, "owned force terminate failed");
    assert_eq!(
        call("kill_process", json!({"pid":u32::MAX}))["isError"],
        true
    );
    println!("ACTUAL_VERIFIED_OWNED_INTERACT_READ_LIST_TERMINATE_OK");
    let before = processes.sessions.lock().unwrap().len();
    for command in [blocked, unsupported, malformed] {
        let a = json!({"command":command});
        let result = invoke_fixture_start(&processes, &grant, &a, grant.approve_fixture_job(&a));
        assert_eq!(result["isError"], true, "{command}: {result}");
    }
    let a = json!({"command":write});
    let mismatched = grant.approve_fixture_job(&json!({"command":list}));
    assert_eq!(
        invoke_fixture_start(&processes, &grant, &a, mismatched)["isError"],
        true
    );
    assert_eq!(processes.sessions.lock().unwrap().len(), before);
    assert!(!fixture.0.join("BLOCKED_MUST_NOT_EXIST").exists());
    assert!(!fixture.0.join("UNSUPPORTED_MUST_NOT_EXIST").exists());
    println!("ACTUAL_REFUSED_AND_MISMATCHED_NO_SPAWN");
    processes.disconnect()?;
    assert!(
        !processes.retains_for_handoff(),
        "confirmed native cleanup releases planned handoff gate"
    );
    assert!(processes.sessions.lock().unwrap().is_empty());
    println!("ACTUAL_OWNED_SESSION_CLEANUP_OK");
    Ok(())
}
