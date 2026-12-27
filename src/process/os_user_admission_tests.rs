//! Synthetic local-only actual execution proof for the dormant OS-user kernel.
//! This module is compiled only under cfg(test); never remotely reachable.
use super::*;
use crate::local_policy::os_user::{
    FROZEN_DEFAULT_BLOCKED_COMMANDS, LegacyScope, OsUserReceiptV3, OsUserSubject,
};
use std::path::Path;

#[cfg(target_os = "linux")]
#[path = "../command_policy/posix.rs"]
mod parser;
#[cfg(windows)]
#[path = "../../tests/windows_policy_probe/src/lib.rs"]
mod parser;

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

fn classify(cmd: &str) -> parser::Verdict {
    #[cfg(target_os = "linux")]
    {
        parser::inspect_posix(cmd, FROZEN_DEFAULT_BLOCKED_COMMANDS)
    }
    #[cfg(windows)]
    {
        let ast = parser::tests::run_ast_worker(&[cmd]);
        parser::inspect_powershell(cmd, &ast[0], FROZEN_DEFAULT_BLOCKED_COMMANDS)
    }
}

fn invoke_fixture_start(
    processes: &Processes,
    grant: &SyntheticGrant,
    a: &Value,
    approved: SyntheticApprovedJob,
) -> Value {
    (||->Result<Value>{
        grant.validate(processes,"start_process",a,approved)?;
        // No per-command allowlist or review path is consulted in this
        // test-only local typed context; legacy start remains unchanged.
        ensure!(processes.allowed.is_empty()&&processes.review_commands.is_empty(),"legacy authority mixed into fixture");
        let cmd=a["command"].as_str().context("missing command")?;
        ensure!(cmd.len()<=512 && cmd.trim()!="node:local","parser proof bound or unimplemented runtime");
        let shell=a["shell"].as_str().unwrap_or(platform::SHELL);
        ensure!(platform::shell_supported(shell),platform::SHELL_ERROR);
        let timeout=integer(a,"timeout_ms",1000,u64::MAX)?;
        let verbose=boolean(a,"verbose_timing",false)?;
        let verdict=classify(cmd);
        let warnings=match verdict{
            parser::Verdict::Allowed=>vec![],
            parser::Verdict::Unseen(items)=>items,
            parser::Verdict::Blocked(rule)=>bail!("blocked command rule: {rule}"),
            parser::Verdict::Failed=>bail!("command parse failed"),
            parser::Verdict::Unsupported=>bail!("command syntax is not supported by this kernel"),
        };
        processes.cleanup()?;
        let mut result=processes.start_admitted(cmd,shell,timeout,verbose,1000,Instant::now())?;
        if !warnings.is_empty(){
            let records=warnings.iter().map(|item|json!({"what":item.what,"inFile":item.in_file})).collect::<Vec<_>>();
            let mut text=result["content"][0]["text"].as_str().unwrap_or("").to_owned();
            text.push_str("\n⚠️ Command policy could not inspect programs selected at runtime or inside script files:\n");
            for item in &warnings{text.push_str(&format!("  {}\n",item.what));}
            result["content"][0]["text"]=json!(text);
            result["structuredContent"]["unseenPrograms"]=json!(records);
        }
        Ok(result)
    })().unwrap_or_else(|e|fail(format!("{e:#}")))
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
            let buffer = session.output.buffer.lock().unwrap();
            if buffer.readers == 0 {
                let output = buffer.since(Snapshot { bytes: 0, streams: [0, 0] }).0;
                println!("ACTUAL owned result id={id} status={:?} stdout={:?} stderr={:?}", end.status, buffer.streams[0].text, buffer.streams[1].text);
                ensure!(end.status.success(), "actual fixture command exited nonzero: {:?}", end.status);
                return Ok(output);
            }
            drop(buffer);
        }
        if Instant::now() >= deadline {
            let buffer = session.output.buffer.lock().unwrap();
            let snapshot = buffer.since(Snapshot { bytes: 0, streams: [0, 0] }).0;
            println!("ACTUAL fixture timeout id={id} readers={} output={snapshot:?}", buffer.readers);
            drop(buffer);
            let _ = processes.disconnect();
            bail!("actual fixture command timed out");
        }
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn actual_os_user_admission_existing_process_lifecycle() -> Result<()> {
    let fixture = Fixture::new()?;
    let grant = SyntheticGrant::for_fixture(&fixture.0)?;
    println!("ACTUAL_OS_USER_SUBJECT {}", grant.subject.as_str());
    let processes = Processes::new(fixture.0.clone());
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
    #[cfg(windows)]
    {
        // Legacy exact-command authority remains unchanged; only built-in
        // module discovery gets the fixed trusted system directory.
        let command = "Set-Content -LiteralPath 'legacy.txt' -Value 'legacy'; Get-Content -LiteralPath 'legacy.txt'";
        let mut legacy = Processes::new(fixture.0.clone());
        legacy.set_allowed(vec![command.to_owned()]);
        let allowed = legacy.invoke("start_process", &json!({"command":command,"timeout_ms":3000}), 1000);
        ensure!(allowed["isError"] != true, "legacy exact command rejected: {allowed}");
        assert!(complete_output(&legacy,&allowed)?.contains("legacy"));
        assert_eq!(std::fs::read_to_string(fixture.0.join("legacy.txt"))?.trim(),"legacy");
        assert_eq!(legacy.invoke("start_process", &json!({"command":write}),1000)["isError"],true);
        assert!(!fixture.0.join("sample.txt").exists());
        legacy.disconnect()?;
        println!("ACTUAL_LEGACY_EXACT_CMDLET_GATE_OK");
    }
    let start = actual_start(&processes, &grant, write)?;
    complete_output(&processes, &start)?;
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
            .contains("could not inspect")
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
    #[cfg(windows)]
    {
        // Exact fixture job includes tool, arguments and native current
        // ordinary token. Owned lifecycle uses the production operations;
        // shell-capable input is conservatively checked before any send.
        let call = |name: &str, args: Value| -> Value {
            (|| -> Result<Value> {
                grant.validate(&processes,name,&args,grant.approve_fixture_tool(name,&args))?;
                if name == "interact_with_process" {
                    let _ = processes.owned(pid(&args)?)?;
                    let input = args["input"].as_str().context("missing input")?;
                    match classify(input) {
                        parser::Verdict::Allowed => {}
                        parser::Verdict::Unseen(_) => bail!("fixture interaction unexpected unseen"),
                        _ => bail!("fixture input parser refused"),
                    }
                }
                ensure!(matches!(name,"read_process_output"|"interact_with_process"|"list_sessions"|"force_terminate"|"kill_process"),"fixture lifecycle tool");
                Ok(processes.handle(name,&args,1000)?)
            })().unwrap_or_else(|e|fail(format!("{e:#}")))
        };
        let read_host = actual_start(&processes,&grant,"Read-Host")?;
        let id = read_host["structuredContent"]["pid"].as_u64().context("missing Read-Host pid")?;
        let listed = call("list_sessions",json!({}));
        ensure!(listed["isError"] != true && listed["content"][0]["text"].as_str().unwrap_or("").contains(&id.to_string()),"owned list missing Read-Host");
        let refused = call("interact_with_process",json!({"pid":id,"input":"net.exe help","wait_for_prompt":false}));
        assert_eq!(refused["isError"],true);
        let sent = call("interact_with_process",json!({"pid":id,"input":"hello fixture","wait_for_prompt":false}));
        ensure!(sent["isError"] != true,"actual ordinary Read-Host input refused: {sent}");
        let out = complete_output(&processes,&read_host)?;
        assert!(out.contains("hello fixture")&&!out.contains("net.exe help"),"{out}");
        let page = call("read_process_output",json!({"pid":id,"offset":0,"length":100}));
        assert!(page["content"][0]["text"].as_str().unwrap_or("").contains("hello fixture"),"{page}");
        let sleeper = actual_start(&processes,&grant,"Start-Sleep -Seconds 30")?;
        let pid1=sleeper["structuredContent"]["pid"].as_u64().context("missing first sleeper")?;
        ensure!(call("kill_process",json!({"pid":pid1}))["isError"] != true,"owned kill failed");
        let sleeper2 = actual_start(&processes,&grant,"Start-Sleep -Seconds 30")?;
        let pid2=sleeper2["structuredContent"]["pid"].as_u64().context("missing second sleeper")?;
        ensure!(call("force_terminate",json!({"pid":pid2}))["isError"] != true,"owned force terminate failed");
        assert_eq!(call("kill_process",json!({"pid":u32::MAX}))["isError"],true);
        println!("ACTUAL_OWNED_INTERACT_READ_LIST_TERMINATE_OK");
    }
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
    assert!(processes.sessions.lock().unwrap().is_empty());
    println!("ACTUAL_OWNED_SESSION_CLEANUP_OK");
    Ok(())
}
