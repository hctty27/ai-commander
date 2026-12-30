//! Native-only, owner-private local consent mailbox. This is not a network or
//! MCP endpoint. Runtime must publish only a current authenticated request
//! and retain the LocalTicket in memory; reading files never grants access.
//! Same-account OS trust is unchanged; this is not isolation from root or
//! other arbitrary code authorized to execute with the installation owner.
use crate::shared_space_local::LocalShareReceipt;
use ai_commander_protocol::shared_space::SharedSpaceConsentRequest;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const TTL: Duration = Duration::from_secs(600);
const SMALL: usize = 16 * 1024;
const RECEIPTS: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum Record {
    Pending,
    Decision,
    Receipts,
}
impl Record {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Pending => "shared-space-pending.json",
            Self::Decision => "shared-space-decision.json",
            Self::Receipts => "shared-space-receipts.json",
        }
    }
    pub(crate) fn limit(self) -> usize {
        match self {
            Self::Pending | Self::Decision => SMALL,
            Self::Receipts => RECEIPTS,
        }
    }
}

trait PrivateFiles {
    fn transaction<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T>;
    fn read(&self, record: Record) -> Result<Option<Vec<u8>>>;
    fn write(&self, record: Record, bytes: &[u8]) -> Result<()>;
}

#[cfg(target_os = "linux")]
#[path = "shared_space_prompt_linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "shared_space_prompt_windows.rs"]
mod platform;

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPrompt {
    version: u32,
    ticket: Uuid,
    expires: u64,
    request: SharedSpaceConsentRequest,
}
impl LocalPrompt {
    pub fn request(&self) -> &SharedSpaceConsentRequest {
        &self.request
    }

    pub fn space_label(&self) -> String {
        // Do not allow bidi controls from a relay name to disguise identity.
        self.request
            .space_name
            .chars()
            .map(|c| {
                if matches!(c as u32, 0x061c | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f | 0xfeff) {
                    '�'
                } else {
                    c
                }
            })
            .collect()
    }

    fn live(&self, now: u64) -> bool {
        self.version == 1
            && !self.ticket.is_nil()
            && self.request.valid()
            && self
                .expires
                .checked_sub(now)
                .is_some_and(|n| n > 0 && n <= TTL.as_secs())
    }
}

// Deliberately no Deserialize/Clone/Debug. The authenticated runtime must
// retain this exact in-memory ticket; a pending file is not proof.
pub struct LocalTicket {
    prompt: LocalPrompt,
    deadline: Instant,
    consumed: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    version: u32,
    prompt: LocalPrompt,
    approved: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptFile {
    version: u32,
    receipts: Vec<LocalShareReceipt>,
}

fn wall_now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn read_json<T: serde::de::DeserializeOwned>(
    files: &impl PrivateFiles,
    record: Record,
) -> Result<Option<T>> {
    let Some(bytes) = files.read(record)? else {
        return Ok(None);
    };
    ensure!(
        bytes.len() <= record.limit(),
        "private shared-space file too large"
    );
    Ok(Some(serde_json::from_slice(&bytes)?))
}
fn write_json<T: Serialize>(files: &impl PrivateFiles, record: Record, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= record.limit(),
        "private shared-space file too large"
    );
    files.write(record, &bytes)
}

fn current_pending(files: &impl PrivateFiles) -> Result<Option<LocalPrompt>> {
    let pending: Option<Option<LocalPrompt>> = read_json(files, Record::Pending)?;
    let Some(prompt) = pending.flatten() else {
        return Ok(None);
    };
    if !prompt.live(wall_now()?) {
        return Ok(None);
    }
    let previous: Option<Decision> = read_json(files, Record::Decision)?;
    if previous.is_some_and(|d| d.version == 1 && d.prompt == prompt) {
        return Ok(None);
    }
    Ok(Some(prompt))
}

fn local_decide(files: &impl PrivateFiles, displayed: &LocalPrompt, approved: bool) -> Result<()> {
    files.transaction(|| {
        ensure!(
            current_pending(files)?.as_ref() == Some(displayed),
            "local consent request changed or expired"
        );
        write_json(
            files,
            Record::Decision,
            &Decision {
                version: 1,
                prompt: displayed.clone(),
                approved,
            },
        )
    })
}

fn issue(files: &impl PrivateFiles, request: &SharedSpaceConsentRequest) -> Result<LocalTicket> {
    ensure!(request.valid(), "invalid local consent request");
    let deadline = Instant::now()
        .checked_add(TTL)
        .ok_or_else(|| anyhow::anyhow!("local consent monotonic deadline overflow"))?;
    let prompt = LocalPrompt {
        version: 1,
        ticket: Uuid::new_v4(),
        expires: wall_now()?
            .checked_add(TTL.as_secs())
            .ok_or_else(|| anyhow::anyhow!("consent request expiry overflow"))?,
        request: request.clone(),
    };
    files.transaction(|| write_json(files, Record::Pending, &Some(&prompt)))?;
    Ok(LocalTicket {
        prompt,
        deadline,
        consumed: false,
    })
}
#[cfg(windows)]
fn sharing_conflict(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| matches!(io.raw_os_error(), Some(32 | 33)))
    })
}

fn read_decision(
    files: &impl PrivateFiles,
    request: &SharedSpaceConsentRequest,
    ticket: &mut LocalTicket,
) -> Result<Option<bool>> {
    ensure!(
        !ticket.consumed && &ticket.prompt.request == request,
        "invalid or used local consent ticket"
    );
    ensure!(
        Instant::now() < ticket.deadline && ticket.prompt.live(wall_now()?),
        "local consent ticket expired"
    );
    let result = files.transaction(|| {
        ensure!(
            Instant::now() < ticket.deadline && ticket.prompt.live(wall_now()?),
            "local consent ticket expired"
        );
        let pending: Option<Option<LocalPrompt>> = read_json(files, Record::Pending)?;
        ensure!(
            pending.flatten().as_ref() == Some(&ticket.prompt),
            "local consent ticket was cancelled or replaced"
        );
        let previous: Option<Decision> = read_json(files, Record::Decision)?;
        let Some(decision) = previous.filter(|d| d.version == 1 && d.prompt == ticket.prompt)
        else {
            return Ok(None);
        };
        // A transient failure before the clear is published must not consume
        // the ticket. A clear that cannot be independently verified fails closed.
        write_json(files, Record::Pending, &Option::<LocalPrompt>::None)?;
        ticket.consumed = true;
        Ok(Some(decision.approved))
    });
    #[cfg(target_os = "linux")]
    if result.as_ref().is_err_and(|error| {
        error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::WouldBlock)
        })
    }) {
        return Ok(None);
    }
    #[cfg(windows)]
    if result.as_ref().is_err_and(sharing_conflict) {
        return Ok(None);
    }
    result
}

pub struct PromptMailbox {
    files: platform::Files,
}
impl PromptMailbox {
    /// Caller must additionally hold the existing verified runtime install
    /// and pairing guards. This constructor checks the installed image and
    /// owner-private native state before every filesystem operation.
    pub fn open(prefix: &Path) -> Result<Self> {
        Ok(Self {
            files: platform::Files::open(prefix)?,
        })
    }

    pub fn publish(&self, request: &SharedSpaceConsentRequest) -> Result<LocalTicket> {
        issue(&self.files, request)
    }

    pub fn poll(
        &self,
        request: &SharedSpaceConsentRequest,
        ticket: &mut LocalTicket,
    ) -> Result<Option<bool>> {
        read_decision(&self.files, request, ticket)
    }

    pub fn cancel(&self, ticket: &mut LocalTicket) -> Result<()> {
        ticket.consumed = true;
        self.files.transaction(|| {
            let pending: Option<Option<LocalPrompt>> = read_json(&self.files, Record::Pending)?;
            if pending.flatten().as_ref() == Some(&ticket.prompt) {
                write_json(&self.files, Record::Pending, &Option::<LocalPrompt>::None)?;
            }
            Ok(())
        })
    }

    /// Read private receipts only. Runtime must call NativeShareState::restore_local
    /// against its exact active pairing before accepting any authority.
    pub fn load_receipts(&self) -> Result<Vec<LocalShareReceipt>> {
        match read_json::<ReceiptFile>(&self.files, Record::Receipts)? {
            None => Ok(Vec::new()),
            Some(file) if file.version == 1 => Ok(file.receipts),
            Some(_) => anyhow::bail!("unsupported shared-space receipt file"),
        }
    }
    pub fn save_receipts(&self, receipts: &[LocalShareReceipt]) -> Result<()> {
        write_json(
            &self.files,
            Record::Receipts,
            &ReceiptFile {
                version: 1,
                receipts: receipts.to_vec(),
            },
        )
    }
}

#[cfg(windows)]
pub fn tray_pending(
    prefix: &crate::agent_state::WindowsInstallPrefix,
) -> Result<Option<LocalPrompt>> {
    prefix.transaction(|| current_pending(prefix))
}
#[cfg(windows)]
pub fn tray_decide(
    prefix: &crate::agent_state::WindowsInstallPrefix,
    displayed: &LocalPrompt,
    approved: bool,
) -> Result<()> {
    local_decide(prefix, displayed, approved)
}

#[cfg(target_os = "linux")]
pub fn linux_confirm(prefix: &Path) -> Result<()> {
    use std::io::{self, BufRead, IsTerminal, Read, Write};
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Shared-space consent requires an interactive local terminal"
    );
    let mailbox = PromptMailbox::open(prefix)?;
    let zh = crate::linux_update::saved_locale(prefix, unsafe { libc::geteuid() })?
        .unwrap_or_else(crate::linux_update::os_locale)
        == "zh";
    let choose = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let Some(prompt) = mailbox
        .files
        .transaction(|| current_pending(&mailbox.files))?
    else {
        println!(
            "{}",
            choose("No pending shared-space request.", "暂无共享申请。")
        );
        return Ok(());
    };
    let r = prompt.request();
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{} {}",
        choose(
            "Allow access to this device from shared space:",
            "允许以下共享空间访问本设备？"
        ),
        prompt.space_label()
    )?;
    writeln!(
        out,
        "{} {}\n{} {}\n{} {}",
        choose("Space ID:", "空间 ID："),
        r.space_id,
        choose("Owner account:", "所有者账号："),
        r.owner_account_id,
        choose("Device ID:", "设备 ID："),
        r.stamp.device_id
    )?;
    writeln!(
        out,
        "{}",
        choose(
            "This lets authorized space members use the currently installed OS account's permissions (including commands and files).",
            "授权空间成员可使用当前安装系统账户的权限（包括命令和文件）。"
        )
    )?;
    writeln!(
        out,
        "{} {}",
        choose("Access mode:", "授权范围："),
        r.stamp.access_grant.mode().as_str()
    )?;
    write!(
        out,
        "{}",
        choose(
            "Type yes to approve, or no to decline: ",
            "输入 yes 授权，或 no 拒绝："
        )
    )?;
    out.flush()?;
    let mut line = String::new();
    io::stdin().lock().take(64).read_line(&mut line)?;
    let approved = match line.trim_end() {
        "yes" => true,
        "no" => false,
        _ => anyhow::bail!("{}", choose("No decision recorded", "未记录授权选择")),
    };
    local_decide(&mailbox.files, &prompt, approved)?;
    writeln!(
        out,
        "{}",
        choose(
            "Local decision recorded; waiting for the running Agent to verify it.",
            "本机选择已记录，等待运行中的 Agent 验证。"
        )
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_commander_protocol::{
        runtime_family::FamilyStamp,
        wire::{AccessGrant, AccessMode},
    };
    use std::cell::RefCell;
    #[derive(Default)]
    struct Memory(
        RefCell<std::collections::HashMap<&'static str, Vec<u8>>>,
        std::cell::Cell<bool>,
    );
    impl PrivateFiles for Memory {
        fn transaction<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
            operation()
        }
        fn read(&self, record: Record) -> Result<Option<Vec<u8>>> {
            Ok(self.0.borrow().get(record.name()).cloned())
        }
        fn write(&self, record: Record, bytes: &[u8]) -> Result<()> {
            if matches!(record, Record::Pending) && self.1.replace(false) {
                #[cfg(windows)]
                return Err(std::io::Error::from_raw_os_error(32).into());
                #[cfg(not(windows))]
                anyhow::bail!("synthetic transient clear failure");
            }
            self.0.borrow_mut().insert(record.name(), bytes.to_vec());
            Ok(())
        }
    }
    fn request() -> SharedSpaceConsentRequest {
        SharedSpaceConsentRequest {
            request_id: Uuid::new_v4(),
            owner_account_id: Uuid::new_v4(),
            space_id: Uuid::new_v4(),
            space_name: "Fixture".into(),
            share_epoch: Uuid::new_v4(),
            stamp: FamilyStamp {
                device_id: Uuid::new_v4(),
                access_grant: AccessGrant::new(
                    AccessMode::FullCurrentAccountV1,
                    Uuid::new_v4(),
                    1,
                    "a".repeat(64),
                )
                .unwrap(),
                session_generation: Uuid::new_v4(),
            },
        }
    }

    fn exercise(files: &impl PrivateFiles) -> Result<()> {
        let r = request();
        let mut a = issue(files, &r)?;
        assert!(read_decision(files, &r, &mut a)?.is_none());
        let shown = current_pending(files)?.unwrap();
        assert!(shown == a.prompt);
        let mut b = issue(files, &r)?;
        assert!(local_decide(files, &shown, true).is_err());
        assert!(read_decision(files, &r, &mut a).is_err());
        let shown = current_pending(files)?.unwrap();
        local_decide(files, &shown, false)?;
        assert!(local_decide(files, &shown, true).is_err());
        assert_eq!(read_decision(files, &r, &mut b)?, Some(false));
        assert!(read_decision(files, &r, &mut b).is_err());
        let mut c = issue(files, &r)?;
        assert!(read_decision(files, &request(), &mut c).is_err());
        let shown = current_pending(files)?.unwrap();
        local_decide(files, &shown, true)?;
        assert_eq!(read_decision(files, &r, &mut c)?, Some(true));
        assert!(current_pending(files)?.is_none());
        let mut d = issue(files, &r)?;
        d.deadline = Instant::now();
        assert!(read_decision(files, &r, &mut d).is_err());
        Ok(())
    }

    #[test]
    fn exact_local_ticket_rejects_stale_duplicate_and_changed_request() -> Result<()> {
        exercise(&Memory::default())
    }

    #[test]
    fn transient_pending_clear_preserves_exact_ticket() -> Result<()> {
        let files = Memory::default();
        let request = request();
        let mut ticket = issue(&files, &request)?;
        let shown = current_pending(&files)?.unwrap();
        local_decide(&files, &shown, true)?;
        files.1.set(true);
        #[cfg(windows)]
        assert_eq!(read_decision(&files, &request, &mut ticket)?, None);
        #[cfg(not(windows))]
        assert!(read_decision(&files, &request, &mut ticket).is_err());
        assert!(!ticket.consumed);
        assert_eq!(read_decision(&files, &request, &mut ticket)?, Some(true));
        assert!(read_decision(&files, &request, &mut ticket).is_err());
        Ok(())
    }

    // Two actual processes see the same exact prompt. Hold the native
    // transaction lock while they attempt opposing decisions; neither can
    // publish until the lock is released, and the loser cannot overwrite.
    fn simultaneous_decisions(files: &impl PrivateFiles, path: &Path) -> Result<()> {
        use std::{
            io::{BufRead, BufReader, Read, Write},
            process::{Command, Stdio},
        };
        let request = request();
        let mut ticket = issue(files, &request)?;
        let displayed = current_pending(files)?.unwrap();
        let mut children = Vec::new();
        for approved in [true, false] {
            let mut child = Command::new(std::env::current_exe()?)
                .args([
                    "--ignored",
                    "--exact",
                    "shared_space_prompt::tests::native_decision_child",
                    "--nocapture",
                ])
                .env("AIC_PRIVATE_SHARE_RACE_FIXTURE", path)
                .env(
                    "AIC_PRIVATE_SHARE_RACE_PROMPT",
                    serde_json::to_string(&displayed)?,
                )
                .env("AIC_PRIVATE_SHARE_RACE_APPROVED", approved.to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            let mut output = BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            loop {
                ensure!(
                    output.read_line(&mut line)? > 0,
                    "decision fixture did not start"
                );
                if line.contains("AIC_FIXTURE_READY") {
                    break;
                }
                line.clear();
            }
            children.push((child, output, approved));
        }
        files.transaction(|| {
            for (child, _, _) in &mut children {
                child.stdin.take().unwrap().write_all(b"go\n")?;
            }
            std::thread::sleep(Duration::from_millis(50));
            for (child, _, _) in &mut children {
                ensure!(child.try_wait()?.is_none(), "decision bypassed native lock");
            }
            Ok(())
        })?;
        let mut winner = None;
        for (mut child, mut output, approved) in children {
            let mut rest = String::new();
            output.read_to_string(&mut rest)?;
            ensure!(child.wait()?.success(), "decision fixture failed: {rest}");
            if rest.contains("AIC_FIXTURE_WON") {
                ensure!(
                    winner.replace(approved).is_none(),
                    "two local decisions won"
                );
            } else {
                ensure!(rest.contains("AIC_FIXTURE_LOST"), "missing decision result");
            }
        }
        ensure!(winner.is_some(), "no local decision won");
        assert_eq!(read_decision(files, &request, &mut ticket)?, winner);
        assert!(read_decision(files, &request, &mut ticket).is_err());
        Ok(())
    }

    #[test]
    #[ignore]
    fn native_decision_child() -> Result<()> {
        use std::io::{BufRead, Write};
        let path = std::path::PathBuf::from(
            std::env::var_os("AIC_PRIVATE_SHARE_RACE_FIXTURE")
                .ok_or_else(|| anyhow::anyhow!("missing synthetic fixture"))?,
        );
        let shown: LocalPrompt =
            serde_json::from_str(&std::env::var("AIC_PRIVATE_SHARE_RACE_PROMPT")?)?;
        let approved: bool = std::env::var("AIC_PRIVATE_SHARE_RACE_APPROVED")?.parse()?;
        #[cfg(windows)]
        let files = crate::agent_state::WindowsInstallPrefix::open_existing(&path)?;
        #[cfg(target_os = "linux")]
        let files = platform::Files::open(&path)?;
        println!("AIC_FIXTURE_READY");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        ensure!(line.trim() == "go", "missing synthetic fixture gate");
        match local_decide(&files, &shown, approved) {
            Ok(()) => println!("AIC_FIXTURE_WON"),
            Err(error) if error.to_string() == "local consent request changed or expired" => {
                println!("AIC_FIXTURE_LOST")
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_native_private_record_and_tray_decision() -> Result<()> {
        let path = std::env::temp_dir().join(format!("aic-share-{}", Uuid::new_v4()));
        let root = path.with_extension("fixture");
        std::fs::create_dir(&root)?;
        let result = (|| -> Result<()> {
            let prefix = crate::agent_state::WindowsInstallPrefix::create(&path, &root)?;
            exercise(&prefix)?;
            simultaneous_decisions(&prefix, &path)?;
            let request = request();
            let mut ticket = issue(&prefix, &request)?;
            let displayed = tray_pending(&prefix)?.unwrap();
            tray_decide(&prefix, &displayed, true)?;
            assert_eq!(read_decision(&prefix, &request, &mut ticket)?, Some(true));
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(path);
        let _ = std::fs::remove_dir_all(root);
        result
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn actual_private_mailbox_requires_installed_identity_and_refuses_links() -> Result<()> {
        use std::{
            fs,
            os::{
                fd::AsRawFd,
                unix::fs::{DirBuilderExt, PermissionsExt},
            },
            process::Command,
        };
        let root = unsafe { libc::geteuid() } == 0;
        let home = crate::os_user_identity::actual_home(root)?;
        let prefix = home.join(format!(".aic-share-test-{}", Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&prefix)?;
        let result = (|| -> Result<()> {
            let agent = prefix.join("agent");
            fs::copy(std::env::current_exe()?, &agent)?;
            fs::set_permissions(&agent, fs::Permissions::from_mode(0o700))?;
            ensure!(
                PromptMailbox::open(&prefix).is_err(),
                "non-installed executable was accepted"
            );
            // Mirror the actual running Linux Agent's install-prefix flock,
            // held by this separate process throughout the fixture. The
            // mailbox must not lock the same directory inode.
            let install_lock = fs::File::open(&prefix)?;
            let locked =
                unsafe { libc::flock(install_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            ensure!(locked == 0, "fixture cannot take native installation lock");
            let result = Command::new(agent)
                .args([
                    "--ignored",
                    "--exact",
                    "shared_space_prompt::tests::linux_fixture_child",
                ])
                .env("AIC_PRIVATE_SHARE_FIXTURE", &prefix)
                .status()?;
            ensure!(result.success(), "native private mailbox fixture failed");
            drop(install_lock);
            Ok(())
        })();
        let _ = fs::remove_dir_all(prefix);
        result
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn linux_fixture_child() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let prefix = std::path::PathBuf::from(
            std::env::var_os("AIC_PRIVATE_SHARE_FIXTURE")
                .ok_or_else(|| anyhow::anyhow!("missing synthetic fixture"))?,
        );
        let mailbox = PromptMailbox::open(&prefix)?;
        exercise(&mailbox.files)?;
        simultaneous_decisions(&mailbox.files, &prefix)?;
        mailbox.save_receipts(&[])?;
        assert!(mailbox.load_receipts()?.is_empty());
        let file = prefix.join(Record::Receipts.name());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644))?;
        assert!(mailbox.load_receipts().is_err());
        std::fs::remove_file(&file)?;
        let outside = prefix.join("unrelated-fixture");
        std::fs::write(&outside, b"untouched")?;
        symlink(&outside, &file)?;
        assert!(mailbox.save_receipts(&[]).is_err());
        assert_eq!(std::fs::read(&outside)?, b"untouched");

        // Refuse lock-file links and loose modes without changing their target.
        let lock = prefix.join(".shared-space-mailbox.lock");
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644))?;
        assert!(mailbox.publish(&request()).is_err());
        std::fs::remove_file(&lock)?;
        symlink(&outside, &lock)?;
        assert!(mailbox.publish(&request()).is_err());
        assert_eq!(std::fs::read(&outside)?, b"untouched");
        std::fs::remove_file(&lock)?;
        std::fs::hard_link(&outside, &lock)?;
        assert!(mailbox.publish(&request()).is_err());
        assert_eq!(std::fs::read(&outside)?, b"untouched");
        Ok(())
    }
}
