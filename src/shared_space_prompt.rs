//! Native-only, owner-private local consent mailbox. This is not a network or
//! MCP endpoint. Runtime must publish only a current authenticated request
//! and retain the LocalTicket in memory; reading files never grants access.
//! Same-account OS trust is unchanged; this is not isolation from root or
//! other arbitrary code authorized to execute with the installation owner.
use crate::{agent_state::OsUserPairRecord, shared_space_local::LocalShareReceipt};
use ai_commander_protocol::shared_space::{SharedDeviceConsent, SharedSpaceConsentRequest};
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
    Withdrawals,
    #[cfg(target_os = "linux")]
    Pairing,
}
impl Record {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Pending => "shared-space-pending.json",
            Self::Decision => "shared-space-decision.json",
            Self::Receipts => "shared-space-receipts.json",
            Self::Withdrawals => "shared-space-withdrawals.json",
            #[cfg(target_os = "linux")]
            Self::Pairing => "os-user-pair.json",
        }
    }
    pub(crate) fn limit(self) -> usize {
        match self {
            Self::Pending | Self::Decision => SMALL,
            Self::Receipts | Self::Withdrawals => RECEIPTS,
            #[cfg(target_os = "linux")]
            Self::Pairing => 8192,
        }
    }
}

trait PrivateFiles {
    fn transaction<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T>;
    // Read-only startup snapshot: actual files implementations must not
    // manufacture a mailbox lock before a Cloud has negotiated sharing.
    fn read_transaction<T>(&self, operation: impl Fn() -> Result<T>) -> Result<T> {
        self.transaction(operation)
    }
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

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalWithdrawal {
    pub(crate) receipt: LocalShareReceipt,
    pub(crate) pending: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawalFile {
    version: u32,
    withdrawals: Vec<LocalWithdrawal>,
}

fn receipts(files: &impl PrivateFiles) -> Result<Vec<LocalShareReceipt>> {
    match read_json::<ReceiptFile>(files, Record::Receipts)? {
        None => Ok(Vec::new()),
        Some(file) if file.version == 1 => Ok(file.receipts),
        Some(_) => anyhow::bail!("unsupported shared-space receipt file"),
    }
}

fn withdrawals(files: &impl PrivateFiles) -> Result<Vec<LocalWithdrawal>> {
    match read_json::<WithdrawalFile>(files, Record::Withdrawals)? {
        None => Ok(Vec::new()),
        Some(file) if file.version == 1 => {
            let mut epochs = std::collections::HashSet::new();
            for item in &file.withdrawals {
                let consent = item.receipt.consent();
                ensure!(
                    consent.valid() && epochs.insert((consent.space_id, consent.share_epoch)),
                    "invalid or duplicate local share withdrawal"
                );
            }
            Ok(file.withdrawals)
        }
        Some(_) => anyhow::bail!("unsupported shared-space withdrawal file"),
    }
}

fn save_withdrawals(files: &impl PrivateFiles, values: Vec<LocalWithdrawal>) -> Result<()> {
    write_json(
        files,
        Record::Withdrawals,
        &WithdrawalFile {
            version: 1,
            withdrawals: values,
        },
    )
}

fn withdrawable(
    files: &impl PrivateFiles,
    pair: &OsUserPairRecord,
) -> Result<Vec<LocalShareReceipt>> {
    let denied = withdrawals(files)?;
    let mut available: Vec<_> = receipts(files)?
        .into_iter()
        .filter(|receipt| {
            receipt.valid_for(pair)
                && !denied.iter().any(|d| {
                    d.receipt.consent().space_id == receipt.consent().space_id
                        && d.receipt.consent().share_epoch == receipt.consent().share_epoch
                })
        })
        .collect();
    available.sort_by_key(|r| (r.space_name().to_owned(), r.consent().space_id));
    Ok(available)
}

fn record_withdrawal(
    files: &impl PrivateFiles,
    pair: &OsUserPairRecord,
    displayed: &LocalShareReceipt,
) -> Result<()> {
    files.transaction(|| {
        ensure!(
            withdrawable(files, pair)?.iter().any(|r| r == displayed),
            "shared-space receipt changed or was already withdrawn"
        );
        let mut values = withdrawals(files)?;
        values.push(LocalWithdrawal {
            receipt: displayed.clone(),
            pending: true,
        });
        save_withdrawals(files, values)
    })
}

fn sync_ack(
    files: &impl PrivateFiles,
    pair: &OsUserPairRecord,
    consent: &SharedDeviceConsent,
) -> Result<()> {
    files.transaction(|| {
        let mut values = withdrawals(files)?;
        let item = values
            .iter_mut()
            .find(|d| d.receipt.valid_for(pair) && d.receipt.consent() == consent)
            .ok_or_else(|| anyhow::anyhow!("unknown local share withdrawal acknowledgement"))?;
        if item.pending {
            item.pending = false;
            save_withdrawals(files, values)?;
        }
        Ok(())
    })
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

    /// Capture the durable state before advertising capability. If no
    /// mailbox exists yet, this must not create an installation record on
    /// a peer that may never negotiate sharing. Once sharing is negotiated,
    /// existing local withdrawal checks still use their normal locked path.
    pub(crate) fn load_startup_state(
        &self,
    ) -> Result<(Vec<LocalShareReceipt>, Vec<LocalWithdrawal>)> {
        self.files
            .read_transaction(|| Ok((receipts(&self.files)?, withdrawals(&self.files)?)))
    }

    /// Read private receipts only. Runtime must call NativeShareState::restore_local
    /// against its exact active pairing before accepting any authority.
    pub fn load_receipts(&self) -> Result<Vec<LocalShareReceipt>> {
        receipts(&self.files)
    }
    pub fn save_receipts(&self, receipts: &[LocalShareReceipt]) -> Result<()> {
        self.files.transaction(|| {
            write_json(
                &self.files,
                Record::Receipts,
                &ReceiptFile {
                    version: 1,
                    receipts: receipts.to_vec(),
                },
            )
        })
    }

    pub(crate) fn load_withdrawals(&self) -> Result<Vec<LocalWithdrawal>> {
        self.files.transaction(|| withdrawals(&self.files))
    }

    pub(crate) fn acknowledge_withdrawal(
        &self,
        pair: &OsUserPairRecord,
        consent: &SharedDeviceConsent,
    ) -> Result<()> {
        sync_ack(&self.files, pair, consent)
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

#[cfg(windows)]
pub fn tray_withdrawable(
    prefix: &crate::agent_state::WindowsInstallPrefix,
    pair: &OsUserPairRecord,
) -> Result<Vec<LocalShareReceipt>> {
    prefix.transaction(|| withdrawable(prefix, pair))
}

#[cfg(windows)]
pub fn tray_withdraw(
    prefix: &crate::agent_state::WindowsInstallPrefix,
    pair: &OsUserPairRecord,
    receipt: &LocalShareReceipt,
) -> Result<()> {
    record_withdrawal(prefix, pair, receipt)
}

pub fn display_space_label(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c as u32, 0x061c | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f | 0xfeff)
            {
                '�'
            } else {
                c
            }
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub fn linux_withdraw(prefix: &Path) -> Result<()> {
    use std::io::{self, BufRead, IsTerminal, Read, Write};
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Shared-space withdrawal requires an interactive local terminal"
    );
    let mailbox = PromptMailbox::open(prefix)?;
    let pair: OsUserPairRecord = read_json(&mailbox.files, Record::Pairing)?
        .ok_or_else(|| anyhow::anyhow!("no current pairing"))?;
    let available = mailbox
        .files
        .transaction(|| withdrawable(&mailbox.files, &pair))?;
    let zh = crate::linux_update::saved_locale(prefix, unsafe { libc::geteuid() })?
        .unwrap_or_else(crate::linux_update::os_locale)
        == "zh";
    let choose = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let mut output = io::stdout().lock();
    if available.is_empty() {
        writeln!(
            output,
            "{}",
            choose("No active local shares.", "暂无本机共享授权。")
        )?;
        return Ok(());
    }
    for (index, receipt) in available.iter().enumerate() {
        writeln!(
            output,
            "{}. {} ({})",
            index + 1,
            display_space_label(receipt.space_name()),
            receipt.consent().space_id
        )?;
    }
    write!(
        output,
        "{}",
        choose(
            "Select a share to revoke (number): ",
            "请选择要撤销的共享（序号）："
        )
    )?;
    output.flush()?;
    let mut line = String::new();
    io::stdin().lock().take(64).read_line(&mut line)?;
    let index = line
        .trim()
        .parse::<usize>()?
        .checked_sub(1)
        .ok_or_else(|| anyhow::anyhow!("invalid share selection"))?;
    let receipt = available
        .get(index)
        .ok_or_else(|| anyhow::anyhow!("invalid share selection"))?;
    writeln!(
        output,
        "{} {} ({})",
        choose("Revoke device access for", "撤销该空间对设备的访问："),
        display_space_label(receipt.space_name()),
        receipt.consent().space_id
    )?;
    write!(
        output,
        "{}",
        choose("Type yes to revoke: ", "输入 yes 撤销：")
    )?;
    output.flush()?;
    line.clear();
    io::stdin().lock().take(64).read_line(&mut line)?;
    if line.trim_end() != "yes" {
        anyhow::bail!("{}", choose("No withdrawal recorded", "未记录撤销"));
    }
    let current: OsUserPairRecord = read_json(&mailbox.files, Record::Pairing)?
        .ok_or_else(|| anyhow::anyhow!("no current pairing"))?;
    record_withdrawal(&mailbox.files, &current, receipt)?;
    writeln!(
        output,
        "{}",
        choose(
            "Local withdrawal recorded. Cloud synchronization may be pending.",
            "本机撤销已记录，云端同步可能尚未完成。"
        )
    )?;
    Ok(())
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
    if unsafe { libc::geteuid() } == 0 {
        writeln!(
            out,
            "{}",
            choose(
                "This lets authorized space members use root (UID 0) permissions, including machine-wide root file and command access.",
                "授权空间成员可使用 root (UID 0) 权限，包括整台机器的 root 文件和命令权限。"
            )
        )?;
    } else {
        writeln!(
            out,
            "{}",
            choose(
                "This lets authorized space members use the currently installed OS account's permissions (including commands and files).",
                "授权空间成员可使用当前安装系统账户的权限（包括命令和文件）。"
            )
        )?;
    }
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

    fn exercise_withdrawal(files: &impl PrivateFiles) -> Result<()> {
        use crate::shared_space_local::NativeShareState;
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let pair: OsUserPairRecord = serde_json::from_value(serde_json::json!({
            "version":1,
            "local_receipt":{"access_mode":"os-user","consent_version":1,
                "consent_subject":"uid:1000","cwd":"/tmp","relay_origin":"https://example.invalid"},
            "device_id":Uuid::new_v4(),
            "device_token":URL_SAFE_NO_PAD.encode([7;32]),
            "access_grant":{"mode":"full_current_account_v1","grant_id":Uuid::new_v4(),
                "epoch":1,"client_id_digest":"a".repeat(64)}
        }))?;
        let mut request = request();
        request.stamp.device_id = pair.device_id();
        request.stamp.access_grant = pair.access_grant().clone();
        let mut state = NativeShareState::default();
        state.start(request.stamp.clone())?;
        state.approve_locally(&pair, &request, |current| {
            write_json(
                files,
                Record::Receipts,
                &ReceiptFile {
                    version: 1,
                    receipts: current.to_vec(),
                },
            )
        })?;
        let receipt = withdrawable(files, &pair)?.pop().unwrap();
        assert_eq!(receipt.consent().share_epoch, request.share_epoch);
        record_withdrawal(files, &pair, &receipt)?;
        assert!(withdrawable(files, &pair)?.is_empty());
        assert!(record_withdrawal(files, &pair, &receipt).is_err());
        let pending = withdrawals(files)?;
        assert!(pending.len() == 1 && pending[0].pending && pending[0].receipt == receipt);
        // Restart: stale original receipt remains on disk, but tombstone
        // always overrides it, even after acknowledgement.
        let mut restored = NativeShareState::default();
        restored.start(request.stamp.clone())?;
        restored.restore_local(&pair, receipt.clone())?;
        restored.restore_withdrawal(&pair, &pending[0].receipt)?;
        assert!(
            restored
                .approve_locally(&pair, &request, |_| Ok(()))
                .is_err()
        );
        let mut wrong = receipt.consent().clone();
        wrong.local_consent_id = Uuid::new_v4();
        assert!(sync_ack(files, &pair, &wrong).is_err());
        sync_ack(files, &pair, receipt.consent())?;
        sync_ack(files, &pair, receipt.consent())?;
        assert!(!withdrawals(files)?[0].pending);
        assert!(withdrawable(files, &pair)?.is_empty());
        request.share_epoch = Uuid::new_v4();
        assert!(
            restored
                .approve_locally(&pair, &request, |_| Ok(()))
                .is_ok()
        );
        assert!(!withdrawals(files)?[0].pending);
        Ok(())
    }

    #[test]
    fn durable_withdrawal_survives_restart_and_ack() -> Result<()> {
        exercise_withdrawal(&Memory::default())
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

    /// Separate native tray API fixture for the real ordinary-account WSS
    /// test. Never compiled as a runtime command; only the disposable test
    /// prefix and loopback TLS relay are accepted.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn windows_actual_wss_tray_fixture() -> Result<()> {
        let path = std::path::PathBuf::from(
            std::env::var_os("AIC_TEST_SHARED_WINDOWS_PREFIX")
                .ok_or_else(|| anyhow::anyhow!("missing synthetic Windows fixture"))?,
        );
        ensure!(
            path.file_name().and_then(|name| name.to_str()) == Some("install")
                && path
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("aic-file-transfer-test-")),
            "not a synthetic installed prefix"
        );
        let space: Uuid = std::env::var("AIC_TEST_SHARED_WINDOWS_SPACE")?.parse()?;
        let epoch: Uuid = std::env::var("AIC_TEST_SHARED_WINDOWS_EPOCH")?.parse()?;
        let action = std::env::var("AIC_TEST_SHARED_WINDOWS_ACTION")?;
        let mut prefix = crate::agent_state::WindowsInstallPrefix::open_existing(&path)?;
        #[derive(Deserialize)]
        struct Launch {
            relay: String,
            root: std::path::PathBuf,
            os_user_grant: crate::local_policy::os_user::OsUserReceiptV3,
        }
        let launch: Launch = serde_json::from_slice(&prefix.read_launch()?)?;
        let relay = reqwest::Url::parse(&launch.relay)?;
        ensure!(
            relay.scheme() == "https" && relay.host_str() == Some("127.0.0.1"),
            "not a local synthetic TLS relay"
        );
        prefix.bind_dormant_anchor(
            &launch.root,
            &relay.origin().ascii_serialization(),
            &launch.os_user_grant,
        )?;
        let held = prefix.dormant_pair_record()?;
        let pair: OsUserPairRecord = serde_json::from_slice(held.bytes())?;
        pair.validate_local_binding(&launch.os_user_grant)?;
        prefix.recheck_dormant_pair(&held)?;
        match action.as_str() {
            "approve" => {
                let prompt = tray_pending(&prefix)?
                    .ok_or_else(|| anyhow::anyhow!("no verified native pending prompt"))?;
                let request = prompt.request();
                ensure!(
                    request.space_id == space
                        && request.share_epoch == epoch
                        && request.stamp.device_id == pair.device_id()
                        && &request.stamp.access_grant == pair.access_grant(),
                    "synthetic pending prompt changed"
                );
                tray_decide(&prefix, &prompt, true)?;
            }
            "revoke" => {
                let receipt = tray_withdrawable(&prefix, &pair)?
                    .into_iter()
                    .find(|receipt| {
                        receipt.consent().space_id == space
                            && receipt.consent().share_epoch == epoch
                    })
                    .ok_or_else(|| anyhow::anyhow!("no exact synthetic withdrawal receipt"))?;
                tray_withdraw(&prefix, &pair, &receipt)?;
            }
            _ => anyhow::bail!("invalid synthetic tray action"),
        }
        prefix.recheck_dormant_pair(&held)?;
        println!("AIC_SYNTHETIC_TRAY_DECISION_OK");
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
            exercise_withdrawal(&prefix)?;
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
            let started = Instant::now();
            let result = loop {
                match Command::new(&agent)
                    .args([
                        "--ignored",
                        "--exact",
                        "shared_space_prompt::tests::linux_fixture_child",
                    ])
                    .env("AIC_PRIVATE_SHARE_FIXTURE", &prefix)
                    .status()
                {
                    // The workspace's parallel spawn/fork tests can
                    // transiently retain a just-closed copy's writer.
                    // Retry only a failed exec (no child ran).
                    Err(error)
                        if error.raw_os_error() == Some(libc::ETXTBSY)
                            && started.elapsed() < Duration::from_secs(1) =>
                    {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    other => break other?,
                }
            };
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
        let (receipts, withdrawals) = mailbox.load_startup_state()?;
        assert!(receipts.is_empty() && withdrawals.is_empty());
        assert!(
            !prefix.join(".shared-space-mailbox.lock").exists(),
            "read-only startup created a mailbox on an unshared device"
        );
        exercise(&mailbox.files)?;
        simultaneous_decisions(&mailbox.files, &prefix)?;
        exercise_withdrawal(&mailbox.files)?;
        mailbox.save_receipts(&[])?;
        assert!(mailbox.load_receipts()?.is_empty());
        let file = prefix.join(Record::Receipts.name());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644))?;
        assert!(mailbox.load_receipts().is_err());
        assert!(mailbox.load_startup_state().is_err());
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
        assert!(mailbox.load_startup_state().is_err());
        std::fs::remove_file(&lock)?;
        symlink(&outside, &lock)?;
        assert!(mailbox.publish(&request()).is_err());
        assert!(mailbox.load_startup_state().is_err());
        assert_eq!(std::fs::read(&outside)?, b"untouched");
        std::fs::remove_file(&lock)?;
        std::fs::hard_link(&outside, &lock)?;
        assert!(mailbox.publish(&request()).is_err());
        assert_eq!(std::fs::read(&outside)?, b"untouched");
        Ok(())
    }
}
