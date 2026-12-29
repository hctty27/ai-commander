//! Private standing sharing policy, separate from the immutable personal pair.
//! Only an explicit local install/upgrade operation may create or revoke it.
use crate::{
    agent_state::OsUserPairRecord,
    local_policy::os_user::OsUserReceiptV3,
    wire::{
        OwnerSharingPolicy, SharingPolicyOwnerRequest, SharingPolicyOwnerResponse,
        WORKSPACE_MAX_CONSENT_SECS, WORKSPACE_READ, WORKSPACE_STATUS, WORKSPACE_TERMINAL,
        WORKSPACE_WRITE,
    },
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub const FILE: &str = "owner-sharing-policy.json";
pub const MAX_BYTES: u64 = 4096;
pub const LOCAL_CAP: u8 = WORKSPACE_STATUS | WORKSPACE_READ | WORKSPACE_WRITE | WORKSPACE_TERMINAL;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalOwnerSharingReceipt {
    version: u32,
    pairing_sha256: String,
    // Retain the genuine owner through same-pair revocation, so a new opt-in
    // cannot silently bind a different relay-reported owner.
    #[serde(deserialize_with = "required_option")]
    bound_owner: Option<uuid::Uuid>,
    #[serde(deserialize_with = "required_option")]
    policy: Option<OwnerSharingPolicy>,
}
fn required_option<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}
fn pair_digest(pair: &OsUserPairRecord, receipt: &OsUserReceiptV3) -> Result<String> {
    Ok(format!(
        "{:x}",
        Sha256::new()
            .chain_update(b"ai-commander/local-owner-sharing/v2\0")
            .chain_update(pair.private_bytes(receipt)?)
            .finalize()
    ))
}
pub fn unix_now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn parse(bytes: &[u8]) -> Result<LocalOwnerSharingReceipt> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_BYTES as usize,
        "invalid local sharing policy record size"
    );
    let local: LocalOwnerSharingReceipt = serde_json::from_slice(bytes)?;
    ensure!(
        local.version == 2
            && local.pairing_sha256.len() == 64
            && local
                .pairing_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid local sharing policy record version or binding"
    );
    ensure!(
        local.bound_owner.is_none_or(|id| !id.is_nil())
            && local
                .policy
                .as_ref()
                .is_none_or(|p| Some(p.physical_owner_account_id) == local.bound_owner),
        "invalid standing sharing owner binding"
    );
    Ok(local)
}
pub fn active(
    bytes: &[u8],
    pair: &OsUserPairRecord,
    receipt: &OsUserReceiptV3,
    now: u64,
) -> Result<Option<OwnerSharingPolicy>> {
    let local = parse(bytes)?;
    ensure!(
        local.pairing_sha256 == pair_digest(pair, receipt)?,
        "sharing policy is not bound to this exact local pairing"
    );
    Ok(local.policy.filter(|p| {
        p.valid(now)
            && p.relay_origin == receipt.relay_origin()
            && p.permission_mask & !LOCAL_CAP == 0
    }))
}

/// Decision data is built only after an authenticated owner lookup on the
/// currently validated pairing, or for an explicit local disabled tombstone.
/// The native installer owns the locked, anchored atomic write and recheck.
pub fn decision(
    previous: Option<&[u8]>,
    pair: &OsUserPairRecord,
    receipt: &OsUserReceiptV3,
    owner: Option<&SharingPolicyOwnerResponse>,
    now: u64,
) -> Result<Vec<u8>> {
    let digest = pair_digest(pair, receipt)?;
    let old = previous.map(parse).transpose()?;
    let prior_same_pair = old.as_ref().filter(|r| r.pairing_sha256 == digest);
    let bound_owner = prior_same_pair.and_then(|r| r.bound_owner);
    let policy = if let Some(owner) = owner {
        let request = SharingPolicyOwnerRequest {
            device_id: pair.device_id(),
            access_grant: pair.access_grant().clone(),
        };
        ensure!(
            owner.matches(&request, receipt.relay_origin()),
            "authenticated sharing owner binding mismatch"
        );
        ensure!(
            bound_owner.is_none_or(|id| id == owner.physical_owner_account_id),
            "sharing owner changed for an unchanged pairing; re-pair locally first"
        );
        if let Some(old) = prior_same_pair
            && let Some(existing) = &old.policy
        {
            ensure!(
                existing.physical_owner_account_id == owner.physical_owner_account_id
                    && existing.relay_origin == owner.relay_origin,
                "sharing owner changed for an unchanged pairing; re-pair locally first"
            );
            if existing.valid(now) && existing.permission_mask & !LOCAL_CAP == 0 {
                // Preserve exact local policy identity and any narrower bounds.
                return Ok(previous.expect("parsed previous record").to_vec());
            }
        }
        Some(OwnerSharingPolicy {
            policy_id: uuid::Uuid::new_v4(),
            policy_epoch: 1,
            physical_owner_account_id: owner.physical_owner_account_id,
            relay_origin: owner.relay_origin.clone(),
            permission_mask: LOCAL_CAP,
            max_lease_seconds: WORKSPACE_MAX_CONSENT_SECS,
            expires_at: None,
        })
    } else {
        None
    };
    let record = LocalOwnerSharingReceipt {
        version: 2,
        pairing_sha256: digest,
        bound_owner: owner.map(|o| o.physical_owner_account_id).or(bound_owner),
        policy,
    };
    let bytes = serde_json::to_vec(&record)?;
    ensure!(
        bytes.len() <= MAX_BYTES as usize,
        "sharing policy exceeds size bound"
    );
    Ok(bytes)
}
pub fn load(
    prefix: &Path,
    pair: &OsUserPairRecord,
    receipt: &OsUserReceiptV3,
    now: u64,
) -> Result<Option<OwnerSharingPolicy>> {
    let Some(bytes) = read_private(prefix)? else {
        return Ok(None);
    };
    active(&bytes, pair, receipt, now)
}

#[cfg(target_os = "linux")]
fn read_private(prefix: &Path) -> Result<Option<Vec<u8>>> {
    use std::{
        ffi::CString,
        fs::{File, OpenOptions, symlink_metadata},
        io::Read,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::{MetadataExt, OpenOptionsExt},
        },
    };
    let parent = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(prefix)?;
    let held = parent.metadata()?;
    let uid = unsafe { libc::geteuid() };
    ensure!(
        held.is_dir() && held.uid() == uid && held.mode() & 0o7777 == 0o700,
        "invalid private sharing policy prefix"
    );
    let check_parent = || -> Result<()> {
        let named = symlink_metadata(prefix)?;
        ensure!(
            named.is_dir()
                && named.uid() == uid
                && named.mode() & 0o7777 == 0o700
                && named.dev() == held.dev()
                && named.ino() == held.ino(),
            "private sharing policy prefix changed"
        );
        Ok(())
    };
    check_parent()?;
    let name = CString::new(FILE)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            check_parent()?;
            return Ok(None);
        }
        return Err(err.into());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let m = file.metadata()?;
    let valid = |m: &std::fs::Metadata| {
        m.is_file()
            && m.uid() == uid
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o600
            && m.len() <= MAX_BYTES
    };
    ensure!(valid(&m), "invalid private sharing policy record");
    let mut bytes = Vec::new();
    (&mut file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_BYTES as usize,
        "sharing policy record grew"
    );
    let after = file.metadata()?;
    let named = symlink_metadata(prefix.join(FILE))?;
    ensure!(
        valid(&after)
            && valid(&named)
            && after.dev() == m.dev()
            && after.ino() == m.ino()
            && named.dev() == m.dev()
            && named.ino() == m.ino()
            && after.len() == m.len()
            && after.mtime() == m.mtime()
            && after.mtime_nsec() == m.mtime_nsec()
            && after.ctime() == m.ctime()
            && after.ctime_nsec() == m.ctime_nsec(),
        "private sharing policy record changed"
    );
    check_parent()?;
    Ok(Some(bytes))
}

#[cfg(windows)]
fn read_private(prefix: &Path) -> Result<Option<Vec<u8>>> {
    crate::agent_state::WindowsInstallPrefix::open_existing(prefix)?.read_workspace_consent()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        local_policy::os_user::OsUserSubject,
        wire::{AccessGrant, AccessMode, FullPairPollResponse, secret},
    };
    use std::{fs, os::unix::fs::PermissionsExt};
    use uuid::Uuid;
    fn fixture_pair(receipt: &OsUserReceiptV3) -> OsUserPairRecord {
        OsUserPairRecord::from_approved_poll(
            receipt,
            FullPairPollResponse {
                device_id: Uuid::new_v4(),
                device_token: secret(),
                access_grant: AccessGrant::new(
                    AccessMode::FullCurrentAccountV1,
                    Uuid::new_v4(),
                    1,
                    "a".repeat(64),
                )
                .unwrap(),
            },
        )
        .unwrap()
    }
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("aic-standing-receipt-{}", Uuid::new_v4()));
            fs::create_dir(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn standing_exact_binding_revoke_and_repair() {
        let dir = Scratch::new();
        let receipt = OsUserReceiptV3::from_confirmed_local_install(
            &OsUserSubject::linux_uid(1001).unwrap(),
            &dir.0,
            "https://relay.example",
        )
        .unwrap();
        let pair = fixture_pair(&receipt);
        let other = fixture_pair(&receipt);
        let owner = SharingPolicyOwnerResponse {
            device_id: pair.device_id(),
            access_grant: pair.access_grant().clone(),
            physical_owner_account_id: Uuid::new_v4(),
            relay_origin: "https://relay.example".into(),
        };
        assert_eq!(load(&dir.0, &pair, &receipt, 900).unwrap(), None);
        let bytes = decision(None, &pair, &receipt, Some(&owner), 900).unwrap();
        let policy = active(&bytes, &pair, &receipt, 900).unwrap().unwrap();
        assert_eq!(policy.permission_mask, LOCAL_CAP);
        assert_eq!(policy.max_lease_seconds, WORKSPACE_MAX_CONSENT_SECS);
        assert_eq!(policy.expires_at, None);
        assert_eq!(
            decision(Some(&bytes), &pair, &receipt, Some(&owner), 900).unwrap(),
            bytes
        );
        let mut wrong = owner.clone();
        wrong.physical_owner_account_id = Uuid::new_v4();
        assert!(decision(Some(&bytes), &pair, &receipt, Some(&wrong), 900).is_err());
        assert!(decision(None, &other, &receipt, Some(&owner), 900).is_err());
        assert!(active(&bytes, &other, &receipt, 900).is_err());
        let mut renewed = owner.clone();
        renewed.device_id = other.device_id();
        renewed.access_grant = other.access_grant().clone();
        let fresh = decision(Some(&bytes), &other, &receipt, Some(&renewed), 900).unwrap();
        assert_ne!(
            active(&fresh, &other, &receipt, 900)
                .unwrap()
                .unwrap()
                .policy_id,
            policy.policy_id
        );
        let revoked = decision(Some(&bytes), &pair, &receipt, None, 900).unwrap();
        assert!(active(&revoked, &pair, &receipt, 900).unwrap().is_none());
        assert!(decision(Some(&revoked), &pair, &receipt, Some(&wrong), 900).is_err());
        assert_eq!(
            parse(&revoked).unwrap().bound_owner,
            Some(owner.physical_owner_account_id)
        );
        let reenabled = decision(Some(&revoked), &pair, &receipt, Some(&owner), 900).unwrap();
        assert_ne!(
            active(&reenabled, &pair, &receipt, 900)
                .unwrap()
                .unwrap()
                .policy_id,
            policy.policy_id
        );
        let path = dir.0.join(FILE);
        fs::write(&path, &bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load(&dir.0, &pair, &receipt, 900).unwrap(), Some(policy));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(&dir.0, &pair, &receipt, 900).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("missing", &path).unwrap();
        assert!(load(&dir.0, &pair, &receipt, 900).is_err());
        assert!(parse(br#"{"version":2,"pairing_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#).is_err());
    }
}
