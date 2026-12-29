//! Non-activating local consent receipt for the planned OS-account mode.
//!
//! This is schema and validation only. It never authorizes a filesystem
//! path, creates an Executor, accepts a remote configuration change, or
//! grants terminal execution. A separately verified per-device relay
//! principal grant and native execution policy are still required.
use super::canonical_directory;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Exact default inventory from DesktopCommanderMCP v0.3.9
/// (f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4), src/config-manager.ts.
/// This is data, NOT a command-check implementation. The frozen command
/// manager uses shell grammar and blocked/unreadable/unseen verdicts.
pub const FROZEN_DEFAULT_BLOCKED_COMMANDS: &[&str] = &[
    "mkfs", "format", "mount", "umount", "fdisk", "dd", "parted", "diskpart", "sudo", "su",
    "passwd", "adduser", "useradd", "usermod", "groupadd", "chsh", "visudo", "shutdown", "reboot",
    "halt", "poweroff", "init", "iptables", "firewall", "netsh", "sfc", "bcdedit", "reg", "net",
    "sc", "runas", "cipher", "takeown",
];

/// A canonical subject identifier, not a claim of privilege or a token.
/// Local callers must derive this from the actual effective OS identity;
/// the platform integration separately checks the token is not elevated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OsUserSubject(String);

fn canonical_decimal(value: &str, max: u64) -> Option<u64> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    let n = value.parse::<u64>().ok()?;
    (n <= max).then_some(n)
}

impl OsUserSubject {
    pub fn linux_uid(uid: u32) -> Result<Self> {
        ensure!(
            uid != 0 && uid != u32::MAX,
            "root or invalid UID is not an ordinary OS-user consent subject"
        );
        Ok(Self(format!("uid:{uid}")))
    }

    /// Explicit Linux-root consent is a distinct profile. This is not an
    /// elevation operation and never manufactures a root subject on behalf
    /// of an ordinary or set-ID process.
    #[cfg(target_os = "linux")]
    pub fn linux_root_current() -> Result<Self> {
        ensure!(
            unsafe {
                libc::getuid() == 0
                    && libc::geteuid() == 0
                    && libc::getgid() == 0
                    && libc::getegid() == 0
            },
            "Linux-root consent requires real and effective UID/GID 0"
        );
        Ok(Self("uid:0".to_owned()))
    }

    pub fn windows_sid(sid: &str) -> Result<Self> {
        ensure!(sid.len() <= 192, "SID exceeds consent subject bound");
        let mut parts = sid.split('-');
        ensure!(
            parts.next() == Some("S") && parts.next() == Some("1"),
            "SID must have canonical revision-1 spelling"
        );
        let authority = parts
            .next()
            .and_then(|s| canonical_decimal(s, (1u64 << 48) - 1));
        ensure!(authority.is_some(), "invalid SID identifier authority");
        let subauthorities: Vec<_> = parts.collect();
        ensure!(
            (1..=15).contains(&subauthorities.len())
                && subauthorities
                    .iter()
                    .all(|s| canonical_decimal(s, u32::MAX as u64).is_some()),
            "invalid SID subauthorities"
        );
        ensure!(
            !matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20"),
            "service identities are not ordinary OS-user consent subjects"
        );
        Ok(Self(format!("sid:{sid}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn canonical_relay_origin(origin: &str) -> Result<()> {
    ensure!(
        !origin.is_empty() && origin.len() <= 2048 && !origin.chars().any(char::is_control),
        "invalid relay origin"
    );
    let url = url::Url::parse(origin)?;
    // Match the agent's existing exact relay boundary; do not admit
    // alternate loopback spellings, plaintext DNS names or remote IP
    // literals. The enclosing launcher separately enforces TLS options.
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
    let remote_dns = url.host_str().is_some_and(|host| {
        host.len() <= 253
            && host.parse::<std::net::IpAddr>().is_err()
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
    });
    ensure!(
        url.host().is_some()
            && ((url.scheme() == "https" && (loopback || remote_dns))
                || (url.scheme() == "http" && loopback))
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.origin().ascii_serialization() == origin,
        "relay must be a canonical HTTPS origin or a loopback HTTP origin"
    );
    Ok(())
}

fn canonical_cwd(cwd: &Path) -> Result<PathBuf> {
    let canonical = canonical_directory(cwd)?;
    ensure!(
        canonical.file_name().is_some() && canonical.as_os_str() == cwd.as_os_str(),
        "consent cwd must match its exact canonical directory"
    );
    Ok(canonical)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum AccessMode {
    #[serde(rename = "os-user")]
    OsUser,
    #[cfg(target_os = "linux")]
    #[serde(rename = "linux-root")]
    LinuxRoot,
}

/// Local consent only: existing ordinary launch v3, or explicit Linux
/// root launch v4. The original Rust name is retained for source compatibility;
/// the strict serialized access_mode and enclosing schema disambiguate it.
/// Deserialization is not validation; no client/device grant is embedded.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsUserReceiptV3 {
    access_mode: AccessMode,
    consent_version: u32,
    consent_subject: String,
    cwd: PathBuf,
    relay_origin: String,
}

/// Legacy grant fields must all be empty/false when parsing launch v3.
/// Keep v1/v2 validation on the existing LocalPolicy path unchanged.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LegacyScope {
    pub allow_write: bool,
    pub commands: usize,
    pub review_commands: usize,
    pub additional_roots: usize,
}

impl OsUserReceiptV3 {
    /// Call only after explicitly confirmed local installation. This
    /// constructor records the receipt; it does not activate it.
    pub fn from_confirmed_local_install(
        subject: &OsUserSubject,
        cwd: &Path,
        relay_origin: &str,
    ) -> Result<Self> {
        ensure!(
            subject.as_str() != "uid:0",
            "ordinary OS-user consent cannot bind root"
        );
        canonical_relay_origin(relay_origin)?;
        Ok(Self {
            access_mode: AccessMode::OsUser,
            consent_version: 1,
            consent_subject: subject.as_str().to_owned(),
            cwd: canonical_cwd(cwd)?,
            relay_origin: relay_origin.to_owned(),
        })
    }

    #[cfg(target_os = "linux")]
    pub fn from_confirmed_linux_root_install(cwd: &Path, relay_origin: &str) -> Result<Self> {
        let subject = OsUserSubject::linux_root_current()?;
        canonical_relay_origin(relay_origin)?;
        Ok(Self {
            access_mode: AccessMode::LinuxRoot,
            consent_version: 1,
            consent_subject: subject.as_str().to_owned(),
            cwd: canonical_cwd(cwd)?,
            relay_origin: relay_origin.to_owned(),
        })
    }

    pub fn is_linux_root(&self) -> bool {
        match self.access_mode {
            AccessMode::OsUser => false,
            #[cfg(target_os = "linux")]
            AccessMode::LinuxRoot => true,
        }
    }

    pub fn launch_version(&self) -> u32 {
        if self.is_linux_root() { 4 } else { 3 }
    }

    pub fn wire_access_mode(&self) -> crate::wire::AccessMode {
        match self.access_mode {
            AccessMode::OsUser => crate::wire::AccessMode::FullCurrentAccountV1,
            #[cfg(target_os = "linux")]
            AccessMode::LinuxRoot => crate::wire::AccessMode::FullLinuxRootV1,
        }
    }

    /// Always validate persisted bytes against actual, freshly observed
    /// local identity and the enclosing launch record. Passing this check
    /// confirms only the local schema/identity binding, NOT activation.
    pub fn validate_launch(
        &self,
        launch_version: u32,
        subject: &OsUserSubject,
        cwd: &Path,
        relay_origin: &str,
        legacy: LegacyScope,
    ) -> Result<()> {
        ensure!(
            launch_version == self.launch_version(),
            "local access receipt requires its exact launch schema"
        );
        match self.access_mode {
            AccessMode::OsUser => ensure!(
                subject.as_str() != "uid:0",
                "ordinary OS-user consent cannot bind root"
            ),
            #[cfg(target_os = "linux")]
            AccessMode::LinuxRoot => ensure!(
                *subject == OsUserSubject::linux_root_current()?,
                "Linux-root consent subject changed"
            ),
        };
        ensure!(
            legacy == LegacyScope::default(),
            "OS-user receipt must not mix legacy authority"
        );
        ensure!(
            self.consent_version == 1,
            "unsupported local consent version"
        );
        ensure!(
            self.consent_subject == subject.as_str(),
            "local consent subject changed"
        );
        let expected_cwd = canonical_cwd(cwd)?;
        ensure!(
            self.cwd.as_os_str() == expected_cwd.as_os_str(),
            "local consent cwd changed"
        );
        canonical_relay_origin(relay_origin)?;
        ensure!(
            self.relay_origin == relay_origin,
            "local consent relay origin changed"
        );
        Ok(())
    }

    pub fn consent_subject(&self) -> &str {
        &self.consent_subject
    }

    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    pub fn relay_origin(&self) -> &str {
        &self.relay_origin
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::fs;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Result<Self> {
            let path =
                std::env::temp_dir().join(format!("aic-os-user-receipt-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path)?;
            let path = path.canonicalize()?;
            let fixture = Self(path);
            fs::create_dir(fixture.0.join("other"))?;
            Ok(fixture)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(target_os = "linux")]
    fn current_subject() -> Result<OsUserSubject> {
        // Actual ordinary runner UID; not a pretend configured user.
        OsUserSubject::linux_uid(unsafe { libc::geteuid() })
    }

    #[cfg(windows)]
    fn current_subject() -> Result<OsUserSubject> {
        // Read the actual Windows token SID in this disposable CI process.
        // The native installer, not this schema test, checks non-elevation.
        let output = std::process::Command::new("whoami.exe")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()?;
        ensure!(output.status.success(), "cannot read current token SID");
        let text = String::from_utf8_lossy(&output.stdout);
        let sid = text
            .split('"')
            .find(|s| s.starts_with("S-1-"))
            .ok_or_else(|| anyhow::anyhow!("missing current Windows token SID"))?;
        OsUserSubject::windows_sid(sid)
    }

    #[test]
    fn os_user_receipt_subject_syntax_and_root_service_rejections() -> Result<()> {
        assert_eq!(OsUserSubject::linux_uid(1234)?.as_str(), "uid:1234");
        assert!(OsUserSubject::linux_uid(0).is_err());
        assert!(OsUserSubject::linux_uid(u32::MAX).is_err());
        let sid = "S-1-5-21-123-456-789-1001";
        assert_eq!(
            OsUserSubject::windows_sid(sid)?.as_str(),
            format!("sid:{sid}")
        );
        for invalid in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-2-5-21-1001",
            "s-1-5-21-1001",
            "S-1-05-21-1001",
            "S-1-5-21-01",
            "S-1-5-4294967296",
            "S-1-281474976710656-1",
            "S-1-5",
            "S-1-5-21-+1",
            "S-1-5-21-1\n",
        ] {
            assert!(OsUserSubject::windows_sid(invalid).is_err(), "{invalid:?}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_root_profile_requires_actual_zero_identity() -> Result<()> {
        // This simple classification test is safe under either actual identity.
        let actual_root = unsafe {
            libc::getuid() == 0
                && libc::geteuid() == 0
                && libc::getgid() == 0
                && libc::getegid() == 0
        };
        let subject = OsUserSubject::linux_root_current();
        assert_eq!(subject.is_ok(), actual_root);
        assert!(OsUserSubject::linux_uid(0).is_err());
        if !actual_root {
            let fixture = Fixture::new()?;
            assert!(
                OsUserReceiptV3::from_confirmed_linux_root_install(
                    &fixture.0,
                    "https://example.invalid"
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "disposable root fixture only; never run on a real user host"]
    fn actual_linux_root_v4_receipt_disjointness() -> Result<()> {
        ensure!(
            std::env::var_os("AIC_TEST_DISPOSABLE_ROOT").is_some(),
            "disposable root fixture required"
        );
        let fixture = Fixture::new()?;
        let origin = "http://127.0.0.1:12345";
        let root = OsUserSubject::linux_root_current()?;
        let ordinary = OsUserSubject::linux_uid(1234)?;
        let receipt = OsUserReceiptV3::from_confirmed_linux_root_install(&fixture.0, origin)?;
        assert_eq!(
            serde_json::to_value(&receipt)?,
            json!({
                "access_mode":"linux-root", "consent_version":1, "consent_subject":"uid:0",
                "cwd":fixture.0, "relay_origin":origin
            })
        );
        assert_eq!(receipt.launch_version(), 4);
        assert_eq!(
            receipt.wire_access_mode(),
            crate::wire::AccessMode::FullLinuxRootV1
        );
        receipt.validate_launch(4, &root, &fixture.0, origin, LegacyScope::default())?;
        for version in [1, 2, 3, 5] {
            assert!(
                receipt
                    .validate_launch(version, &root, &fixture.0, origin, LegacyScope::default())
                    .is_err()
            );
        }
        assert!(
            receipt
                .validate_launch(4, &ordinary, &fixture.0, origin, LegacyScope::default())
                .is_err()
        );
        assert!(
            receipt
                .validate_launch(
                    4,
                    &root,
                    &fixture.0,
                    origin,
                    LegacyScope {
                        allow_write: true,
                        ..Default::default()
                    }
                )
                .is_err()
        );
        assert!(OsUserReceiptV3::from_confirmed_local_install(&root, &fixture.0, origin).is_err());
        let normal = OsUserReceiptV3::from_confirmed_local_install(&ordinary, &fixture.0, origin)?;
        assert!(
            normal
                .validate_launch(4, &root, &fixture.0, origin, LegacyScope::default())
                .is_err()
        );
        Ok(())
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn os_user_receipt_exact_current_token_roundtrip_and_legacy_disjointness() -> Result<()> {
        let fixture = Fixture::new()?;
        let subject = current_subject()?;
        let origin = "https://example.invalid";
        let receipt = OsUserReceiptV3::from_confirmed_local_install(&subject, &fixture.0, origin)?;
        let value = serde_json::to_value(&receipt)?;
        assert_eq!(
            value,
            json!({
                "access_mode":"os-user", "consent_version":1,
                "consent_subject":subject.as_str(), "cwd":fixture.0, "relay_origin":origin
            })
        );
        let decoded: OsUserReceiptV3 = serde_json::from_value(value)?;
        decoded.validate_launch(3, &subject, &fixture.0, origin, LegacyScope::default())?;
        for version in [0, 1, 2, 4, u32::MAX] {
            assert!(
                decoded
                    .validate_launch(
                        version,
                        &subject,
                        &fixture.0,
                        origin,
                        LegacyScope::default()
                    )
                    .is_err()
            );
        }
        for legacy in [
            LegacyScope {
                allow_write: true,
                ..Default::default()
            },
            LegacyScope {
                commands: 1,
                ..Default::default()
            },
            LegacyScope {
                review_commands: 1,
                ..Default::default()
            },
            LegacyScope {
                additional_roots: 1,
                ..Default::default()
            },
        ] {
            assert!(
                decoded
                    .validate_launch(3, &subject, &fixture.0, origin, legacy)
                    .is_err()
            );
        }
        let other = fixture.0.join("other").canonicalize()?;
        assert!(
            decoded
                .validate_launch(3, &subject, &other, origin, LegacyScope::default())
                .is_err()
        );
        assert!(
            decoded
                .validate_launch(
                    3,
                    &subject,
                    &fixture.0,
                    "https://other.invalid",
                    LegacyScope::default()
                )
                .is_err()
        );
        let mismatch = if subject.as_str() == "uid:1" {
            OsUserSubject::linux_uid(2)?
        } else {
            OsUserSubject::linux_uid(1)?
        };
        assert!(
            decoded
                .validate_launch(3, &mismatch, &fixture.0, origin, LegacyScope::default())
                .is_err()
        );
        Ok(())
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn os_user_receipt_rejects_confused_schema_and_unverified_relay_grants() -> Result<()> {
        let fixture = Fixture::new()?;
        let subject = current_subject()?;
        let origin = "https://example.invalid";
        let base = serde_json::to_value(OsUserReceiptV3::from_confirmed_local_install(
            &subject, &fixture.0, origin,
        )?)?;
        for (field, replacement) in [
            ("access_mode", json!("restricted")),
            ("access_mode", json!("full_current_account_v1")),
            ("consent_version", json!(0)),
            ("consent_version", json!(2)),
            ("consent_subject", json!("uid:0")),
            ("cwd", json!("relative")),
            ("relay_origin", json!("https://other.invalid")),
            (
                "access_grant",
                json!({"mode":"full_current_account_v1","grant_id":"unverified","epoch":1}),
            ),
            ("trusted_client", json!(true)),
        ] {
            let mut mutated = base.clone();
            mutated[field] = replacement;
            if let Ok(receipt) = serde_json::from_value::<OsUserReceiptV3>(mutated) {
                assert!(
                    receipt
                        .validate_launch(3, &subject, &fixture.0, origin, LegacyScope::default())
                        .is_err(),
                    "{field}"
                );
            }
        }
        for field in [
            "access_mode",
            "consent_version",
            "consent_subject",
            "cwd",
            "relay_origin",
        ] {
            let mut missing = base.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                serde_json::from_value::<OsUserReceiptV3>(missing).is_err(),
                "{field}"
            );
        }
        let _: Value = base;
        Ok(())
    }

    #[test]
    fn os_user_receipt_origin_canonical_and_transport_constraints() {
        for ok in [
            "https://example.invalid",
            "https://example.invalid:8443",
            "http://127.0.0.1:12345",
            "http://[::1]:12345",
        ] {
            assert!(canonical_relay_origin(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://example.invalid",
            "http://localhost:12345",
            "http://127.0.0.2:12345",
            "https://192.0.2.1",
            "https://user@example.invalid",
            "https://example.invalid/",
            "https://example.invalid/api",
            "https://example.invalid?x=1",
            "https://example.invalid#foo",
            "https://EXAMPLE.invalid",
            "https://example.invalid:443",
            "ftp://example.invalid",
            "https://example.invalid\n",
            "http://127.1:12345",
        ] {
            assert!(canonical_relay_origin(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn os_user_receipt_frozen_blocklist_inventory() {
        // The proof workflow compares ordered bytes to the actual upstream
        // config-manager.ts array, not merely this independent count check.
        assert_eq!(FROZEN_DEFAULT_BLOCKED_COMMANDS.len(), 33);
        assert_eq!(
            FROZEN_DEFAULT_BLOCKED_COMMANDS
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            33
        );
        for item in ["sudo", "su", "runas", "diskpart", "reg", "takeown", "mkfs"] {
            assert!(FROZEN_DEFAULT_BLOCKED_COMMANDS.contains(&item));
        }
    }
}
