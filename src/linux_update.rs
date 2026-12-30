//! Linux update launcher for an already-installed same-account Agent.
//! The fixed same-origin metadata selects an immutable versioned installer.
//! Verify its SHA before executing the existing interactive install/upgrade
//! flow; no executable URL, origin, flags, or CA override is accepted here.
use crate::os_user_identity::{actual_home, actual_subject};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const ORIGIN: &str = ai_commander_protocol::official_update::OFFICIAL_ORIGIN;
const MAX_METADATA: usize = 2048;
const MAX_INSTALLER: usize = 256 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseMetadata {
    version: String,
    installer_sha256: String,
}

#[derive(Debug, Eq, PartialEq)]
struct ReleaseTag<'a> {
    core: [&'a str; 3],
    preview: Option<&'a str>,
}
fn number(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}
fn tag(raw: &str) -> Result<ReleaseTag<'_>> {
    ensure!(
        raw.len() <= 64 && raw.is_ascii(),
        "unsupported release version"
    );
    let core = raw
        .strip_prefix('v')
        .context("unsupported release version")?;
    let (core, preview) = core
        .split_once("-preview.")
        .map_or((core, None), |(a, b)| (a, Some(b)));
    let mut p = core.split('.');
    let core = [
        p.next().context("invalid release version")?,
        p.next().context("invalid release version")?,
        p.next().context("invalid release version")?,
    ];
    ensure!(
        p.next().is_none() && core.iter().all(|s| number(s)) && preview.is_none_or(number),
        "unsupported release version"
    );
    Ok(ReleaseTag { core, preview })
}
fn dec(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}
fn compare(a: &ReleaseTag<'_>, b: &ReleaseTag<'_>) -> Ordering {
    for (x, y) in a.core.iter().zip(b.core.iter()) {
        let result = dec(x, y);
        if result != Ordering::Equal {
            return result;
        }
    }
    match (a.preview, b.preview) {
        (Some(x), Some(y)) => dec(x, y),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}
fn metadata(raw: &[u8]) -> Result<ReleaseMetadata> {
    let selected: ReleaseMetadata =
        serde_json::from_slice(raw).context("invalid Linux release metadata")?;
    tag(&selected.version)?;
    ensure!(
        selected.installer_sha256.len() == 64
            && selected
                .installer_sha256
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')),
        "invalid Linux installer digest"
    );
    Ok(selected)
}
fn private_metadata(path: &Path, uid: u32, dir: bool, mode: u32) -> Result<()> {
    let m = fs::symlink_metadata(path).context("cannot verify installed private path")?;
    ensure!(
        !m.file_type().is_symlink()
            && (if dir {
                m.is_dir()
            } else {
                m.is_file() && m.nlink() == 1
            })
            && m.uid() == uid
            && m.permissions().mode() & 0o777 == mode,
        "unexpected installation path owner, type, or mode"
    );
    Ok(())
}
fn trusted_root_ancestors(path: &Path) -> Result<()> {
    for parent in path.ancestors() {
        let m = fs::symlink_metadata(parent)?;
        ensure!(
            m.is_dir() && m.uid() == 0 && m.permissions().mode() & 0o022 == 0,
            "unsafe root installation ancestor"
        );
    }
    Ok(())
}
pub(crate) fn saved_locale(prefix: &Path, uid: u32) -> Result<Option<&'static str>> {
    let path = prefix.join("installer-locale");
    let named = match fs::symlink_metadata(&path) {
        Ok(value) => value,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    private_metadata(&path, uid, false, 0o600)?;
    let mut file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    let held = file.metadata()?;
    ensure!(
        held.dev() == named.dev()
            && held.ino() == named.ino()
            && held.is_file()
            && held.uid() == uid
            && held.nlink() == 1
            && held.permissions().mode() & 0o777 == 0o600
            && held.len() == 3,
        "unsafe installed language preference"
    );
    let mut raw = [0u8; 3];
    file.read_exact(&mut raw)?;
    let current = fs::symlink_metadata(&path)?;
    ensure!(
        current.dev() == held.dev()
            && current.ino() == held.ino()
            && current.uid() == uid
            && current.nlink() == 1
            && current.permissions().mode() & 0o777 == 0o600
            && current.len() == 3,
        "installed language preference changed"
    );
    match &raw {
        b"zh\n" => Ok(Some("zh")),
        b"en\n" => Ok(Some("en")),
        _ => bail!("unsupported installed language preference"),
    }
}
pub(crate) fn os_locale() -> &'static str {
    let selected = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|s| !s.is_empty()))
        .unwrap_or_default();
    if selected.starts_with("zh") || selected.starts_with("ZH") {
        "zh"
    } else {
        "en"
    }
}
fn installed_prefix() -> Result<(PathBuf, bool, Option<&'static str>)> {
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    ensure!(
        unsafe { libc::getuid() == uid && libc::getgid() == gid } && (uid == 0) == (gid == 0),
        "update requires the actual installing OS account"
    );
    actual_subject(uid == 0)?;
    let home = actual_home(uid == 0)?;
    let prefix = home.join(".local/share/ai-commander");
    ensure!(
        prefix
            .canonicalize()
            .context("AI Commander is not installed for this account")?
            == prefix
            && std::env::current_exe()?.canonicalize()? == prefix.join("agent"),
        "update must run the actual installed AI Commander executable for this account"
    );
    if uid == 0 {
        trusted_root_ancestors(&prefix)?;
    }
    private_metadata(&prefix, uid, true, 0o700)?;
    private_metadata(&prefix.join("agent"), uid, false, 0o700)?;
    private_metadata(&prefix.join("launch.json"), uid, false, 0o600)?;
    let journal = match fs::symlink_metadata(prefix.join(".upgrade.json")) {
        Ok(_) => {
            private_metadata(&prefix.join(".upgrade.json"), uid, false, 0o600)?;
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    let locale = saved_locale(&prefix, uid)?;
    Ok((prefix, journal, locale))
}
async fn fetch(client: &reqwest::Client, url: &str, max: usize) -> Result<Vec<u8>> {
    let mut response = client
        .get(url)
        .send()
        .await
        .context("release download failed")?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "release endpoint did not return HTTP 200"
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|size| size <= max as u64),
        "release response exceeds bound"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len().saturating_add(chunk.len()) <= max,
            "release response exceeds bound"
        );
        bytes.extend_from_slice(&chunk);
    }
    ensure!(!bytes.is_empty(), "empty release response");
    Ok(bytes)
}
fn verify_installer(raw: &[u8], digest: &str) -> Result<()> {
    ensure!(
        format!("{:x}", Sha256::digest(raw)) == digest,
        "immutable Linux installer SHA-256 mismatch; nothing executed"
    );
    let script = std::str::from_utf8(raw).context("installer is not UTF-8")?;
    // The legacy renderer can leave extra blank lines after the final
    // subshell. The complete original bytes are still SHA-256 verified
    // above; permit only trailing blank lines after the exact closing line.
    let ending = script.trim_end_matches([' ', '\t', '\r', '\n']);
    let trailing = &script[ending.len()..];
    ensure!(
        script.starts_with("#!/bin/sh\n")
            && ending.ends_with(')')
            && trailing.starts_with('\n')
            && trailing.ends_with('\n')
            && !script.contains('\0'),
        "invalid immutable Linux installer format"
    );
    Ok(())
}

#[tokio::main]
pub async fn run_installed_update(args: &[String]) -> Result<()> {
    ensure!(args.is_empty(), "usage: ai-commander update");
    // The release stamp is actual package provenance, not Cargo's version.
    let current = option_env!("AIC_RELEASE_VERSION").context(
        "this installed image has no approved release version; use the official installation command",
    )?;
    let current_tag = tag(current)?;
    let (prefix, journal, saved) = installed_prefix()?;
    let locale = saved.unwrap_or_else(os_locale);
    // Require an actual controlling terminal. The verified installer uses
    // /dev/tty for the same explicit local upgrade/repair consent.
    let _terminal = File::options()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("update requires a local controlling terminal")?;
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(45))
        .user_agent("AI-Commander-Update")
        .build()?;
    let selected = metadata(
        &fetch(
            &client,
            &format!("{ORIGIN}/install/linux-release.json"),
            MAX_METADATA,
        )
        .await?,
    )?;
    match compare(&tag(&selected.version)?, &current_tag) {
        Ordering::Less => {
            bail!("the selected Linux release is older than the installed release; no downgrade")
        }
        Ordering::Equal if !journal => {
            if locale == "zh" {
                println!("AI Commander {current} 已是当前选定的 Linux 最新版，未做更改。");
            } else {
                println!(
                    "AI Commander {current} is already the latest selected Linux release; no changes made."
                );
            }
            return Ok(());
        }
        Ordering::Equal => {
            if locale == "zh" {
                eprintln!("有未完成的更新。同一已校验安装脚本将请求本机恢复确认。");
            } else {
                eprintln!(
                    "An interrupted upgrade exists. The same verified installer will ask for local recovery consent."
                );
            }
        }
        Ordering::Greater => {
            if locale == "zh" {
                eprintln!(
                    "AI Commander {current} → {}，校验后的安装脚本将请求本机更新确认。",
                    selected.version
                );
            } else {
                eprintln!(
                    "AI Commander {current} → {}. The verified installer will ask for local upgrade consent.",
                    selected.version
                );
            }
        }
    }
    let url = format!("{ORIGIN}/install/{}/linux.sh", selected.version);
    let script = fetch(&client, &url, MAX_INSTALLER).await?;
    verify_installer(&script, &selected.installer_sha256)?;
    // Re-check current path/identity before any shell receives the verified
    // script. Native installer upgrade remains the authoritative lock+CAS.
    ensure!(
        installed_prefix()? == (prefix, journal, saved),
        "installation changed while selecting the release"
    );
    let mut child = Command::new("/bin/sh")
        .arg("-s")
        .env("AIC_INSTALL_LOCALE", locale)
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .context("could not start the verified installer")?;
    let written = child
        .stdin
        .take()
        .context("installer input unavailable")?
        .write_all(&script);
    if let Err(error) = written {
        // Only this owned child; no signal to the installed service.
        let _ = child.kill();
        let _ = child.wait();
        return Err(error.into());
    }
    ensure!(
        child.wait()?.success(),
        "verified installer did not complete; inspect its message"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_metadata_is_strict_and_version_order_is_exact() {
        let good = br#"{"version":"v0.3.0","installer_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
        assert_eq!(metadata(good).unwrap().version, "v0.3.0");
        for invalid in [
            "v0.03.0",
            "v0.3.0/../x",
            "v0.3.0+build",
            "v0.3.0-rc.1",
            "v0.3.0-preview.01",
            "http://other.invalid",
        ] {
            assert!(tag(invalid).is_err(), "{invalid}");
        }
        assert!(
            metadata(br#"{"version":"v0.3.0","version":"v0.3.1","installer_sha256":"aa"}"#)
                .is_err()
        );
        assert!(
            metadata(
                br#"{"version":"v0.3.0","installer_sha256":"aa","url":"https://other.invalid"}"#
            )
            .is_err()
        );
        assert_eq!(
            compare(&tag("v0.3.10").unwrap(), &tag("v0.3.2").unwrap()),
            Ordering::Greater
        );
        assert_eq!(
            compare(&tag("v0.3.0").unwrap(), &tag("v0.3.0-preview.99").unwrap()),
            Ordering::Greater
        );
        assert_eq!(
            compare(
                &tag("v0.3.0-preview.2").unwrap(),
                &tag("v0.3.0-preview.10").unwrap()
            ),
            Ordering::Less
        );
    }
    #[test]
    fn immutable_installer_requires_exact_digest_and_shape() {
        let good = b"#!/bin/sh\n(\nset -eu\n)\n";
        let digest = format!("{:x}", Sha256::digest(good));
        assert!(verify_installer(good, &digest).is_ok());
        assert!(verify_installer(b"#!/bin/sh\n(\nfalse\n)\n", &digest).is_err());
        let legacy = b"#!/bin/sh\n(\nset -eu\n)\n\n";
        assert!(verify_installer(legacy, &format!("{:x}", Sha256::digest(legacy))).is_ok());
        assert!(verify_installer(legacy, &digest).is_err());
        let blanks = b"#!/bin/sh\n(\nset -eu\n)\n \t\n\n";
        assert!(verify_installer(blanks, &format!("{:x}", Sha256::digest(blanks))).is_ok());
        for invalid in [
            b"<html>".as_slice(),
            b"#!/bin/sh\n(\nset -eu\n)",
            b"#!/bin/sh\n(\nset -eu\n)\n \t",
            b"#!/bin/sh\n(\nset -eu\n)\nextra",
            b"#!/bin/sh\n(\nset -eu\0\n)\n",
            b"#!/bin/sh\n(\n\xff\n)\n",
        ] {
            assert!(verify_installer(invalid, &format!("{:x}", Sha256::digest(invalid))).is_err());
        }
    }
}
