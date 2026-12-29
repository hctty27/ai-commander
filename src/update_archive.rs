//! Inspect signed artifacts in memory. The installer receives only approved
//! payloads, never an archive path or the scripts bundled for manual setup.
use ai_commander_protocol::official_update::{ArtifactPin, MAX_ARCHIVE_BYTES, ReleasePlatform};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};

const LINUX: &[&str] = &[
    "BUILD-INFO.txt",
    "LICENSE",
    "PREVIEW-NOTES.md",
    "SHA256SUMS",
    "agent",
    "device-install.md",
    "install-linux.sh",
];
const WINDOWS: &[&str] = &[
    "agent.exe",
    "agent-tray.exe",
    "windows-boot-task.ps1",
    "windows-os-user-boot-task.ps1",
    "windows-device-install.md",
    "LICENSE",
    "PREVIEW-NOTES.md",
    "BUILD-INFO.txt",
    "SHA256SUMS",
];
const MAX_EXPANDED: u64 = 2 * MAX_ARCHIVE_BYTES;

pub(super) struct Package {
    pub(super) agent: Vec<u8>,
    pub(super) tray: Option<Vec<u8>>,
    pub(super) boot_helper: Option<Vec<u8>>,
}

type Members = HashMap<String, Vec<u8>>;

fn collect(input: &[u8], platform: ReleasePlatform) -> Result<Members> {
    let expected = match platform {
        ReleasePlatform::Linux => LINUX,
        ReleasePlatform::Windows => WINDOWS,
    };
    let mut members = Members::new();
    let mut remaining = MAX_EXPANDED;
    let mut add = |name: String, size: u64, reader: &mut dyn Read| -> Result<()> {
        ensure!(
            expected.contains(&name.as_str()) && !members.contains_key(&name),
            "unexpected package member"
        );
        let limit = match name.as_str() {
            "agent" | "agent.exe" | "agent-tray.exe" => MAX_ARCHIVE_BYTES,
            "SHA256SUMS" => 4096,
            _ => 4 * 1024 * 1024,
        };
        ensure!(
            size > 0 && size <= limit && size <= remaining,
            "package member over limit"
        );
        remaining -= size;
        let mut bytes = Vec::new();
        reader.take(size + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 == size, "package member size mismatch");
        members.insert(name, bytes);
        Ok(())
    };
    match platform {
        ReleasePlatform::Linux => {
            let gzip = flate2::bufread::GzDecoder::new(input);
            let mut archive = tar::Archive::new(gzip.take(MAX_EXPANDED + 1024 * 1024));
            for entry in archive.entries()?.raw(true) {
                let mut entry = entry?;
                ensure!(
                    entry.header().entry_type().is_file(),
                    "nonregular tar entry"
                );
                let name = String::from_utf8(entry.path_bytes().into_owned())?;
                add(name, entry.size(), &mut entry)?;
            }
            // Read through gzip CRC, limiting even compressed zero padding.
            let mut tail = archive.into_inner();
            let mut chunk = [0u8; 4096];
            loop {
                let n = tail.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                ensure!(
                    chunk[..n].iter().all(|&b| b == 0),
                    "unexpected trailing tar content"
                );
            }
            ensure!(
                tail.limit() > 0 && tail.into_inner().into_inner().is_empty(),
                "trailing or oversized gzip data"
            );
        }
        ReleasePlatform::Windows => {
            let mut archive = zip::ZipArchive::new(Cursor::new(input))?;
            ensure!(archive.len() == expected.len(), "invalid ZIP entry count");
            for index in 0..archive.len() {
                let mut file = archive.by_index(index)?;
                let kind = file.unix_mode().unwrap_or_default() & 0o170000;
                ensure!(
                    file.is_file() && matches!(kind, 0 | 0o100000),
                    "nonregular ZIP entry"
                );
                let name = String::from_utf8(file.name_raw().to_vec())?;
                add(name, file.size(), &mut file)?;
            }
        }
    }
    ensure!(members.len() == expected.len(), "missing package members");
    let sums = members
        .remove("SHA256SUMS")
        .context("missing inner checksums")?;
    let delimiter = match platform {
        ReleasePlatform::Linux => "  ",
        ReleasePlatform::Windows => " *",
    };
    let mut seen = HashSet::new();
    for line in std::str::from_utf8(&sums)?.lines() {
        let (digest, name) = line
            .split_once(delimiter)
            .context("invalid inner checksum line")?;
        let bytes = members
            .get(name)
            .context("unexpected inner checksum name")?;
        ensure!(
            seen.insert(name) && format!("{:x}", Sha256::digest(bytes)) == digest,
            "invalid inner checksum"
        );
    }
    ensure!(seen.len() == members.len(), "incomplete inner checksums");
    Ok(members)
}

pub(super) fn inspect(artifact: &ArtifactPin, bytes: &[u8]) -> Result<Package> {
    let mut members = collect(bytes, artifact.platform())?;
    let mut take =
        |name: &str, pin: &ai_commander_protocol::official_update::FilePin| -> Result<Vec<u8>> {
            let bytes = members.remove(name).context("missing signed component")?;
            pin.verify_reader(bytes.as_slice())
                .map_err(anyhow::Error::msg)?;
            Ok(bytes)
        };
    let package = match artifact.platform() {
        ReleasePlatform::Linux => Package {
            agent: take("agent", artifact.agent())?,
            tray: None,
            boot_helper: None,
        },
        ReleasePlatform::Windows => Package {
            agent: take("agent.exe", artifact.agent())?,
            tray: Some(take(
                "agent-tray.exe",
                artifact.tray().context("missing tray pin")?,
            )?),
            boot_helper: Some(take(
                "windows-os-user-boot-task.ps1",
                artifact.boot_helper().context("missing boot helper pin")?,
            )?),
        },
    };
    Ok(package)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use serde_json::json;
    use std::io::Write;

    fn fixture(platform: ReleasePlatform, change: &str) -> (ArtifactPin, Vec<u8>) {
        let mut files = vec![];
        let mut sums = String::new();
        let windows = platform == ReleasePlatform::Windows;
        for &name in if windows { WINDOWS } else { LINUX } {
            if name == "SHA256SUMS" {
                continue;
            }
            let data = name.as_bytes().to_vec();
            let digest = format!("{:x}", Sha256::digest(&data));
            let separator = if windows { " *" } else { "  " };
            sums.push_str(&format!("{digest}{separator}{name}\n"));
            files.push((name, data));
        }
        if change == "checksum" {
            sums.clear();
            sums.push_str("bad");
        }
        if change == "extra" {
            files.push(("extra", vec![1]));
        }
        if change == "missing" {
            files.pop();
        }
        if change == "alias" {
            files[0].0 = "nested/agent";
        }
        files.push(("SHA256SUMS", sums.into_bytes()));
        let data = if windows {
            let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
            for (name, bytes) in files {
                zip.start_file(name, zip::write::SimpleFileOptions::default())
                    .unwrap();
                zip.write_all(&bytes).unwrap();
            }
            zip.finish().unwrap().into_inner()
        } else {
            let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
            for (name, bytes) in files {
                let mut header = tar::Header::new_gnu();
                header.set_size(bytes.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append_data(&mut header, name, bytes.as_slice())
                    .unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap()
        };
        let pin = |bytes: &[u8]| json!({"size":bytes.len(),"sha256":format!("{:x}",Sha256::digest(bytes))});
        let artifact = serde_json::from_value(json!({
            "platform":platform,"arch":"x86_64","archive":pin(&data),
            "agent":pin(if change=="pin" { b"other" } else if windows { b"agent.exe" } else { b"agent" }),
            "tray":windows.then(||pin(if change=="tray" { b"bad" } else { b"agent-tray.exe" })),
            "boot_helper":windows.then(||pin(if change=="helper" { b"bad" } else { b"windows-os-user-boot-task.ps1" })),
        })).unwrap();
        (artifact, data)
    }

    #[test]
    fn only_expected_signed_payloads_reach_handoff() {
        for platform in [ReleasePlatform::Linux, ReleasePlatform::Windows] {
            let (artifact, data) = fixture(platform, "");
            let package = inspect(&artifact, &data).unwrap();
            if platform == ReleasePlatform::Windows {
                assert_eq!(package.agent, b"agent.exe");
                assert_eq!(package.tray.unwrap(), b"agent-tray.exe");
                assert_eq!(
                    package.boot_helper.unwrap(),
                    b"windows-os-user-boot-task.ps1"
                );
            } else {
                assert_eq!(package.agent, b"agent");
                assert!(package.tray.is_none() && package.boot_helper.is_none());
            }
        }
    }

    #[test]
    fn rejects_unexpected_content_even_with_correct_outer_pin() {
        for platform in [ReleasePlatform::Linux, ReleasePlatform::Windows] {
            for case in [
                "pin", "alias", "extra", "missing", "checksum", "tray", "helper",
            ] {
                if platform == ReleasePlatform::Linux && matches!(case, "tray" | "helper") {
                    continue;
                }
                let (artifact, data) = fixture(platform, case);
                artifact.archive().verify_reader(data.as_slice()).unwrap();
                assert!(inspect(&artifact, &data).is_err(), "{platform:?} {case}");
            }
        }
    }
}
