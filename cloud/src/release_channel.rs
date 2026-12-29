//! Immutable release data installed into the Cloud image after package signing.
//! The publisher key authenticates both index and update envelope. Expiry
//! limits live update offers, not previously approved immutable installers.
use super::*;
use ai_commander_protocol::official_update::{
    MAX_SIGNED_MANIFEST, ReleasePlatform, StableVersion, verify_release,
    verify_release_channel_index,
};
use axum::{body::Bytes, extract::Path, http::Uri};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs::File, io::Read, path::Path as FsPath, sync::OnceLock};

const ROOT: &str = "/release-channel";
const BASE: &str = "v0.3.0";
// Last unified release, retained for legacy clients and rollback-safe installs.
pub(super) const LEGACY_UNIFIED: &str = "v0.3.9";
const COMPONENT_ROOT: &str = "/data/release-components";
const MAX_INDEX: usize = 512 * 1024;
const MAX_INSTALLER: usize = 256 * 1024;
// Cache once, clone Bytes without copying for concurrent requests.
const MAX_TOTAL: usize = 64 * 1024 * 1024;
const SCRIPT: &str = "text/plain; charset=utf-8";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    size: usize,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    format: u32,
    version: String,
    files: BTreeMap<String, Pin>,
}
pub(super) struct Channel {
    version: String,
    files: BTreeMap<String, Bytes>,
}
static CHANNEL: OnceLock<Result<Option<Channel>, ()>> = OnceLock::new();
static LINUX_CHANNEL: OnceLock<Result<Option<Channel>, ()>> = OnceLock::new();
static WINDOWS_CHANNEL: OnceLock<Result<Option<Channel>, ()>> = OnceLock::new();

fn platform_name(platform: ReleasePlatform) -> &'static str {
    match platform {
        ReleasePlatform::Linux => "linux",
        ReleasePlatform::Windows => "windows",
    }
}
fn script_platform(name: &str) -> Option<ReleasePlatform> {
    match name {
        "linux.sh" => Some(ReleasePlatform::Linux),
        "windows.ps1" | "windows-repair.ps1" => Some(ReleasePlatform::Windows),
        _ => None,
    }
}
fn platform_scripts(platform: ReleasePlatform) -> &'static [&'static str] {
    match platform {
        ReleasePlatform::Linux => &["linux.sh"],
        ReleasePlatform::Windows => &["windows.ps1", "windows-repair.ps1"],
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn bounded_read(path: &FsPath, maximum: usize) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= maximum as u64,
        "invalid release file"
    );
    let mut data = Vec::new();
    File::open(path)?
        .take(maximum as u64 + 1)
        .read_to_end(&mut data)?;
    ensure!(data.len() <= maximum, "oversized release file");
    Ok(data)
}

fn archive_name(version: &str, platform: ReleasePlatform) -> String {
    let suffix = match platform {
        ReleasePlatform::Linux => "linux-x86_64-agent.tar.gz",
        ReleasePlatform::Windows => "windows-x64-agent.zip",
    };
    format!("packages/ai-commander-{version}-{suffix}")
}

impl Channel {
    fn load(root: &FsPath, key: &[u8; 32], actual_now: u64, expected: &str) -> Result<Self> {
        Self::load_for(root, key, actual_now, expected, None)
    }

    fn load_for(
        root: &FsPath,
        key: &[u8; 32],
        actual_now: u64,
        expected: &str,
        component: Option<ReleasePlatform>,
    ) -> Result<Self> {
        let raw = bounded_read(&root.join("index.json"), MAX_INDEX)?;
        let signature = bounded_read(&root.join("index.sig"), 64)?;
        verify_release_channel_index(&raw, &signature, key).map_err(anyhow::Error::msg)?;
        let index: Index = serde_json::from_slice(&raw)?;
        let version = StableVersion::parse(&index.version).map_err(anyhow::Error::msg)?;
        let base = StableVersion::parse(BASE).map_err(anyhow::Error::msg)?;
        ensure!(
            index.format == 1
                && version > base
                && index.version == expected
                && index.files.len() <= 306
                && component.is_none_or(
                    |_| StableVersion::parse(LEGACY_UNIFIED).is_ok_and(|last| version > last)
                ),
            "release index identity mismatch"
        );
        let linux = archive_name(&index.version, ReleasePlatform::Linux);
        let windows = archive_name(&index.version, ReleasePlatform::Windows);
        let mut files = BTreeMap::new();
        let mut total = 0usize;
        for (name, pin) in &index.files {
            let maximum = match name.as_str() {
                "official-release.json" => MAX_SIGNED_MANIFEST,
                x if x == linux && component != Some(ReleasePlatform::Windows)
                    || x == windows && component != Some(ReleasePlatform::Linux) =>
                {
                    MAX_TOTAL
                }
                x => {
                    let parts = x.split('/').collect::<Vec<_>>();
                    ensure!(
                        parts.len() == 3
                            && parts[0] == "versions"
                            && StableVersion::parse(parts[1])
                                .is_ok_and(|v| v > base && v <= version)
                            && script_platform(parts[2])
                                .is_some_and(|p| component.is_none_or(|c| p == c))
                            && component.is_none_or(|_| parts[1] == index.version),
                        "unexpected release path"
                    );
                    MAX_INSTALLER
                }
            };
            total = total
                .checked_add(pin.size)
                .ok_or_else(|| anyhow::anyhow!("release size overflow"))?;
            ensure!(
                pin.size > 0 && pin.size <= maximum && total <= MAX_TOTAL,
                "release size bound exceeded"
            );
            let bytes = bounded_read(&root.join(name), pin.size)?;
            ensure!(
                bytes.len() == pin.size && sha(&bytes) == pin.sha256,
                "release file identity mismatch"
            );
            if name.starts_with("versions/") {
                std::str::from_utf8(&bytes)?;
            }
            files.insert(name.clone(), Bytes::from(bytes));
        }
        let envelope = files
            .get("official-release.json")
            .ok_or_else(|| anyhow::anyhow!("missing release envelope"))?;
        // The already signed immutable installation channel remains valid
        // after expiry; the live offer independently verifies actual now.
        let outer: Value = serde_json::from_slice(envelope)?;
        let payload = URL_SAFE_NO_PAD.decode(
            outer["payload"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("invalid envelope"))?,
        )?;
        let stamp: Value = serde_json::from_slice(&payload)?;
        let signed_at = stamp["published_at"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("missing signed publication"))?;
        ensure!(signed_at <= actual_now, "future release publication");
        let release =
            verify_release(envelope, key, signed_at, base, 0).map_err(anyhow::Error::msg)?;
        ensure!(
            release.version() == version,
            "release channel version mismatch"
        );
        for (platform, name) in [
            (ReleasePlatform::Linux, linux),
            (ReleasePlatform::Windows, windows),
        ] {
            if component.is_some_and(|c| c != platform) {
                ensure!(
                    release.artifact(platform).is_none(),
                    "foreign platform in component release"
                );
                continue;
            }
            let artifact = release
                .artifact(platform)
                .ok_or_else(|| anyhow::anyhow!("missing platform"))?;
            let bytes = files
                .get(&name)
                .ok_or_else(|| anyhow::anyhow!("missing released archive"))?;
            artifact
                .archive()
                .verify_reader(bytes.as_ref())
                .map_err(anyhow::Error::msg)?;
        }
        const ALL_SCRIPTS: &[&str] = &["linux.sh", "windows.ps1", "windows-repair.ps1"];
        let required = component.map_or(ALL_SCRIPTS, platform_scripts);
        for file in required {
            ensure!(
                files.contains_key(&format!("versions/{}/{file}", index.version)),
                "missing release installer"
            );
        }
        let channel = Self {
            version: index.version,
            files,
        };
        for locale in ["zh", "en"] {
            for name in required.iter().filter(|n| **n != "windows-repair.ps1") {
                channel.localized(name, locale)?;
            }
        }
        Ok(channel)
    }

    pub(super) fn envelope(&self) -> &[u8] {
        self.files["official-release.json"].as_ref()
    }
    fn script(&self, version: &str, name: &str) -> Option<&Bytes> {
        self.files.get(&format!("versions/{version}/{name}"))
    }
    fn localized(&self, name: &str, locale: &str) -> Result<Bytes> {
        ensure!(matches!(locale, "zh" | "en"), "invalid locale");
        let body = self
            .script(&self.version, name)
            .ok_or_else(|| anyhow::anyhow!("missing current script"))?;
        let text = std::str::from_utf8(body)?;
        if name == "linux.sh" {
            ensure!(
                text.starts_with("#!/bin/sh\n"),
                "invalid Linux installer framing"
            );
            Ok(Bytes::from(format!(
                "#!/bin/sh\nAIC_INSTALL_LOCALE={locale}\n{text}"
            )))
        } else {
            ensure!(
                text.starts_with("& {\n") && text.ends_with("\n}\n"),
                "invalid Windows installer framing"
            );
            Ok(Bytes::from(format!(
                "{} -Locale {locale}\n",
                &text[..text.len() - 1]
            )))
        }
    }
}

pub(super) fn active() -> Result<Option<&'static Channel>, ()> {
    match CHANNEL.get_or_init(|| {
        let path = FsPath::new(ROOT);
        match path.symlink_metadata() {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(()),
            Ok(meta) if !meta.is_dir() => return Err(()),
            Ok(_) => {}
        }
        let expected = option_env!("AIC_LEGACY_RELEASE_VERSION")
            .or(option_env!("AIC_RELEASE_VERSION"))
            .ok_or(())?;
        Channel::load(path, &web_update::PUBLISHER_PUBLIC_KEY, now(), expected)
            .map(Some)
            .map_err(|_| ())
    }) {
        Ok(v) => Ok(v.as_ref()),
        Err(()) => Err(()),
    }
}

/// Optional independently activated, immutable signed component bundles.
/// An operator atomically changes the current pointer and restarts the Cloud
/// process to reload its signed channel. No new Cloud binary/tag is required.
fn component_root() -> std::path::PathBuf {
    std::env::var_os("AIC_COMPONENT_RELEASE_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| COMPONENT_ROOT.into())
}
fn load_component(platform: ReleasePlatform) -> Result<Option<Channel>, ()> {
    let base = component_root().join(platform_name(platform));
    let path = base.join("active");
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
        Ok(_) => {}
    }
    let raw = bounded_read(&path, 40).map_err(|_| ())?;
    let text = std::str::from_utf8(&raw).map_err(|_| ())?;
    let version = text.strip_suffix('\n').ok_or(())?;
    StableVersion::parse(version).map_err(|_| ())?;
    Channel::load_for(
        &base.join(version),
        &web_update::PUBLISHER_PUBLIC_KEY,
        now(),
        version,
        Some(platform),
    )
    .map(Some)
    .map_err(|_| ())
}

pub(super) fn component(platform: ReleasePlatform) -> Result<Option<&'static Channel>, ()> {
    let slot = match platform {
        ReleasePlatform::Linux => &LINUX_CHANNEL,
        ReleasePlatform::Windows => &WINDOWS_CHANNEL,
    };
    match slot.get_or_init(|| load_component(platform)) {
        Ok(value) => Ok(value.as_ref()),
        Err(()) => Err(()),
    }
}

fn selected(platform: ReleasePlatform) -> Result<Option<&'static Channel>, ()> {
    match component(platform)? {
        Some(channel) => Ok(Some(channel)),
        None => active(),
    }
}

fn selected_script(name: &str) -> Result<Option<&'static Channel>, ()> {
    selected(script_platform(name).ok_or(())?)
}

/// Only the signed, currently active component release may supply a newer
/// component-specific envelope. Legacy unified endpoint stays unchanged.
pub(super) async fn component_envelope(
    Path((version, platform)): Path<(String, String)>,
    uri: Uri,
) -> Response {
    if uri.query().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let platform = match platform.as_str() {
        "linux" => ReleasePlatform::Linux,
        "windows" => ReleasePlatform::Windows,
        _ => return missing(),
    };
    match component(platform) {
        Ok(Some(c)) if version == c.version => {
            web_asset("application/json", c.files["official-release.json"].clone())
        }
        Ok(_) => missing(),
        Err(()) => unavailable(),
    }
}

fn versioned_channel(version: &str, platform: ReleasePlatform) -> Result<Option<Channel>, ()> {
    // Older component versions are immutable and remain available for an
    // in-flight local installer after activation changes. Never serve a
    // future or unsigned unpublished bundle.
    let requested = StableVersion::parse(version).map_err(|_| ())?;
    let Some(active) = component(platform)? else {
        return Ok(None);
    };
    let latest = StableVersion::parse(&active.version).map_err(|_| ())?;
    let legacy = StableVersion::parse(LEGACY_UNIFIED).map_err(|_| ())?;
    if requested >= latest || requested <= legacy {
        return Ok(None);
    }
    let root = component_root().join(platform_name(platform)).join(version);
    match root.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(meta) if meta.is_dir() => Channel::load_for(
            &root,
            &web_update::PUBLISHER_PUBLIC_KEY,
            now(),
            version,
            Some(platform),
        )
        .map(Some)
        .map_err(|_| ()),
        _ => Err(()),
    }
}

fn legacy_version(version: &str) -> bool {
    StableVersion::parse(version)
        .is_ok_and(|v| StableVersion::parse(LEGACY_UNIFIED).is_ok_and(|legacy| v <= legacy))
}

fn missing() -> Response {
    StatusCode::NOT_FOUND.into_response()
}
fn unavailable() -> Response {
    web_asset(
        "application/json",
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"release_metadata_unavailable"})),
        ),
    )
}

fn current(name: &str) -> Result<Option<Response>, ()> {
    Ok(selected_script(name)?.map(|c| {
        c.script(&c.version, name)
            .map_or_else(missing, |b| web_asset(SCRIPT, b.clone()))
    }))
}
pub(super) async fn linux() -> Response {
    match current("linux.sh") {
        Ok(Some(r)) => r,
        Ok(None) => install_linux_v030().await,
        Err(()) => unavailable(),
    }
}
pub(super) async fn windows() -> Response {
    match current("windows.ps1") {
        Ok(Some(r)) => r,
        Ok(None) => install_windows_v030_pipe().await,
        Err(()) => unavailable(),
    }
}
pub(super) async fn repair() -> Response {
    match current("windows-repair.ps1") {
        Ok(Some(r)) => r,
        Ok(None) => install_windows_v030_repair().await,
        Err(()) => unavailable(),
    }
}

fn metadata(name: &str) -> Result<Option<Response>, ()> {
    Ok(selected_script(name)?.map(|c| {
        let Some(script) = c.script(&c.version, name) else {
            return unavailable();
        };
        web_asset(
            "application/json",
            Json(json!({"version":c.version, "installer_sha256":sha(script)})),
        )
    }))
}
pub(super) async fn cloud_metadata() -> Response {
    match option_env!("AIC_RELEASE_VERSION").filter(|v| StableVersion::parse(v).is_ok()) {
        Some(version) => web_asset("application/json", Json(json!({"version":version}))),
        None => missing(),
    }
}
pub(super) async fn linux_metadata() -> Response {
    match metadata("linux.sh") {
        Ok(Some(r)) => r,
        Ok(None) => linux_release_metadata().await,
        Err(()) => unavailable(),
    }
}
pub(super) async fn windows_metadata() -> Response {
    match metadata("windows.ps1") {
        Ok(Some(r)) => r,
        Ok(None) => windows_release_metadata().await,
        Err(()) => unavailable(),
    }
}

pub(super) async fn envelope(uri: Uri) -> Response {
    if uri.query().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match active() {
        Ok(Some(c)) => web_asset("application/json", c.files["official-release.json"].clone()),
        Ok(None) => missing(),
        Err(()) => unavailable(),
    }
}
pub(super) async fn script(Path((version, name)): Path<(String, String)>, uri: Uri) -> Response {
    if uri.query().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(platform) = script_platform(&name) else {
        return missing();
    };
    // Explicit historical URLs never depend on an optional newer component
    // pointer. An invalid activation must not strand a previously approved
    // installer, nor does it authorize any new component bytes.
    if legacy_version(&version) {
        return match active() {
            Ok(Some(c)) => c
                .script(&version, &name)
                .map_or_else(missing, |b| web_asset(SCRIPT, b.clone())),
            Ok(None) => missing(),
            Err(()) => unavailable(),
        };
    }
    match selected(platform) {
        Ok(Some(c)) if c.version == version => {
            return c
                .script(&version, &name)
                .map_or_else(missing, |b| web_asset(SCRIPT, b.clone()));
        }
        Err(()) => return unavailable(),
        _ => {}
    }
    match versioned_channel(&version, platform) {
        Ok(Some(c)) => {
            return c
                .script(&version, &name)
                .map_or_else(missing, |b| web_asset(SCRIPT, b.clone()));
        }
        Err(()) => return missing(),
        _ => {}
    }
    match active() {
        Ok(Some(c)) => c
            .script(&version, &name)
            .map_or_else(missing, |b| web_asset(SCRIPT, b.clone())),
        Ok(None) => missing(),
        Err(()) => unavailable(),
    }
}
pub(super) async fn archive(Path((version, name)): Path<(String, String)>, uri: Uri) -> Response {
    if uri.query().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let platform = if name == format!("ai-commander-{version}-linux-x86_64-agent.tar.gz") {
        ReleasePlatform::Linux
    } else if name == format!("ai-commander-{version}-windows-x64-agent.zip") {
        ReleasePlatform::Windows
    } else {
        return missing();
    };
    let serve = |c: &Channel| {
        c.files
            .get(&format!("packages/{name}"))
            .map_or_else(missing, |b| {
                web_asset("application/octet-stream", b.clone())
            })
    };
    if legacy_version(&version) {
        return match active() {
            Ok(Some(c)) if c.version == version => serve(c),
            Ok(_) => missing(),
            Err(()) => unavailable(),
        };
    }
    match selected(platform) {
        Ok(Some(c)) if c.version == version => return serve(c),
        Err(()) => return unavailable(),
        _ => {}
    }
    match versioned_channel(&version, platform) {
        Ok(Some(c)) => return serve(&c),
        Err(()) => return missing(),
        _ => {}
    }
    match active() {
        Ok(Some(c)) if version == c.version => serve(c),
        Ok(_) => missing(),
        Err(()) => unavailable(),
    }
}

pub(super) fn localized_script(
    name: &'static str,
    locale: &'static str,
    old: &'static str,
) -> axum::routing::MethodRouter {
    get(move |uri: Uri| async move {
        if uri.query().is_some() {
            return StatusCode::BAD_REQUEST.into_response();
        }
        match selected_script(name) {
            Ok(Some(c)) => c
                .localized(name, locale)
                .map_or_else(|_| unavailable(), |b| web_asset(SCRIPT, b)),
            Ok(None) => web_asset(SCRIPT, old),
            Err(()) => unavailable(),
        }
    })
    .head(reject_install_head)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, process::Command};

    fn openssl(args: &[&str]) -> Vec<u8> {
        let result = Command::new("openssl").args(args).output().unwrap();
        assert!(result.status.success());
        result.stdout
    }
    fn signed(root: &FsPath, domain: &[u8], data: &[u8]) -> Vec<u8> {
        let msg = root.join("message");
        fs::write(&msg, [domain, data].concat()).unwrap();
        openssl(&[
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            root.join("key").to_str().unwrap(),
            "-in",
            msg.to_str().unwrap(),
        ])
    }
    fn pin(data: &[u8]) -> Value {
        json!({"size":data.len(),"sha256":sha(data)})
    }

    #[test]
    fn channel_validates_exact_bytes_and_rejects_foreign_key() {
        let root = std::env::temp_dir().join(format!("aic-channel-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let key = root.join("key");
        openssl(&[
            "genpkey",
            "-algorithm",
            "ED25519",
            "-out",
            key.to_str().unwrap(),
        ]);
        let der = openssl(&[
            "pkey",
            "-in",
            key.to_str().unwrap(),
            "-pubout",
            "-outform",
            "DER",
        ]);
        let public: [u8; 32] = der[der.len() - 32..].try_into().unwrap();
        let version = "v0.3.2";
        let package = b"synthetic archive";
        let published = 100;
        let expires = 200;
        let manifest = serde_json::to_vec(&json!({
            "manifest_version":1,"publisher_key_id":sha(&public),
            "version":version,"sequence":6291458,
            "published_at":published,"expires_at":expires,
            "artifacts":[
                {"platform":"linux","arch":"x86_64","archive":pin(package),"agent":pin(b"agent"),"tray":null,"boot_helper":null},
                {"platform":"windows","arch":"x86_64","archive":pin(package),"agent":pin(b"agent.exe"),"tray":pin(b"tray"),"boot_helper":pin(b"helper")}
            ]
        })).unwrap();
        let envelope = serde_json::to_vec(&json!({
            "payload":URL_SAFE_NO_PAD.encode(&manifest),
            "signature":URL_SAFE_NO_PAD.encode(signed(&root,b"AI-COMMANDER/official-release-manifest/v1\0",&manifest))
        })).unwrap();
        let names = [
            (
                archive_name(version, ReleasePlatform::Linux),
                package.as_slice(),
            ),
            (
                archive_name(version, ReleasePlatform::Windows),
                package.as_slice(),
            ),
            (
                format!("versions/{version}/linux.sh"),
                b"#!/bin/sh\ntrue\n".as_slice(),
            ),
            (
                format!("versions/{version}/windows.ps1"),
                b"& {\nWrite-Host Test\n}\n".as_slice(),
            ),
            (
                format!("versions/{version}/windows-repair.ps1"),
                b"& {\nWrite-Host Test\n} -RepairStartup\n".as_slice(),
            ),
            ("official-release.json".into(), envelope.as_slice()),
        ];
        let mut files = BTreeMap::new();
        for (name, data) in names {
            let path = root.join(&name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, data).unwrap();
            files.insert(name, pin(data));
        }
        let index =
            serde_json::to_vec(&json!({"format":1,"version":version,"files":files})).unwrap();
        fs::write(root.join("index.json"), &index).unwrap();
        fs::write(
            root.join("index.sig"),
            signed(&root, b"AI-COMMANDER/release-channel-index/v1\0", &index),
        )
        .unwrap();
        // Immutable content survives manifest expiry; live offer does not.
        let c = Channel::load(&root, &public, expires + 1, version).unwrap();
        assert_eq!(c.envelope(), envelope.as_slice());
        assert_eq!(
            c.localized("windows.ps1", "zh").unwrap().as_ref(),
            b"& {\nWrite-Host Test\n} -Locale zh\n"
        );
        assert!(
            verify_release(
                c.envelope(),
                &public,
                expires + 1,
                StableVersion::parse(BASE).unwrap(),
                0
            )
            .is_err()
        );
        assert!(
            Channel::load(
                &root,
                &web_update::PUBLISHER_PUBLIC_KEY,
                expires + 1,
                version
            )
            .is_err()
        );
        assert!(Channel::load(&root, &public, expires + 1, "v0.3.3").is_err());
        fs::write(
            root.join(archive_name(version, ReleasePlatform::Linux)),
            b"tampered",
        )
        .unwrap();
        assert!(Channel::load(&root, &public, expires + 1, version).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn independent_components_preserve_exact_platform_and_versions() {
        let root = std::env::temp_dir().join(format!("aic-component-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let key = root.join("key");
        openssl(&[
            "genpkey",
            "-algorithm",
            "ED25519",
            "-out",
            key.to_str().unwrap(),
        ]);
        let der = openssl(&[
            "pkey",
            "-in",
            key.to_str().unwrap(),
            "-pubout",
            "-outform",
            "DER",
        ]);
        let public: [u8; 32] = der[der.len() - 32..].try_into().unwrap();
        let make = |platform: ReleasePlatform, version: &str, sequence: u64| {
            let base = root.join(platform_name(platform));
            fs::create_dir_all(&base).unwrap();
            fs::copy(&key, base.join("key")).unwrap();
            let package = b"component test package";
            let artifact = match platform {
                ReleasePlatform::Linux => {
                    json!({"platform":"linux","arch":"x86_64","archive":pin(package),"agent":pin(b"agent"),"tray":null,"boot_helper":null})
                }
                ReleasePlatform::Windows => {
                    json!({"platform":"windows","arch":"x86_64","archive":pin(package),"agent":pin(b"agent.exe"),"tray":pin(b"tray"),"boot_helper":pin(b"helper")})
                }
            };
            let payload=serde_json::to_vec(&json!({"manifest_version":1,"publisher_key_id":sha(&public),"version":version,"sequence":sequence,"published_at":100,"expires_at":200,"artifacts":[artifact]})).unwrap();
            let envelope=serde_json::to_vec(&json!({"payload":URL_SAFE_NO_PAD.encode(&payload),"signature":URL_SAFE_NO_PAD.encode(signed(&base,b"AI-COMMANDER/official-release-manifest/v1\0",&payload))})).unwrap();
            let mut entries = BTreeMap::new();
            entries.insert(archive_name(version, platform), package.to_vec());
            entries.insert("official-release.json".to_owned(), envelope);
            for name in platform_scripts(platform) {
                let body = match *name {
                    "linux.sh" => b"#!/bin/sh\ntrue\n".as_slice(),
                    "windows.ps1" => b"& {\nWrite-Host Test\n}\n".as_slice(),
                    _ => b"& {\nWrite-Host Test\n} -RepairStartup\n".as_slice(),
                };
                entries.insert(format!("versions/{version}/{name}"), body.to_vec());
            }
            let mut files = BTreeMap::new();
            for (name, body) in entries {
                let path = base.join(&name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, &body).unwrap();
                files.insert(name, pin(&body));
            }
            let index =
                serde_json::to_vec(&json!({"format":1,"version":version,"files":files})).unwrap();
            fs::write(base.join("index.json"), &index).unwrap();
            fs::write(
                base.join("index.sig"),
                signed(&base, b"AI-COMMANDER/release-channel-index/v1\0", &index),
            )
            .unwrap();
            base
        };
        let linux = make(ReleasePlatform::Linux, "v0.3.10", 6291466);
        let windows = make(ReleasePlatform::Windows, "v0.3.11", 6291467);
        let l = Channel::load_for(
            &linux,
            &public,
            125,
            "v0.3.10",
            Some(ReleasePlatform::Linux),
        )
        .unwrap();
        let w = Channel::load_for(
            &windows,
            &public,
            125,
            "v0.3.11",
            Some(ReleasePlatform::Windows),
        )
        .unwrap();
        assert_eq!(l.version, "v0.3.10");
        assert_eq!(w.version, "v0.3.11");
        assert!(l.script("v0.3.10", "windows.ps1").is_none());
        assert!(w.script("v0.3.11", "linux.sh").is_none());
        assert!(
            Channel::load_for(
                &linux,
                &public,
                125,
                "v0.3.10",
                Some(ReleasePlatform::Windows)
            )
            .is_err()
        );
        assert!(Channel::load(&linux, &public, 125, "v0.3.10").is_err());
        assert!(
            Channel::load_for(
                &windows,
                &public,
                125,
                "v0.3.10",
                Some(ReleasePlatform::Windows)
            )
            .is_err()
        );
        assert!(
            Channel::load_for(
                &linux,
                &[0; 32],
                125,
                "v0.3.10",
                Some(ReleasePlatform::Linux)
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
}
