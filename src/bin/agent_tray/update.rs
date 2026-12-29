//! User-initiated Windows update discovery. The locally confirmed relay
//! is not a software signing authority: only the fixed official release
//! origin is accepted. No device credential or arbitrary URL is used.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::PathBuf,
    ptr::null,
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
    time::Duration,
};

const ORIGIN: &str = ai_commander_protocol::official_update::OFFICIAL_ORIGIN;
const MAX_METADATA: usize = 512;
const MAX_INSTALLER: usize = 256 * 1024;
const CREATE_NEW_CONSOLE: u32 = 0x10;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublishedRelease {
    pub(crate) version: String,
    pub(crate) installer_sha256: String,
}

fn stable_version(value: &str) -> Result<[u64; 3]> {
    let raw = value
        .strip_prefix('v')
        .context("missing stable version prefix")?;
    ensure!(raw.len() <= 62, "stable version too long");
    let parts: Vec<_> = raw.split('.').collect();
    ensure!(parts.len() == 3, "expected stable SemVer");
    let mut result = [0; 3];
    for (i, part) in parts.into_iter().enumerate() {
        ensure!(
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0')),
            "invalid stable SemVer component"
        );
        result[i] = part.parse::<u64>()?;
    }
    Ok(result)
}

fn current_version() -> Option<String> {
    let value = option_env!("AIC_RELEASE_VERSION")?;
    stable_version(value).ok()?;
    Some(value.to_owned())
}

fn parse_release(bytes: &[u8]) -> Result<PublishedRelease> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_METADATA,
        "invalid metadata size"
    );
    let release: PublishedRelease = serde_json::from_slice(bytes)?;
    stable_version(&release.version)?;
    ensure!(
        release.installer_sha256.len() == 64
            && release
                .installer_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid installer pin"
    );
    Ok(release)
}

fn trusted_release_channel(relay: &str, consent: bool) -> bool {
    consent && relay == ORIGIN
}

fn metadata_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()?)
}

async fn fetch_at(client: &reqwest::Client, url: &str) -> Result<PublishedRelease> {
    let mut response = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "release metadata unavailable"
    );
    ensure!(
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v
                .split(';')
                .next()
                .is_some_and(|x| x.trim() == "application/json")),
        "unexpected metadata content type"
    );
    ensure!(
        response
            .headers()
            .get_all(reqwest::header::CACHE_CONTROL)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|v| v.trim().eq_ignore_ascii_case("no-store")),
        "release metadata is not fresh"
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|n| n <= MAX_METADATA as u64),
        "metadata too large"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            body.len().saturating_add(chunk.len()) <= MAX_METADATA,
            "metadata too large"
        );
        body.extend_from_slice(&chunk);
    }
    parse_release(&body)
}

fn fetch_release() -> Result<PublishedRelease> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let client = metadata_client()?;
            fetch_at(&client, &format!("{ORIGIN}/install/windows-release.json")).await
        })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum View {
    Idle,
    Unavailable,
    Checking(String),
    Latest(String),
    Available {
        current: String,
        release: PublishedRelease,
    },
    Older {
        current: String,
        latest: String,
    },
    Failed(String),
    Installer(String),
    InstallerClosed(String),
}
fn compare_release(current: String, release: PublishedRelease) -> Result<View> {
    Ok(
        match stable_version(&current)?.cmp(&stable_version(&release.version)?) {
            std::cmp::Ordering::Equal => View::Latest(current),
            std::cmp::Ordering::Less => View::Available { current, release },
            std::cmp::Ordering::Greater => View::Older {
                current,
                latest: release.version,
            },
        },
    )
}

// The small fixed command fetches the exact versioned script in a visible
// ordinary PowerShell process. Verify bounded raw bytes and strict UTF-8
// before executing the approved script. The installer itself performs
// the single explicit UPGRADE/RECOVER/REPAIR local confirmation.
// No temporary script, inherited bearer, execution-policy bypass, elevation,
// browser handoff, redirects or arbitrary metadata-provided address.
fn installer_command(release: &PublishedRelease, locale: &str) -> Result<String> {
    ensure!(
        matches!(locale, "zh" | "en"),
        "invalid local installer language"
    );
    stable_version(&release.version)?;
    ensure!(
        release.installer_sha256.len() == 64
            && release
                .installer_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid installer pin"
    );
    let command = r#"
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Net.Http
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$handler=[Net.Http.HttpClientHandler]::new()
$handler.AllowAutoRedirect=$false
$handler.UseCookies=$false
$handler.UseDefaultCredentials=$false
$handler.UseProxy=$false
$client=[Net.Http.HttpClient]::new($handler)
$client.Timeout=[TimeSpan]::FromSeconds(15)
$cancel=[Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(30))
$resp=$null;$stream=$null;$buf=[IO.MemoryStream]::new()
try{
 $client.DefaultRequestHeaders.AcceptEncoding.ParseAdd('identity')
 $resp=$client.GetAsync('__ORIGIN__/install/__VERSION__/windows.ps1',[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$cancel.Token).GetAwaiter().GetResult()
 if([int]$resp.StatusCode -ne 200){throw 'Exact immutable installer unavailable.'}
 if($resp.Content.Headers.ContentType.MediaType -cne 'text/plain'){throw 'Unexpected installer content type.'}
 if($resp.Content.Headers.ContentLength -gt __MAX__){throw 'Installer exceeds size limit.'}
 $stream=$resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
 $block=New-Object byte[] 8192
 while(($n=$stream.ReadAsync($block,0,$block.Length,$cancel.Token).GetAwaiter().GetResult()) -gt 0){
   if($buf.Length+$n -gt __MAX__){throw 'Installer exceeds size limit.'}
   $buf.Write($block,0,$n)
 }
 $bytes=$buf.ToArray();$sha=[Security.Cryptography.SHA256]::Create()
 try{$digest=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
 if($digest -cne '__SHA__'){throw 'Installer SHA-256 does not match the published version.'}
 $source=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)
 # The neutral immutable wrapper was verified exactly. Apply only the
 # explicitly selected local locale to its known wrapper boundary.
 if(!$source.StartsWith(('& {'+[char]10),[StringComparison]::Ordinal) -or !$source.EndsWith(([string][char]10+'}'+[char]10),[StringComparison]::Ordinal)){throw 'Unexpected verified installer wrapper framing.'}
 $source=$source.Substring(0,$source.Length-1)+' -Locale __LOCALE__'+[char]10
}finally{
 if($stream){$stream.Dispose()};if($resp){$resp.Dispose()}
 $buf.Dispose();$cancel.Dispose();$client.Dispose();$handler.Dispose()
}
Write-Host '__CONFIRM__'
& ([ScriptBlock]::Create($source))
"#.replace("__ORIGIN__", ORIGIN)
      .replace("__VERSION__", &release.version)
      .replace("__MAX__", &MAX_INSTALLER.to_string())
      .replace("__SHA__", &release.installer_sha256)
      .replace("__LOCALE__",locale)
      .replace("__CONFIRM__",&if locale=="zh" {
          format!("已验证 AI Commander {} 正式安装脚本。请在下方确认升级；取消不会退出托盘或改变配对。",release.version)
      } else {
          format!("Verified exact immutable AI Commander {} installer. Confirm the upgrade below; cancellation leaves your running tray and pairing unchanged.",release.version)
      });
    let utf16: Vec<u8> = command.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = STANDARD.encode(utf16);
    ensure!(encoded.len() < 16000, "fixed installer command too large");
    Ok(encoded)
}

fn launch_installer(release: &PublishedRelease, locale: &str) -> Result<OwnedHandle> {
    crate::agent_platform::require_unprivileged(
        "Windows updater requires the current ordinary token",
    )?;
    let mut path = [0u16; 32768];
    let n = unsafe {
        windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(
            path.as_mut_ptr(),
            path.len() as u32,
        )
    } as usize;
    ensure!(
        n > 0 && n < path.len(),
        "trusted Windows system directory unavailable"
    );
    let system = PathBuf::from(std::ffi::OsString::from_wide(&path[..n]));
    let exe = system.join("WindowsPowerShell/v1.0/powershell.exe");
    ensure!(
        exe.is_file(),
        "trusted system Windows PowerShell unavailable"
    );
    let encoded = installer_command(release, locale)?;
    let text = exe
        .to_str()
        .context("trusted system PowerShell path encoding")?;
    ensure!(
        !text.contains('"') && !text.contains('\0'),
        "invalid trusted system path"
    );
    let mut command: Vec<u16> =
        format!("\"{text}\" -NoLogo -NoProfile -NoExit -EncodedCommand {encoded}")
            .encode_utf16()
            .chain(Some(0))
            .collect();
    let application: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let workdir: Vec<u16> = system.as_os_str().encode_wide().chain(Some(0)).collect();
    ensure!(
        command.len() < 32767,
        "fixed visible installer command exceeds Windows limit"
    );
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW,
    };
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // No STARTF_USESTDHANDLES: the actual new visible console owns its
    // standard handles, so Read-Host receives normal local keyboard input.
    ensure!(
        unsafe {
            CreateProcessW(
                application.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_NEW_CONSOLE,
                null(),
                workdir.as_ptr(),
                &startup,
                &mut process,
            )
        } != 0
            && !process.hProcess.is_null()
            && !process.hThread.is_null(),
        "Could not launch visible installer."
    );
    let _thread = unsafe { OwnedHandle::from_raw_handle(process.hThread) };
    Ok(unsafe { OwnedHandle::from_raw_handle(process.hProcess) })
}

pub(crate) struct PanelUpdate {
    pub(crate) visible: bool,
    pub(crate) view: View,
    pending: Option<Receiver<Result<PublishedRelease>>>,
    installer: Option<OwnedHandle>,
}
impl Default for PanelUpdate {
    fn default() -> Self {
        Self {
            visible: false,
            view: View::Idle,
            pending: None,
            installer: None,
        }
    }
}
impl PanelUpdate {
    pub(crate) fn installer_open(&self) -> bool {
        self.installer.is_some()
    }
    pub(crate) fn begin(&mut self, relay: &str, consent: bool) {
        self.visible = true;
        if self.pending.is_some() || self.installer.is_some() {
            return;
        }
        let Some(current) = current_version() else {
            self.view = View::Unavailable;
            return;
        };
        if !trusted_release_channel(relay, consent) {
            self.view = View::Unavailable;
            return;
        }
        self.view = View::Checking(current);
        let (send, recv) = mpsc::channel();
        self.pending = Some(recv);
        thread::spawn(move || {
            let _ = send.send(fetch_release());
        });
    }
    pub(crate) fn poll(&mut self) -> bool {
        if let Some(receiver) = &self.pending {
            let result = receiver.try_recv();
            if !matches!(result, Err(TryRecvError::Empty)) {
                self.pending = None;
                let current = match &self.view {
                    View::Checking(v) => v.clone(),
                    _ => return false,
                };
                self.view = result
                    .ok()
                    .and_then(Result::ok)
                    .and_then(|r| compare_release(current.clone(), r).ok())
                    .unwrap_or(View::Failed(current));
                return true;
            }
        }
        if let Some(installer) = &self.installer {
            // Keep the exact handle on uncertainty; do not launch duplicates.
            if unsafe {
                windows_sys::Win32::System::Threading::WaitForSingleObject(
                    installer.as_raw_handle(),
                    0,
                )
            } == 0
            {
                self.installer = None;
                if let View::Installer(v) = &self.view {
                    self.view = View::InstallerClosed(v.clone());
                }
                return true;
            }
        }
        false
    }
    pub(crate) fn activate(&mut self, locale: &str) {
        if !self.visible || self.pending.is_some() || self.installer.is_some() {
            return;
        }
        let View::Available { current, release } = &self.view else {
            return;
        };
        let current = current.clone();
        // Recompare immediately; never turn an old/cached version into an update.
        if !matches!(
            compare_release(current.clone(), release.clone()),
            Ok(View::Available { .. })
        ) {
            self.view = View::Failed(current);
            return;
        }
        match launch_installer(release, locale) {
            Ok(child) => {
                self.installer = Some(child);
                self.view = View::Installer(current);
            }
            Err(_) => self.view = View::Failed(current),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn release(version: &str) -> PublishedRelease {
        PublishedRelease {
            version: version.to_owned(),
            installer_sha256: "a".repeat(64),
        }
    }
    #[test]
    fn strict_published_stable_release_no_downgrade_or_arbitrary_origin() {
        let raw = serde_json::json!({"version":"v0.3.1","installer_sha256":"a".repeat(64)});
        assert_eq!(
            parse_release(&serde_json::to_vec(&raw).unwrap()).unwrap(),
            release("v0.3.1")
        );
        for bad in [
            "0.3.1",
            "v00.3.1",
            "v0.3.1-beta",
            "v0.3.1+meta",
            "v0.3.1/other",
            "v0.3.18446744073709551616",
        ] {
            assert!(stable_version(bad).is_err());
        }
        for bad in [
            serde_json::json!({"version":"v0.3.1","installer_sha256":"A".repeat(64)}),
            serde_json::json!({"version":"v0.3.1","installer_sha256":"a".repeat(64),"url":"https://evil.invalid"}),
            serde_json::json!({"version":"v0.3.1"}),
        ] {
            assert!(parse_release(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
        assert!(parse_release(&vec![b'x'; MAX_METADATA + 1]).is_err());
        assert!(matches!(
            compare_release("v0.3.0".into(), release("v0.3.1")).unwrap(),
            View::Available { .. }
        ));
        assert_eq!(
            compare_release("v0.3.0".into(), release("v0.3.0")).unwrap(),
            View::Latest("v0.3.0".into())
        );
        assert!(matches!(
            compare_release("v0.3.10".into(), release("v0.3.2")).unwrap(),
            View::Older { .. }
        ));
        assert!(trusted_release_channel(ORIGIN, true));
        for other in [
            "http://ai-commander.hcsi.cc",
            "https://ai-commander.hcsi.cc/",
            "https://selfhost.invalid",
            "https://ai-commander.hcsi.cc.evil.invalid",
        ] {
            assert!(!trusted_release_channel(other, true));
        }
        assert!(!trusted_release_channel(ORIGIN, false));
        let command = installer_command(&release("v0.3.1"), "zh").unwrap();
        let binary = STANDARD.decode(command).unwrap();
        let units = binary
            .chunks_exact(2)
            .map(|x| u16::from_le_bytes([x[0], x[1]]))
            .collect::<Vec<_>>();
        let script = String::from_utf16(&units).unwrap();
        assert!(script.contains(&format!("{ORIGIN}/install/v0.3.1/windows.ps1")));
        assert!(
            script.contains("AllowAutoRedirect=$false")
                && script.contains("UseDefaultCredentials=$false")
        );
        assert!(script.contains(&"a".repeat(64)) && script.contains("SHA-256 does not match"));
        assert!(!script.contains("ExecutionPolicy") && !script.contains("RunAs"));
        assert!(installer_command(&release("v0.3.1';evil"), "en").is_err());
        assert!(installer_command(&release("v0.3.1"), "zh;evil").is_err());
        assert!(script.contains(" -Locale zh") && script.contains("已验证"));
    }

    #[test]
    fn actual_metadata_http_fixture_bounds_no_redirect_and_no_credentials() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        fn one(response: Vec<u8>) -> Result<PublishedRelease> {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let worker = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    assert_eq!(socket.read(&mut b).unwrap(), 1);
                    request.push(b[0]);
                    assert!(request.len() < 8192);
                }
                let req = String::from_utf8(request).unwrap().to_ascii_lowercase();
                assert!(req.starts_with("get /install/windows-release.json http/1."));
                assert!(!req.contains("\r\nauthorization:") && !req.contains("\r\ncookie:"));
                socket.write_all(&response).unwrap();
            });
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(async {
                    fetch_at(
                        &metadata_client()?,
                        &format!("http://{addr}/install/windows-release.json"),
                    )
                    .await
                });
            worker.join().unwrap();
            result
        }
        let body = serde_json::to_vec(
            &serde_json::json!({"version":"v0.3.1","installer_sha256":"a".repeat(64)}),
        )
        .unwrap();
        let good=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
        assert_eq!(one([good, body].concat()).unwrap(), release("v0.3.1"));
        assert!(one(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()).is_err());
        assert!(one(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: 513\r\nConnection: close\r\n\r\n".to_vec()).is_err());
        assert!(one(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()).is_err());
    }
}
