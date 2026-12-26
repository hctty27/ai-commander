# AI Commander v0.1.0 — Stage 53 personal preview (x86_64)

这是第53阶段个人试用客户端，不是正式版。请先校验 SHA-256，再使用普通用户安装到独立目录、连接自建的 AI Commander；默认只读，不会自动更改服务器或旧设备。

Exact source: d9287e3b5cb2070178bd807a6ca1d292de24ad5d. Not a stable release or a replacement for the vendor-hosted Desktop Commander service. These packages contain only the device-side executable, a checksum, this guide, and the MIT license; no service credentials or deployment settings. The packages are not independently code-signed.

Use a normal, dedicated local user (not root/Administrator). Verify the checksum against the package's SHA256SUMS and the independently supplied digest before executing. Do not put the private install/state directory within the authorized file root. Use a new, narrow test root. There is no automatic install, service start, pairing, upgrade, or deployment. An approved remote HTTPS relay needs explicit local opt-in. Only connect to your independently hosted AI Commander HTTPS origin (not the official Desktop Commander vendor relay). Replace the example hostname with your actual canonical HTTPS URL (no path, query, userinfo, fragment). Do not expose credentials.

Linux x86_64:
~~~sh
sha256sum -c SHA256SUMS
chmod u+x ./agent
mkdir -p "$HOME/.local/share" "$HOME/aic-allowed"
prefix="$HOME/.local/share/ai-commander-preview"
digest="$(awk '{print $1}' SHA256SUMS)"
./agent install --prefix "$prefix" --sha256 "$digest" --relay https://example.invalid --allow-remote-https --root "$HOME/aic-allowed" --name linux-preview
"$prefix/agent" remote
~~~

Windows x64 (ordinary PowerShell, not elevated):
~~~powershell
$expected = ((Get-Content .\SHA256SUMS -Raw).Trim() -split '\s+')[0]
$actual = (Get-FileHash -Algorithm SHA256 .\agent.exe).Hash.ToLowerInvariant()
if ($actual -cne $expected) { throw 'SHA-256 mismatch' }
$prefix = Join-Path $env:LOCALAPPDATA 'ai-commander-preview'
$root = Join-Path $env:USERPROFILE 'aic-allowed'
New-Item -ItemType Directory -Force -Path $root | Out-Null
.\agent.exe install --prefix $prefix --sha256 $expected --relay https://example.invalid --allow-remote-https --root $root --name windows-preview
if ($LASTEXITCODE -ne 0) { throw 'install failed' }
& (Join-Path $prefix 'agent.exe') remote --prefix $prefix
~~~

Verify the displayed pairing code and device name in your authenticated AI Commander management dashboard. Test a benign read-only file first. Default policy is read-only, no locally approved shell commands. Local permissions and approval checks remain in force. Ctrl+C stops foreground operation. Do not overwrite or upgrade an existing installed device until you decide to do so explicitly.

Known limits: open-source tool surface is broadly implemented, but complex PDF/Office rendering, Windows PowerShell interactive behavior, cross-volume/transient file movement, and Windows document worker isolation are incomplete. Windows background task XML is not proof of real service activation; foreground is preferred. Linux distribution container tests demonstrate userspace only, not independent kernel/SELinux/systemd validation. No claim of 100% parity or universal performance improvement.
