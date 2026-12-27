# Windows x64 device installation and optional boot task

AI Commander uses a native Rust agent; the target does not require Node.js, npm,
Python or a Rust toolchain. These instructions are for the independent
AI Commander service, not the vendor's hosted Desktop Commander service.

## Hosted one-command setup

Run the following command in ordinary Windows PowerShell as an existing local standard account, not as administrator:

```powershell
irm https://ai-commander.hcsi.cc/install/windows.ps1 | iex
```

The v0.1.0 current installer verifies its exact published archive, executable and boot-helper checksums. Select existing authorized directories, per-directory file permissions and any exact shell commands; review the choices locally. The default normal setup requests explicit consent for persistent startup. After first pairing, it stops its own initial console process before preparing the verified password-based BootTrigger task. Registering requires a separate local administrator/UAC confirmation and the ordinary account's password entered in the local prompt. It does not grant additional rights, use SYSTEM, or transmit the password. Real unattended Windows reboot remains unverified; task registration and demand start are distinct from a machine reboot. An explicit foreground-only installation remains available. Repeating an existing installation never silently widens local grants or installs a new task.

## Install as the dedicated ordinary account

Obtain the intended verified Windows x64 `agent.exe` and independently
published release SHA-256 value. Check the exact intended commit and artifact
before execution. Use an existing dedicated local standard account; never run
the device itself as an administrator. Choose a fixed local NTFS installation
prefix and an authorized filesystem root which do not overlap.

In ordinary Windows PowerShell, from the verified package directory:

```powershell
$expected = '<independently verified 64-character release SHA-256>'
if ((Get-FileHash -LiteralPath .\agent.exe -Algorithm SHA256).Hash -ine $expected) {
    throw 'Release checksum mismatch'
}
$prefix = Join-Path $env:LOCALAPPDATA 'ai-commander'
$allowed = Join-Path $env:USERPROFILE 'aic-allowed'
New-Item -ItemType Directory -Path $allowed -Force | Out-Null

.\agent.exe install --prefix $prefix --sha256 $expected `
    --relay 'https://ai-commander.hcsi.cc' --root $allowed --name 'windows-device' `
    --allow-remote-https
```

Replace the example relay with your exact intended canonical HTTPS origin.
The initial installation does not start the agent, create a scheduled task or
pair automatically. Remote access is read-only by default; only choose the
explicit local write/command policy flags if you intend those permissions.
ChatGPT confirmation does not widen device-local policy.

Run the verified installed binary in the foreground:

```powershell
$installed = Join-Path $prefix 'agent.exe'
& $installed remote
```

Verify the device name and pairing code in your authenticated AI Commander
dashboard before authorizing. Wait for `Device ready`. Ctrl+C stops the agent
while preserving its credential. Reconnect uses the saved credential and
never silently changes the selected origin or local policy.

## Optional boot task without an interactive Windows login

Foreground operation does not require the scheduler. If persistent boot
operation is intentionally desired, first pair successfully under the dedicated
ordinary account, stop it, and confirm the process is no longer running.
Generate the paired, resume-only boot task definition under that same account:

```powershell
$definition = Join-Path $env:USERPROFILE 'ai-commander-boot.xml'
& $installed service --boot | Out-File -LiteralPath $definition -Encoding utf8 -NoClobber
if ($LASTEXITCODE -ne 0) { throw 'Boot definition refused' }
Get-Content -LiteralPath $definition
```

The printed definition does not register or start a task. Review the exact
standard-account SID, executable, working directory and boot trigger. It uses
a password-based least-privilege task and `remote --resume-only`: a missing,
invalid or wrong-origin credential must fail rather than re-pair. It never
runs the agent as SYSTEM or an administrator.

Only a local administrator who explicitly chooses persistent boot operation
should use the verified package's `windows-boot-task.ps1` helper. The dedicated
standard account must be enabled, have an established password and the
locally approved **Log on as a batch job** right, with no effective policy
denying it. Coordinate any account policy changes with the administrator; do
not weaken existing host policy or use a privileged device account.

In a local elevated **Windows PowerShell** terminal, invoke the verified helper
with the reviewed XML's absolute path and independently verified release SHA-256:

```powershell
.\windows-boot-task.ps1 -Definition 'C:\Users\<device-user>\ai-commander-boot.xml' `
    -Sha256 '<independently verified 64-character release SHA-256>' -Action Install
```

Review the displayed exact account, executable and task name. Type `YES` only
if they are correct. Enter the dedicated account's password only in the
helper's local secure prompt; do not put it in an argument, file or chat.
The helper validates the ordinary account, fixed NTFS path and installed
image checksum, refuses an existing task instead of overwriting it, and
registers the reviewed task with restricted access. Registration does not
start it. The local Windows Task Scheduler manages the account credential.

Use Task Scheduler to inspect the registered definition and optionally start
the exact task on demand; confirm the device appears online and try an allowed
operation. A successful demand-start test does not certify a system reboot.
Actual boot after restarting Windows is not yet verified. Do not assume
all Windows configurations support this mode; foreground remains available.

If you no longer want persistent startup, stop the exact task in Task Scheduler,
then invoke the same verified helper using `-Action Remove`, the reviewed XML
and matching release checksum. It refuses an unrelated or changed task and
does not delete local state, credentials or authorized files. Review the
account's batch-logon right separately with the administrator. Do not run
interactive and boot modes concurrently.

## Stop, revoke and uninstall

Stop foreground or scheduled operation before upgrade or removal. Disconnection
retains authorization; Dashboard Revoke or explicit stopped
`agent.exe remote --logout` ends it. Uninstall is not revocation. If a boot task
was registered, stop and remove the reviewed task first. The installer is not
a scheduler manager. Follow `agent.exe --help` for the exact stopped-device
upgrade/uninstall commands; use an independently verified separate artifact
for uninstall.
