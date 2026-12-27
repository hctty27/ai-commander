# Windows x64 device installation and optional boot task

AI Commander uses a native Rust agent; the target does not require Node.js, npm,
Python or a Rust toolchain. These instructions are for the independent
AI Commander service, not the vendor's hosted Desktop Commander service.

## Hosted one-command setup

Run the following command in ordinary Windows PowerShell under the intended non-elevated current Windows account (including a filtered administrator-member account), not with Run as administrator:

```powershell
irm https://ai-commander.hcsi.cc/install/windows.ps1 | iex
```

### Windows v0.2.3

The installer verifies the exact Windows package, native agent, tray
executable and boot helper before use. Fresh installations request one
explicit local OS-user consent; the owner selects the authorized client in the
dashboard. The device runs with the ordinary current Windows account's
permissions, without elevation or a default dedicated file folder.

An existing compatible v0.2.2 OS-user installation upgrades only after
explicit approval and when its native runtime and tray are stopped. Its local
consent, device name, pairing and exact compatible startup registration are
retained. Older installations should use the separately verified intermediate
versioned installers; unknown installations are refused. Repeating v0.2.3
checks authenticated pairing status without downloading or changing a valid
pair. A confirmed cloud revocation prompts for explicit repair and new owner
approval. Network failures and ambiguous authorization errors never erase or
replace the stored credential. Canceling repair preserves the prior record.

For eligible ordinary local accounts the installer can configure boot startup
with a separate explicit local administrator confirmation and password prompt.
For non-elevated filtered administrator-member or other accounts not eligible
for that boot path, it uses the current user's sign-in startup task. The
agent runs without a console; the native tray provides local status and Exit
in an interactive session, with the same AI Commander icon as the executables
and website. The current user's AI Commander Start menu entry can reopen the
tray after Exit; it is not an additional auto-start task. Tray Exit stops the
current local session; it does not uninstall the device, revoke its pairing,
or remove the authorized sign-in startup. The native tray offers an explicit
Unpair or Re-pair action according to authenticated pairing status; opening
the tray twice focuses the existing status window rather than starting
another agent. Full v3 uninstall is not included
in this startup update. A failed startup-task transition is reported and
the existing startup entry is retained rather than falsely reporting online.
Real Windows 11 sign-in after reboot was verified for the prior v0.2.1
installation. This v0.2.3 update and Windows 10 have not been separately
verified on a real rebooted user device; actual unattended boot without login
is not certified. Hosted native no-console, resource and task demand-start
tests do not establish those claims.

If the same version is installed but startup needs repair, use the explicit
repair option after stopping the current agent:

```powershell
irm https://ai-commander.hcsi.cc/install/windows-repair.ps1 | iex
```

The versioned v0.2.3 repair route is also available at
`https://ai-commander.hcsi.cc/install/v0.2.3/windows-repair.ps1`. The repair operation asks for local approval and does not silently change an
existing boot task into a sign-in task or widen a device grant.

## Legacy restricted installations (v1/v2 local receipts)

The following manual directory and command policy instructions describe
legacy restricted installations, not the default v0.2.3 OS-user installer.
Existing restricted grants are not automatically migrated.

### Install as the dedicated ordinary account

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

### Optional boot task without an interactive Windows login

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

### Stop, revoke and uninstall

Stop foreground or scheduled operation before upgrade or removal. Disconnection
retains authorization; Dashboard Revoke or explicit stopped
`agent.exe remote --logout` ends it. Uninstall is not revocation. If a boot task
was registered, stop and remove the reviewed task first. The installer is not
a scheduler manager. Follow `agent.exe --help` for the exact stopped-device
upgrade/uninstall commands; use an independently verified separate artifact
for uninstall.
