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

## v0.3.0 candidate (not yet published or activated)

The following behavior is implemented and has passed isolated native Windows
tests, including an actual ordinary Windows account, the real previously
published v0.2.3 agent/tray archive, and a synthetic exact new package.
It is **not** a release announcement. The current public v0.2.3 commands above
remain unchanged until a separately verified v0.3.0 release and hosted
activation.

### Local MCP without Cloud

The standalone Agent workspace includes the native local stdio MCP entrypoint.
After obtaining and verifying the intended Windows x64 Agent package, configure
a local MCP-capable client to start the verified executable:

```powershell
& 'C:\path\to\verified\agent.exe' mcp --confirm-local-os-user-access --cwd 'C:\path\to\working-directory'
```

This is a subprocess command for a local stdio MCP client, not a cloud
pairing command. It requires an explicit ordinary current-Windows-account
consent flag, does not need a Cloud account or pair code, and reserves stdout
for MCP JSON-RPC. The working directory is a starting location, not a
directory-only permission ceiling. Actual Windows ACLs and protected local
installation/control paths remain enforced; the process does not elevate
itself. The verified native tool subset includes 18 file, owned terminal and
search operations. It does not claim all original tools or direct integration
with every MCP client. Use an actual compatible local MCP host. EOF cleans the
owned local session; queued cancellation prevents native dispatch.

### Hosted setup and language (after v0.3.0 activation)

The website will offer fixed Chinese and English setup addresses. The
neutral one-command address remains available:

```powershell
irm https://ai-commander.hcsi.cc/install/zh/windows.ps1 | iex
irm https://ai-commander.hcsi.cc/install/en/windows.ps1 | iex
```

Choose one command; these locale aliases are intended for the future
activated release, not guaranteed available under current v0.2.3. Each uses
the same verified package, current ordinary Windows account and authorization
boundary. The local setup explains the operation and asks **once** for
`y` or `Y` to continue; `n`, empty input or EOF cancels without stopping,
installing or altering startup. Browser owner approval remains necessary
for new pairing, and genuine eligible boot tasks may require their normal,
separate Windows administrator authentication and account credentials.

The chosen `zh` or `en` preference is saved separately in
`tray-locale.txt` inside the owner-private installation after the confirmed installation and pairing validation, before startup. It
does not modify Windows language, device permissions,
or the pairing credential. Existing valid local consent and pairing are
retained on update; if an authenticated status confirms revocation, one
explicitly disclosed confirmation can also authorize an actual new owner
pairing. Unknown/network errors do not delete or replace credentials.
A same-version valid no-op never silently overwrites preferences. Without
a verified saved preference, the tray follows the current Windows UI culture
(Chinese or English).

### Tray updates and safe stop

The candidate native tray adds a localized **Check for updates** menu item,
using the existing single modeless status window. The local check displays
the independently stamped installed version and the currently published
stable Windows version from the fixed official HTTPS release channel. It
does not send a device bearer token, follow metadata-provided links, or
silently reinstall or downgrade. Unsupported custom release origins, unknown
versions, malformed metadata and network errors do not trigger an upgrade.

When a newer approved release becomes available, **Update now** opens a
visible ordinary Windows PowerShell installer. The exact immutable script
bytes are checked against the published SHA-256 before invocation. The
installer asks for the one local confirmation; only after approval and
verified package staging can the exact current owner-bound tray request a
graceful native stop. Canceling leaves the running session and pairing alone.
No task/process force-kill, elevation, new user identity or remote web-triggered
update is added. If a pairing operation is already in progress, the graceful
request may be refused; use the existing visible Exit and retry when safe.

The old v0.2.3 tray has no verified owner-bound stop endpoint. If it is running, its first
upgrade requires **Exit** once from the current tray (or Ctrl+C from an
explicit foreground agent), then rerun the approved installer. Subsequent
compatible v0.3+ trays can request graceful stopping automatically after
local approval; failure or timeout is reported instead of force termination.
Startup definition, device name, local consent and pairing are preserved.

Actual candidate tests verified the native named stop event and cleanup of
an owned process, typed locale preference and pairing preservation, exact
local consent/cancellation, native single-window update presentation, and the
previous public v0.2.3-to-candidate update/repair path. The hosted synthetic
account has no interactive Explorer notification session; it cannot certify
a real sign-in startup after reboot. Actual prior v0.2.1 sign-in reboot was
verified on Windows 11. Windows 10 x64 and genuine unattended boot before
sign-in have not been separately verified on a real device. A standard
eligible-account boot task and a filtered-administrator sign-in tray remain
distinct startup paths.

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
