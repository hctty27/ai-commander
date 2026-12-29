# Owner-managed device sharing

A release supporting owner-managed sharing keeps personal access unchanged.
The normal one-click installation or explicitly confirmed local upgrade shows
this permission in its existing single consent prompt. It does not grant any
recipient access by itself. After authenticating the exact existing device
pairing, the native agent may store a separate private owner-managed permission.

The paired device owner can then use the cloud website to explicitly grant
selected members or workspaces access. Each grant has a maximum duration of
90 days and needs explicit owner authorization to renew. The device's original
personal pairing remains intact; different recipients/workspaces may be granted
independently. Shared access is bounded by the actual OS account, the device's
locally accepted sharing capability and the exact recipient grant. Terminal
access includes the account's read/write capabilities; in Linux-root mode that
means machine-wide authority. It is not an OS sandbox or a substitute for the
client's own action approvals.

A pre-existing personal-only receipt, an old client/server, a failed sharing
verification, or an unattended signed web update cannot silently establish this
new permission. If the relay does not support or cannot authenticate sharing,
existing pairing and permissions remain unchanged. A valid pairing is not
removed merely because sharing is unavailable.

## Revoke locally

Cloud owners can revoke grants individually in their authenticated dashboard.
To disable the standing local owner-managed sharing permission entirely, stop
the installed agent using its normal local service or tray controls first, then
run the following as the **same account that installed and paired the device**.
The native command refuses a concurrent active runtime or mismatched account.
No network connection is required for local revocation.

Linux:

```sh
prefix="$HOME/.local/share/ai-commander"
"$prefix/agent" remote --disable-owner-sharing --prefix "$prefix"
```

Windows (ordinary PowerShell, not elevated):

```powershell
$prefix = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ai-commander'
& (Join-Path $prefix 'agent.exe') remote --disable-owner-sharing --prefix $prefix
```

After the command confirms revocation, resume the device through its usual
local controls. Personal access uses the unchanged pairing; the next connection
cannot advertise the revoked standing permission. A later explicitly confirmed
local installation/upgrade may establish sharing again. Automatic updates do not
change this local decision.
