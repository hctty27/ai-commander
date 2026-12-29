# Linux x86_64 device installation

The independent Rust agent requires no Node.js, npm, Python, or Rust toolchain on the target. Static musl compatibility is tested separately with a real signed CentOS 7 3.10 kernel. AI Commander supports independently hosted named HTTPS relays with Google OIDC owner login and scoped OAuth; literal loopback with a test owner token remains a separate fixture mode. The agent accepts a canonical named HTTPS relay only when the installer explicitly elects it locally. This does not imply compatibility with the official Desktop Commander hosted service or certify every target host.

## Hosted one-command installation and boot service (v0.3.0)

From the authenticated owner dashboard, copy the Linux setup command and run it
under the current account you intend the device to use:

```sh
curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh
```

When the hosting service activates the separately verified v0.3.0 installer,
the same short command selects that exact release. The dashboard can choose
Chinese or English setup text; the fixed language-specific installation URLs
are `https://ai-commander.hcsi.cc/install/zh/linux.sh` and
`https://ai-commander.hcsi.cc/install/en/linux.sh`. The neutral URL remains
available. The installer verifies the exact published Linux package and native
executable checksums, and asks for a single local `y` confirmation; `n`, an
empty reply or EOF cancels. Browser pairing approval is still required. On a normal non-root account, it requests explicit
ordinary OS-account
consent. A root installation is a distinct, explicitly disclosed Linux-root
profile: the installer does not elevate an ordinary account, and root setup
requires the current real and effective UID/GID to be 0. The owner must
explicitly approve that root scope and select the authenticated client.

A root-authorized device can access files and execute supported operations as
root, including machine-wide data that root can access. This is **actual OS
authority, not a sandbox**. The application's existing protected control paths
and command-policy checks remain, but they do not contain a root shell. Install
only if you intend to trust the selected client with this authority.
The existing isolated PDF worker that refuses root is not enabled by this
update.

After local installation and the owner's pairing approval, the setup verifies
the actual native connection then starts the configured same-account systemd
service. Ordinary-account services stay non-root. Root-profile services use
the explicitly consented root identity; they never elevate an existing ordinary
grant or fall back to another grant. Setup reports failure instead of claiming
the device is online.

Fresh ordinary and root setups are distinct from migration. The verified v0.2.2 and v0.2.3
installations can be upgraded explicitly under the same account; the approved
installer stops only its exact recognized service gracefully and preserves the
local consent, working directory and paired credential. Older Linux versions
or unknown installations are refused rather than silently migrated. Repeat
execution checks the authenticated pairing status without changing a valid
pair. If the owner previously revoked the pairing, the installer offers an
explicit repair and new owner-approved pairing; a network error or ambiguous
response does not remove old credentials. Canceling repair preserves the old
record. After a verified successful pair, the same approved service can resume.

The Linux root native proof uses an actual isolated root UID/GID 0 and signed
owner/selected client, actual synthetic file and terminal operations, and owner
revocation. Static CentOS 7 kernel compatibility is separately tested; actual
CentOS 7 systemd boot and this version's full machine reboot remain unverified.
A container fixture that simulates a service manager is not an actual boot test.

## Standalone local MCP (no Cloud login or pairing)

Verify the archive and independent expected checksum before running the
extracted Agent. Configure a local MCP client to start it over stdin/stdout:

```sh
./agent mcp --confirm-local-os-user-access
```

An optional `--cwd ABS` chooses the initial working directory. A distinct
explicit Linux root profile is available only to the actual root account:

```sh
./agent mcp --confirm-local-linux-root-access
```

Neither mode switches accounts or elevates privileges. Local access uses the
same currently verified native 24-tool kernel, does not require a relay or
cloud account, and has no cloud device selector or automatic URL fetch.
Ordinary OS commands retain the account's normal OS network permissions.
Only queued not-yet-dispatched calls can be canceled without executing; an
operation already started is not rolled back. EOF and the supported local
Linux stop signals clean up the Agent's owned process sessions.

## Updating the installed Linux Agent

The new one-click installer creates a verified same-account command under
`~/.local/bin/ai-commander` when setup or an explicit supported upgrade succeeds.

```sh
ai-commander version
ai-commander update
```

The version command prints the exact installed release stamp without contacting
the Cloud or changing any local state.

If your PATH does not include that directory, use the full current-account
launcher path:

```sh
"$HOME/.local/bin/ai-commander" update
```

The updater selects the platform's approved release using the fixed official
HTTPS origin, checks the immutable versioned installer against the selected
digest, refuses downgrade and redirects, and asks for an explicit `y`
confirmation before replacing a supported installed image. The same version
without an interrupted upgrade makes no changes. The selected Chinese or
English installer preference is private to this OS account and does not alter
its authorization. An already installed older image without the launcher can
use the original one-command setup. A separately extracted local-only Agent
is not silently converted into a cloud-paired service.

## Legacy restricted installation documentation

The following sections retain previous-version provenance and manual
restricted-directory/command instructions (v1/v2 receipts). They do not
describe the default v0.3.0 ordinary/root fresh setup.

## Release provenance

The v0.1.0 archives were built from source commit `f7c87d15f7a38c9751c14072fff0db469e11962e`, with exact package hashes in the published release manifest. Its self-hosted server archive embeds the prior approved preview.1 installer pins: the hosted service's current installer aliases are activated from a later source revision after the stable archives are published and verified. The release server archive and hosted activated server are therefore not identical builds. Never infer a newer installer from the server binary version alone.

## Obtain and verify the artifact

Use the successful GitHub Actions run for the intended commit, and download its `agent-linux-x86_64-musl-preview` artifact containing the executable and `SHA256SUMS`. Check the intended commit/run and verify the checksum before executing any file. A checksum detects a different artifact; it is not an independent publisher signature.

From the extracted artifact directory, as the dedicated non-root account:

```sh
sha256sum -c SHA256SUMS
chmod u+x ./agent
mkdir -p "$HOME/.local/share" "$HOME/aic-allowed"
prefix="$HOME/.local/share/ai-commander"
digest="$(awk '{print $1}' SHA256SUMS)"

./agent install --prefix "$prefix" --sha256 "$digest" \
  --relay http://127.0.0.1:8765 \
  --root "$HOME/aic-allowed" --name lab-device
```

The relay address is an example for a separately started local test relay. Supply its exact canonical URL. A named HTTPS origin for the independent self-hosted service requires the explicit local `--allow-remote-https` flag. HTTP is restricted to literal loopback, no redirects or downgrade are followed, and credentials remain bound to the exact origin. IP-address remote endpoints, URLs with credentials or extra path/query/fragment, and noncanonical host aliases are rejected. Existing version-1 launch files without this option remain opt-out. The option is saved only in the private local configuration and does not authorize any extra file or command access. The installation directory must not overlap the selected authorized filesystem root, in either direction; the prefix parent must exist. The installer refuses root, existing unrelated destinations, wrong checksums, and invalid paths. It copies the verified executable locally and creates a private launch configuration and state directory; it does **not** download another program, configure a service, start the agent, or pair with a service.

By default remote access is read-only, with no approved shell commands. A person who locally installs the device can explicitly select `--allow-write` and repeat `--allow-command 'EXACT COMMAND'` for direct locally approved commands or `--review-command 'EXACT COMMAND'` for exact commands requiring one-time owner review. The current relay has no dashboard review panel and cannot create a new one-time review; existing review-only commands remain denied. ChatGPT confirmation is not a substitute for device-local policy. A review never bypasses the device's local policy. These settings cannot be widened by remote `set_config_value`. Commands execute locally with the account's normal OS permissions, so use a narrowly scoped dedicated account and root. The same private state holds the device credential; never put it in an authorized file root or share it with an AI.

## Pair and run in the foreground

```sh
"$prefix/agent" remote
```

On the first run the device prints a short pairing code. In the independent relay's authenticated device dashboard, verify the device name and the exact code before authorizing it. The executable reports `Device ready` after successful connection. On later runs it uses the saved credential instead of requiring a new pairing. A transient transport interruption triggers capped retry of the same credential; identity rejection, revocation, explicit device shutdown, and local termination stop it. Ctrl+C stops the agent, cleans up owned process and search sessions and preserves the device authorization.

## Optional one-command offline install helper

The preview package can also include `install-linux.sh` next to `agent`.
Verify the package and independent expected digest first. The helper asks for
explicit local terminal confirmation; it does not fetch a binary, use sudo,
start a daemon, pair or modify systemd. The non-root install and policy checks
are the same as the direct command above.

```sh
sh ./install-linux.sh install --sha256 "$digest" --prefix "$prefix" \
  --relay http://127.0.0.1:8765 --root "$HOME/aic-allowed" --name lab-device
```

## Optional system boot service (no interactive login)

Use an existing dedicated non-root account with a stable nonzero UID and
primary GID, a private installation/state directory outside the authorized
root, and only the OS permissions intended for the device. On a host where
systemd is PID 1, system scope can run that same account before login. No
account is created, and the agent never runs as root. First explicitly pair
in the foreground, wait for **Device ready**, stop it with Ctrl+C, and confirm
the foreground process has exited. Run the following as that non-root account:

```sh
staged="$HOME/ai-commander.system-unit"
sh ./install-linux.sh stage-system-unit "$prefix" "$staged"
cat "$staged"
```

The stage command checks the stopped, verified installed device, private local
state and saved exact-origin credential; it refuses an active process,
unpaired state, unsafe path or existing output file. It atomically writes
only the exact generated unit bytes, after an explicit local prompt. No
network request or system service action occurs when staging. The generator
is also available directly as `"$prefix/agent" service --system` (print only).

The reviewed unit has fixed numeric nonzero `User=` and `Group=`, no
privileged pre/post commands and no credential in its text. It uses
`remote --resume-only`, so a missing, malformed or wrong-origin saved credential
fails without contacting the relay or trying to pair. A locally valid but
server-revoked credential is refused by the relay and is never replaced
automatically. The unit wants/starts after network-online.target and is
enabled under multi-user.target; the agent's existing reconnect logic applies.
Restart=no is intentional: explicit revocation or shutdown must not start a
new device. It does not change allowed files, write access, commands or approval
policy.

Only an administrator explicitly choosing persistent boot operation should
install and start the reviewed unit. No elevation is performed by the helper
or agent. Check that no existing effective unit or drop-ins of this name
exist in system scope; do not replace unrelated services. Review the exact
staged bytes, including paths and UID/GID, before choosing to install.
A no-clobber adoption example (system scope, trusted systemd directory):

```sh
sudo systemctl cat ai-commander.service  # if any unit/drop-ins are shown, stop here
sudo sh -c '
  set -eu
  d=/etc/systemd/system
  temp=$(mktemp "$d/.ai-commander-unit.XXXXXXXX")
  trap '"'"'rm -f -- "$temp"'"'"' EXIT
  cat > "$temp"
  chown root:root "$temp"
  chmod 0644 "$temp"
  ln -T -- "$temp" "$d/ai-commander.service"
' < "$staged"
sudo cmp "$staged" /etc/systemd/system/ai-commander.service
sudo systemctl daemon-reload
sudo systemctl cat ai-commander.service
sudo systemctl show ai-commander.service -p User -p Group -p ExecStart -p NoNewPrivileges
```

Review the effective unit and refuse any override. Explicitly enable and
start only after the above checks succeed and the reviewed foreground
device is stopped:

```sh
sudo systemctl enable ai-commander.service
sudo systemctl start ai-commander.service
sudo systemctl status ai-commander.service
```

The unit's process should remain under the dedicated account. Check the
authenticated device in the dashboard and verify an allowed operation.
If SELinux or other host policy prevents activation, do not disable that
policy; resolve the host's approved service execution configuration or run
in foreground. Creating a unit or testing in a container does not certify
real boot operation. Actual boot validation needs the target OS with real
systemd PID 1 and a reboot; the existing minimal CentOS7 kernel guest and
container tests do not establish that. Do not use system and user unit
simultaneously.

To stop and disable persistent boot without revoking authorization:

```sh
sudo systemctl stop ai-commander.service
sudo systemctl disable ai-commander.service
# Only remove the exact reviewed unit; preserve unrelated/edited files:
if sudo cmp -s "$staged" /etc/systemd/system/ai-commander.service; then
  sudo rm -- /etc/systemd/system/ai-commander.service
  sudo systemctl daemon-reload
fi
```

Credential, launch config and authorized data are not deleted by these steps.
The local installer still performs uninstall/upgrade only after stopping
and explicitly reviewing/disabling the service; no automatic upgrade occurs.

## Optional user-managed systemd unit

After verifying the foreground device, stop it and generate the unit text:

```sh
"$prefix/agent" service
```

Review the generated unit. Only if a functioning systemd user manager is available and you intentionally want background operation:

```sh
mkdir -p "$HOME/.config/systemd/user"
"$prefix/agent" service > "$HOME/.config/systemd/user/ai-commander.service"
systemctl --user daemon-reload
systemctl --user start ai-commander.service
systemctl --user status ai-commander.service
```

For a generated unit, choose a prefix composed of ASCII letters, digits, slash, dot, underscore, hyphen or space; systemd rejects some other characters even in quoted executable paths. For another valid UTF-8 path, use foreground remote instead. The generated unit runs the verified installed executable as the current user, uses a restrictive umask and `NoNewPrivileges=true`, and deliberately sets `Restart=no` because the device itself reconnects after transient errors. It does not restart a revoked or explicitly stopped device. Do not enable startup persistently unless desired. If the user manager is unavailable on the old Linux distribution, use the foreground command; the device does not need systemd. User-unit generation is exercised in the isolated tests; a generated quoted path with spaces was also independently parsed successfully by `systemd-analyze --user verify` under a disposable HOME and runtime directory. Actual systemd activation of that user-unit mode is not claimed. For a test private CA set the explicitly trusted `AIC_TLS_CA` in the local environment (or a separately reviewed systemd user environment). No credentials are written in the unit.

## Stop, revoke, remove, and reinstall

- Local Ctrl+C/SIGTERM, dashboard Disconnect, or a user service stop takes the device offline while retaining its local credential and server-side authorization.
- Dashboard Revoke invalidates the device's authorization. A revoked credential is not automatically replaced.
- For a stopped installed agent, run `"$prefix/agent" remote --logout` (optionally `--prefix ABS`). This is the explicit equivalent of the original device logout. The agent locks its private state, authenticates only with its own exact-origin device credential, and asks the persistent relay to revoke that device. It removes only its credential file after receiving a matching affirmative receipt. Local preferences/history/configuration and unrelated files are retained. For a stopped foreground agent, use `agent logout BASE_URL AUTHORIZED_ROOT --state-dir PRIVATE_DIR [--allow-remote-https]` with the same selected origin, root and state. Both modes refuse another running agent's state lock, mismatched origin, unsafe local credential paths, and unconfirmed or forged receipts. Offline or failed requests keep the credential; a server-confirmed prior revocation can be explicitly retried idempotently. An unpaired state does not make a request. The next explicit start pairs afresh; a revoked saved credential cannot silently start a new pairing.
- The relay requires persistent device storage to confirm self-logout. It commits the revocation and first audit record together and closes that device's active connection. Another device, browser cookie, admin test bearer or MCP access token cannot authenticate the self-revoke endpoint. Our independent relay uses HTTPS/WSS device bearer credentials, not the vendor's MQTT certificates; there is no vendor session to refresh or revoke.

- If a service was created, stop/disable it and remove the unit through the user's local service manager first. The installer does not touch systemd.
- Uninstall while stopped: `"$prefix/agent" uninstall`. This only removes the executable that matches the private installation checksum. It refuses while the device-state lock is held, and never recursively deletes the installation folder, the credential, or unrelated files. **Uninstall does not revoke server authorization.** Use the dashboard if the authorization should end. If necessary, the original verified artifact can invoke `./agent uninstall --prefix "$prefix"`.
- To reinstall the exact same artifact and local policy after uninstall, repeat the original install command with `--reinstall`. It refuses policy or checksum changes, or an existing replacement executable, and keeps the prior credential. An intentional upgrade is a separate operation below; reconfiguration is not an upgrade and cannot silently widen authorization.

## Explicit local upgrade of an existing installation

Stop the installed device first. Obtain the intended new build and its independently supplied checksum, verify it exactly as above, then execute **the new artifact**, not the old installed executable:

```sh
sha256sum -c SHA256SUMS
chmod u+x ./agent
./agent upgrade --prefix "$prefix" --sha256 "$(awk '{print $1}' SHA256SUMS)"
"$prefix/agent" remote
```

No new root, relay, name, or permission flags are accepted. Upgrade verifies the running replacement artifact, existing private launch policy and installed binary, and takes the same exclusive state lock as the live device. Only the executable and launch checksum change; credentials, device identity, preferences, history, local authorization and unrelated files are retained. It does not start the device or contact the relay. An identical verified digest is a no-op.

Before replacing either file, upgrade writes and fsyncs a private recovery record containing the exact old policy and the intended new checksum. The executable and config are replaced using individually fsynced atomic renames, then verified before the record is removed. These are **recoverable**, not a single multi-file atomic transaction: if interrupted, ordinary lifecycle commands from the upgraded implementation refuse the outstanding record. Retry the exact same verified new artifact and command. The three ordered durable states (neither replacement, binary replaced, both replaced) can complete; unrelated or modified files, checksums, policies, symlinks, multiple hard links or inconsistent states are rejected. Do not edit or remove the journal to force recovery. Preserve the same artifact until the upgrade finishes. No automatic rollback or automatic downloads are performed, and the local account must still trust the new code independently of its checksum.

For independently hosted named HTTPS/WSS, preserve the validated TLS, OIDC, exact origin, authorization and reverse-proxy configuration. The transport was exercised with isolated matching/mismatched certificates, explicit opt-in, credential origin mismatch and reconnect. Use the service's authenticated owner dashboard and independently verified artifact; these instructions do not certify arbitrary installations or claim full hosted-vendor compatibility.


### Dashboard release notices

The owner dashboard can display the version tag self-reported by an authenticated
device connection. This is an advisory label, not proof of the installed binary;
older clients and ordinary developer builds report no release tag. Offline
connections do not retain a version claim. The MCP app_version field is unchanged.
The dashboard only compares against explicitly recorded published release tags
for the same release channel; it does not query a service or automatically
download or execute updates. The current published preview is
`v0.1.0-preview.1`; the first published stable release is `v0.1.0`.

For a future actual release build, supply the exact intended published tag at
compile time with `AIC_RELEASE_VERSION=vX.Y.Z[-preview.N]` when building the
agent. Do not set it for ordinary CI/development builds or attempt to label an
already-published binary retroactively. Once that release is actually published
and its checksums are verified, update the corresponding channel of
`publishedReleases` in `web/dashboard.js`. Release notices never alter the
manual stopped-device upgrade procedure or require pairing again.
