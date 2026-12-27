# Explicit local multi-root policy

The locally selected process-lifetime policy is opt-in only. A direct
foreground start can add absolute directories:

```
agent BASE_URL PRIMARY_ROOT DEVICE_NAME --state-dir PRIVATE_DIR \
  --allow-root-read SECONDARY_READ_ROOT --allow-root-write SECONDARY_WRITE_ROOT
```

The primary root still uses the existing `--allow-write` switch. Each
additional root independently grants read-only or ordinary text read/write.
Relative paths always refer to the primary root. Use an absolute path to
select an additional root. The existing exact `--allow-command` and
`--review-command` values are unchanged; a shell's current directory does
not isolate it from the OS account's filesystem.

This candidate requires owner-controlled private state, rejects overlap with
state and the executable parent, and uses separate held directory capabilities
for the selected roots. Startup compares every held capability's native
identity against a no-reparse/no-follow directory chain, including prior
roots and the protected state/executable chains. On Unix, the opened state
directory is also checked against the actual held state lock. These are
startup identity checks, not protection against arbitrary same-account OS
changes or a terminal sandbox. Direct foreground scope does not persist:
restarting without the explicit flags restores the old single-root authority and keeps the same device
credential. Fresh local installation may explicitly persist the identical
scope in the existing owner-only launch configuration:

```
agent install --prefix ABS --sha256 HEX --relay URL --root PRIMARY_ROOT --name NAME \
  --allow-root-read SECONDARY_READ_ROOT --allow-root-write SECONDARY_WRITE_ROOT
```

A single-root install retains the exact v1 launch schema; an install with
additional roots records ordered canonical grants in v2. Installed
`remote` and `remote --resume-only` load the same local grants under the
existing state lock. The latter still requires an already paired credential
and cannot silently pair. Generated service/task actions continue using the
verified installed executable and protected prefix; no paths or permissions
are accepted from the remote caller. Upgrades preserve the launch policy and
credential; reinstall requires the exact old authorization, including grants.
Older binaries that do not understand v2 fail closed. An explicit stopped
local scope-change command for an existing installation is not provided yet.
If an additional root becomes unavailable, the installed launch fails before
networking; confirmed logout can still use existing installed executable,
primary root and private state identity to revoke its unchanged credential.
Uninstall similarly does not need access to unused secondary directories.
No remote configuration tool can change these grants.

Converted secondary operations:
- read_file (native bounded local reads), list_directory, get_file_info;
- read_multiple_files, including mixed roots with the same aggregate bounds;
- write_file for ordinary text only, retaining the native binary, size,
  identity, mode and Windows ACL guards.

Secondary structured/image writes, edits, directory creation, move, PDF
writes and search remain unavailable. Primary operations still use their
original capability and reject secondary paths, including nested PDF input
or output references. The sole process, search, preferences and history
state remains shared; there is no per-root duplicate device or pairing.

This is not host-wide access, a shell sandbox, or proof of full original
authorization parity.

## Verified native lifecycle

The scoped synthetic loopback TLS/WSS proof (run 52060373339) passed on
Linux as a non-root account and on Windows as a disposable standard account.
Both exercised 31 installed-scope calls and seven resume-only calls,
including exact v1 serialization, native root identity and per-root
permission checks, ACL/mode-preserving ordinary writes, mixed-root reads,
journal recovery on independently hashed synthetic executable artifacts,
unchanged credential through upgrade, missing-secondary refusal before
networking, confirmed logout, and identical reinstall. The generated native
resume-only action was executed; the proof did not register a real boot task
or reboot either OS.

The permanent local-policy persistence workflow runs these focused checks
for relevant main/PR changes and manual dispatch, without replacing the
generic CI or original foreground/legacy tests. This is verified development
work, not a release or evidence of a live user-device update. Installer
wrapper integration, actual OS reboot, broader secondary operations and
full original authorization parity remain separate gates.
