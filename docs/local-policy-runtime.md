# Explicit foreground multi-root runtime candidate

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
changes or a terminal sandbox. It does not migrate or persist a new scope; restarting
without the explicit flags restores the old single-root authority and keeps
the same existing device credential. Installed launch/service configuration
does not accept these new flags yet. No remote configuration tool can change
these grants.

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
authorization parity. A protected persistent local launch policy and real
standard-account relay/CLI regression on both OS are required before
installer integration or release.
