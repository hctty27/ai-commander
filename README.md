# AI Commander Agent

A lightweight native Rust Agent for local MCP or remote device access on Linux and Windows. Build the Agent independently, with no Cloud checkout, database or server library needed.

- [Public shared protocol](protocol/) — the wire contract used by Agent and Cloud.
- [AI Commander Cloud](https://github.com/hctty27/ai-commander-cloud) — separate relay, dashboard, accounts and deployment source.
- [Independent Agent releases and CI](docs/release.md)

```sh
cargo build --locked --release --bin agent
```

For a locally configured MCP client, run this executable using stdio and a locally approved current OS-account scope:

```sh
agent mcp --confirm-local-os-user-access
```

An optional absolute `--cwd` selects the starting directory. Linux root is an explicit separate local consent profile: `agent mcp --confirm-local-linux-root-access`. It requires an actual root effective and real account; neither command elevates or switches accounts. Root has machine-wide OS privileges. Local mode has no Cloud pairing, device routing, cloud login or URL-fetch tool. The user-approved OS commands still have that account's normal OS network permissions.

Local `set_config_value` saves merge the selected key with the latest on-disk preferences. Other running clients refresh their snapshot on their next save or restart. With `--allow-dir`, searches do not inherit ignore rules from outside the allowed root. `list_directory` defaults to two levels; requests above 16 levels return a warning and use 16.

The native OS-account kernel accepts up to 32 paths per `read_multiple_files` call, subject to the existing aggregate response size limits. The legacy restricted mode still accepts 10. Windows `move_file` supports ordinary same-volume directory moves to a free name and ASCII case-only renames of single-link writable files in the same case-insensitive NTFS directory. Neither operation replaces another entry.

The existing remote mode remains a separate choice, with its existing signed pairing, scoped identity, lifecycle/authorization, and immutable versioned installer routes. When both peers negotiate transfer capacity v2, regular binary files stream in bounded chunks without the previous 1 GiB or 10-minute total-transfer restrictions; actual OS/filesystem capacity, SHA-256 representation and a progress-based inactivity deadline still apply. Older peers retain v1 limits. Transfer destinations remain atomically published without replacing an existing file; explicit overwrite is not supported. See [device installation](docs/device-install.md) and [Windows device installation](docs/windows-device-install.md).

The [protocol crate](protocol/) is the public independently usable Agent/Cloud transport and tool catalog, with an optional portable TLS client feature. It never grants native OS access by itself.

Supported local tool inventory is the currently verified 24-tool native kernel (including rich DOCX/XLSX/PDF/image read/write/edit, config, process listing, and session history/stats). Native operations already started are not rolled back by JSON-RPC cancellation; queued operations canceled before dispatch do not execute. stdin EOF and supported local stop signals clean up owned processes.

### Updating an installed Linux Agent

The one-click Linux installer installs a current-account command in `~/.local/bin/ai-commander` after successful setup. Its target is the actual private installed Agent, not another account or a separately elevated process.

```sh
ai-commander version
ai-commander update
```

The version command prints the exact installed release stamp without contacting
the Cloud or changing any local state.

From v0.3.4, a confirmed local one-click installation or upgrade can append
`~/.local/bin` to the current account's safe Bash startup files, including
when the command works only because PATH was temporarily exported in the
current terminal. Existing entries retain their priority; recognized user PATH
assignments and existing installer markers are left intact. Files
that are unsafe, linked, read-only, or not owned by this account are left
alone. No global launcher or extra privileges are used. Open a new Bash
terminal to use its startup configuration. A child installer cannot alter
the terminal from which it was launched. Web upgrades and same-version
read-only checks do not modify shell startup files.

If the command is missing in your current Bash/sh terminal:

```sh
export PATH="${PATH:+$PATH:}$HOME/.local/bin"
ai-commander version
ai-commander update
```

For another shell, or an existing conflicting command, run the account-local
launcher directly:

```sh
"$HOME/.local/bin/ai-commander" version
"$HOME/.local/bin/ai-commander" update
```

The updater checks the platform's selected release at the same official HTTPS origin, verifies the immutable versioned installer checksum, and asks for explicit local `y` confirmation before an upgrade. It does not silently downgrade, stop an unrelated service, delete pairing, or replace unknown installed images. The same version with no interrupted upgrade reports that nothing changed. Older installations without the launcher can use the original one-click installer to move from a supported exact previous release.

A separately extracted, standalone local MCP executable is not automatically converted into a cloud-paired installation by this command. The installed updater requires the actual same-account default installed Agent path and a local controlling terminal. Language selection is a private `zh` or `en` installer preference only, never a permission grant; the updater reuses it.

Current hosted installation remains at https://ai-commander.hcsi.cc/install/linux.sh and https://ai-commander.hcsi.cc/install/windows.ps1. Published historical tags, assets, signatures and package URLs remain unchanged.
