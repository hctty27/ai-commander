# AI Commander Agent

Native Agent runtime for Linux and Windows, independently buildable from this directory.
No Cloud checkout, database, account or server library is needed.

```sh
cargo build --locked --release --bin agent
```

For a locally configured MCP client, run this executable using stdio and a locally approved current OS-account scope:

```sh
agent mcp --confirm-local-os-user-access
```

An optional absolute `--cwd` selects the starting directory. Linux root is an explicit separate local consent profile: `agent mcp --confirm-local-linux-root-access`. It requires an actual root effective and real account; neither command elevates or switches accounts. Root has machine-wide OS privileges. Local mode has no Cloud pairing, device routing, cloud login or URL-fetch tool. The user-approved OS commands still have that account's normal OS network permissions.

The existing remote mode remains a separate choice, with its existing signed pairing, scoped identity, lifecycle/authorization, and immutable versioned installer routes. See [device installation](docs/device-install.md) and [Windows device installation](docs/windows-device-install.md).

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

If your shell does not include `~/.local/bin` in PATH, run:

```sh
"$HOME/.local/bin/ai-commander" update
```

The updater checks the platform's selected release at the same official HTTPS origin, verifies the immutable versioned installer checksum, and asks for explicit local `y` confirmation before an upgrade. It does not silently downgrade, stop an unrelated service, delete pairing, or replace unknown installed images. The same version with no interrupted upgrade reports that nothing changed. Older installations without the launcher can use the original one-click installer to move from a supported exact previous release.

A separately extracted, standalone local MCP executable is not automatically converted into a cloud-paired installation by this command. The installed updater requires the actual same-account default installed Agent path and a local controlling terminal. Language selection is a private `zh` or `en` installer preference only, never a permission grant; the updater reuses it.
