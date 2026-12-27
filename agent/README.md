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

Supported local tool inventory is the currently verified 18-tool native kernel, not every historical upstream MCP tool. Native operations already started are not rolled back by JSON-RPC cancellation; queued operations canceled before dispatch do not execute. stdin EOF and supported local stop signals clean up owned processes.
