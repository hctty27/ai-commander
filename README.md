# AI Commander

A native Rust rewrite of the Desktop Commander MCP experience (local MCP over stdio + optional self-hosted remote relay & OAuth cloud), engineered for strict feature parity, stronger OS-level security boundaries, and higher performance.

## Repository layout

This repository is organized into two independent Rust workspaces:

- **[`agent/`](agent/README.md)** (`ai-commander` + `agent/protocol/` `ai-commander-protocol`):
  - Native device runtime (`agent`, `agent-tray`) with zero Cloud/SQLite/HTTP-server dependencies.
  - Supports **local stdio MCP** (`agent mcp --confirm-local-os-user-access`, 24 tools, no Cloud account required) and **remote paired mode** (`agent remote`).
  - Parallel multi-threaded + SIMD search engine (`search.rs`), native Markdown/PDF/DOCX/XLSX/image handling inside a resource-isolated document worker (Linux `rlimit`/`PR_SET_NO_NEW_PRIVS`, Windows Job Object, macOS `rlimit`), OS-user capability-scoped filesystem guards (`OsUserPathContext`), and AST-checked multi-shell terminal sessions (`sh`/`bash`/`zsh` on Unix, `powershell.exe`/`pwsh.exe`/`cmd.exe` on Windows).
- **[`cloud/`](cloud/README.md)** (`ai-commander-cloud` + `cloud/frontend/` Vue/Vite dashboard):
  - Streamable HTTP MCP relay (`server`), OAuth 2.1 / OIDC / PKCE / DCR / CIMD issuer (`auth_server`), account & device pairing persistence (SQLite), and embedded web dashboard.
- **[`docs/v0.3.0.md`](docs/v0.3.0.md)**: release checklist, local web-update consent controls, and signing workflow.

## Build & test

Requires Rust 1.91.1 or newer.

```sh
# Build
cargo build --locked --manifest-path agent/Cargo.toml --bins
cargo build --locked --manifest-path cloud/Cargo.toml --bins

# Unit tests
cargo test --locked --manifest-path agent/Cargo.toml --workspace --lib
cargo test --locked --manifest-path cloud/Cargo.toml --lib

# Format check
cargo fmt --manifest-path agent/Cargo.toml --all -- --check
cargo fmt --manifest-path cloud/Cargo.toml --all -- --check

# Local stdio integration suite
python3 agent/tests/local_stdio_prototype.py
```

## Documentation

- Agent install & usage: [agent/README.md](agent/README.md), [agent/docs/device-install.md](agent/docs/device-install.md), [agent/docs/windows-device-install.md](agent/docs/windows-device-install.md)
- Cloud deployment & OAuth: [cloud/README.md](cloud/README.md), [cloud/docs/oauth-design.md](cloud/docs/oauth-design.md)
- Upstream parity & benchmarks: [agent/docs/upstream-parity.md](agent/docs/upstream-parity.md), [agent/docs/performance-benchmark.md](agent/docs/performance-benchmark.md)

- Publishing stable releases and Cloud images: [Release workflow](docs/release.md).
