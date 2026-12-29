# AI Commander Agent

A lightweight Rust Agent for local MCP or remote device access on Linux and Windows.

- [Agent usage and installation](agent/README.md)
- [Public shared protocol](agent/protocol/) — the common wire contract used by Agent and Cloud.
- [AI Commander Cloud](https://github.com/hctty27/ai-commander-cloud) — independent relay, dashboard, account and deployment source.

The Agent builds and runs independently, with no Cloud source or service required for local MCP. Remote mode uses the separately deployed Cloud through the shared authenticated protocol.

```sh
cargo build --locked --manifest-path agent/Cargo.toml --bins
cargo test --locked --manifest-path agent/Cargo.toml --workspace --all-targets
cargo fmt --manifest-path agent/Cargo.toml --all -- --check
```

Current hosted installation remains at `https://ai-commander.hcsi.cc/install/linux.sh` and `https://ai-commander.hcsi.cc/install/windows.ps1`. Published historical releases, tags, signatures and package URLs remain in this repository; separate Agent releases use `linux-agent-vX.Y.Z` and `windows-agent-vX.Y.Z`. See [release and CI](docs/release.md).
