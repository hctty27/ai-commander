# Native device migration, phase 1: client-core boundary

Default build still compiles the existing full Linux runtime with the same
locked dependency versions/features and same existing application targets.
The explicit runtime feature gates the full Linux modules, application
binaries and all existing runtime examples. `--no-default-features --lib` builds
only portable client TLS, address classification and wire protocol; it is
not a native device binary. No credential store, process manager, ACL, file
capability or document worker is replaced or stubbed.

The client TLS helpers move out of the server TLS module; existing public
`tls::{explicit_ca,http_builder,websocket_connector}` remain reexports in
the full runtime. The actual device agent invokes the new module directly.
The server's private certificate key ownership/read constraints and exact
listener/auth checks remain untouched. Client Unix CA path and size checks
are unchanged; the Windows CA reader opens the final reparse point itself
and rejects it via handle metadata, with the same regular-file/bundle size
and certificate limits. As on Unix, parent path resolution is not changed.
Explicit malformed/missing CA cannot fall back to built-in roots. Hostname
verification and trust validation are unchanged; no new plaintext option.
The previous conservative IPv4/IPv6 classifier is moved intact from CIMD
to a shared pure module; both the existing device URL read and server CIMD
fetch call it. It still performs no DNS or network operation itself.

Tests (synthetic only):
- Rust 1.91.1 `cargo test --locked --no-default-features --lib`
  includes the existing wire compatibility and moved address policy units.
- `cargo build --locked --no-default-features --features client-core-fixture
  --example client_core_tls_probe` then `python3 tests/client_core_tls.py`
  uses loopback actual HTTPS/WSS with temporary CA/leaf certificates, trusted
  anchor accepted, wrong anchor/hostname/no synthetic trust rejected, and
  missing/invalid/oversized/directory/final-component symlink CA rejected.
- Default Linux `cargo build --locked` and existing TLS/CIMD/OIDC and URL
  policy tests continue to exercise actual relay/agent security boundaries.
- The specialized native Windows workflow records real core checks and
  separate full agent compiler exit/log. Green core tests do not imply a
  supported Windows device or macOS. Full runtime remains intentionally
  nonportable in this phase; native credential ownership/ACL/locking,
  installation, owned process pipes/groups and worker isolation remain
  required. No connected plugin or production service changed.
