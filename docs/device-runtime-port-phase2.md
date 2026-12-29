# Native device migration, phase 2: real agent-only runtime boundary

The previous phase proved a portable TLS, wire and address-classification
library. This phase separates the actual existing device implementation
from relay/OAuth/registration/server modules. Only Cargo features and module
availability change; no implementation, local permission, origin/certificate,
worker isolation, process owner or persisted state behavior changes.

Build routes (Rust 1.91.1, unchanged Cargo.lock):
- `cargo build --locked`: default `runtime` enables actual agent **and** full
  Linux relay/auth server, with original binary names/paths and existing
  features. Explicit `--features runtime` is equivalent to before.
- `cargo build --locked --no-default-features --features device-runtime --bin agent`:
  real device agent using existing state/installer/process/worker code and
  portable TLS client, without compiling relay-only modules or resolving
  axum, SQLite, RMCP, OAuth/OIDC and other relay-only direct dependencies.
  The server/auth_server targets and legacy combined example still require
  the full runtime. Device-only test examples use the same agent-only
  feature. url-fixture still implies runtime as before.
- `cargo test --locked --no-default-features --lib`: portable client core only.
  No fake implementation of platform-dependent functions is provided.

The dedicated native Windows check uses the actual agent-only target and
records the real exit/log. A failed compile is an expected diagnostic,
not product support. Phase 1 default Windows compile had 72 library
errors; relay modules accounted for 24. Device state/credential
ownership, history, process ownership and I/O, installer, and document
worker still require native implementations and tests. The compiler may
report more errors as earlier blockers are removed. No macOS support
claim, no connected plugin or production deployment change.
