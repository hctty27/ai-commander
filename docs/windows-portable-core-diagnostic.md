# Native Windows portable-core diagnostic (not device support)

This isolated test crate compiles the unmodified production modules of
AI Commander base `84f6f66c192452804e4fd0fb3497ab5eb527c119`
by `#[path]`. It has no application executable, service, worker, command
runner, file capability, TLS connection, credential store or authorization
path. No OS-specific stub is supplied.

Run with Rust 1.91.1:

```sh
cargo +1.91.1 test --locked --manifest-path tests/portable_core/Cargo.toml
```

The twelve direct dependency versions/features are pinned from the application's
Cargo.lock / Cargo.toml. The independent generated lock has 93 entries:
the diagnostic package itself and 92 registry packages, all with the exact
version/source/checksum of entries in the base application's lock (400 total).
Linux local preflight and repeated --locked --offline test passed 8/8.

Coverage: original production wire helpers and serde legacy marker test,
synthetic DOCX create/raw read/edit/metadata/search, XLSX create/read/metadata/
pagination/edit/append/search, hyperlink relationship/tooltip/unfetched target
storage and invalid-property refusal, and all three original Excel date/layout
unit tests with the retained synthetic frozen reference fixture. No external
links are accessed. All document generation and modification happen in memory.

The dedicated Windows 2022 workflow verifies the parent commit/source tree
unchanged, captures the native Rust host and full test log, and preserves the
actual cargo exit code. A successful result establishes only these pure
modules and fixtures on x86-64 Windows. It does not establish macOS support,
real Windows path or ACL/reparse-point semantics, device pairing/transport,
worker sandboxing, terminal ownership, installer lifecycle, or equivalence
to the original hosted service. The full device-agent diagnostic previously
failed at compilation on Windows; no permission or worker checks are removed.
