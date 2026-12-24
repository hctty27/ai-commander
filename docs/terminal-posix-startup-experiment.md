# POSIX startup and script file diagnostics (non-authorizing)

Test-only Rust parser from frozen DesktopCommanderMCP v0.3.9 `f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`. No production module, permissions, device configuration or command execution policy is changed. The original pure script-file role reader covers 34 synthetic cases; the full original raw comparison adds 20 startup-mode commands to 157 existing exact decisions. The synthetic inputs are inspected by the original parser only, never executed.

All 177 raw/full decisions passed in the isolated Linux Rust 1.91.1 locked experiment before saving this branch, with 176 raw vectors, one parse error and 268 per-command stages. These bounded fixtures do not establish universal command-parser equivalence or a safe runtime policy.

Reproduce with the compiled frozen original (first regenerate the original 157-row fixture with tests/upstream_posix_raw_readings.mjs):

```sh
node tests/upstream_shell_script_files.mjs /path/to/frozen/source tests/fixtures/upstream_shell_script_files.json
node tests/upstream_posix_startup_raw_readings.mjs /path/to/frozen/source /path/to/raw157.json tests/fixtures/upstream_posix_raw_readings.json
cargo +1.91.1 test --locked --manifest-path tests/command_parser_probe/Cargo.toml -- --nocapture
```

Preserve actual local authorizations; unverified syntax is never treated as allowed for runtime use.
