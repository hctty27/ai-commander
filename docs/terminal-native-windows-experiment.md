# Experimental native Windows command diagnostics

**Not an authorization policy, production implementation, or user-device change.**
The Rust probe and its synthetic reference fixtures are independent of the AI
Commander application/runtime. Existing exact local command approvals and
owner-review behavior are unchanged.

Source of comparison: DesktopCommanderMCP v0.3.9, frozen commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4` (MIT), particularly
`src/command-manager.ts`, `src/utils/inline-shells.ts`,
`src/utils/command-wrappers.ts`, and `src/utils/powershell-commands.ts`.
See https://github.com/wonderwhy-er/DesktopCommanderMCP/tree/f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4.

The real original Node reader supplied 86 native Windows raw/decision fixtures:
34 CMD, 26 Windows PowerShell and 26 pwsh. The isolated native Rust-host fixture
test passes every command only as JSON data to the original parser helper.
No fixture commands are executed. The independent original host-option oracle
adds 34 synthetic FoundCommand readings for host command/file/encoded/ambiguous
modes and same-shell Invoke-Expression. It invokes only pure parser functions.

Recreate the added option fixture from the pinned compiled original source:
```sh
node tests/upstream_powershell_host_options.mjs /path/to/frozen-upstream tests/fixtures/upstream_powershell_host_options.json
cargo +1.91.1 test --locked --manifest-path tests/command_parser_probe/Cargo.toml -- --nocapture
```

The Linux offline tests validate 34/34 native CMD vectors/decisions, 34/34
additional pure host option readings, and 46/52 PowerShell raw-input decision
stages. Six PowerShell nested text decisions require genuine native Windows
parser callbacks; only the Windows job can substantiate those. The previous
native Windows Rust-host job validated all 52 raw AST vectors.

This scoped decision diagnostic intentionally returns an unsupported result
for command-wrapper forms not implemented here. It does not represent parity
for every Windows grammar, wrapper, native cmdlet parameter alias, dynamic
path/alias resolution, customized PATHEXT, locale, shell unavailable mode,
argument-size/budget constraints, startup file modes, or original hosted
relay security. Native helper `--% argument adaptation` is absent from this
fixture. Do not enable or use these diagnostic results for execution.
