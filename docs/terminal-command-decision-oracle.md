# Frozen upstream terminal command decision oracle

This is a **non-executing reference** for DesktopCommanderMCP v0.3.9,
commit `f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`. It is not an authorization
implementation. No device, server configuration, or production permissions
change is needed to run it.

`tests/upstream_command_decision_matrix.mjs` invokes the actual compiled
upstream `commandManager.checkCommandDetailed` in a fresh temporary HOME;
it does not call the terminal process runner. The checked-in JSON snapshot
is the observed output from the exact frozen source compiled with its
original npm lockfile. Re-run:

```sh
node tests/upstream_command_decision_matrix.mjs /path/to/built-upstream /tmp/command-oracle.json
```

Observed on Linux: 134 cases, zero handwritten expectation mismatches;
92 blocked, 31 allowed, 10 unseen, 1 failed. The locked Rust probe
compared 125 POSIX syntax verdicts and 125 semantic decisions, including
exact matched configured rules, normalized executables, and ordered runtime
unseen names/file flags. Zero disagreements and zero unsupported rows in
this bounded corpus (CI run 51518943056). The 33 default blocked entries are named
exactly by upstream, and decisions retain the exact configured rule and
reader information. Runtime-unseen warnings are permitted by upstream
when nothing known is blocked; they are not equivalent to a refusal.
Reviewing one rule does not waive any other matched rule. CMD and
PowerShell rows are separately tagged. Linux PowerShell was unavailable;
its upstream "allowed" result does not establish actual Windows parity.

## Candidate parser experimentation

`tests/command_parser_probe` is a standalone experimental Rust package,
not part of this application's manifest, devices, relay, or default build.
It probes brush-parser 0.4.0 (pure Rust Bash/POSIX syntax parser; see [versioned Rust API](https://docs.rs/brush-parser/0.4.0/brush_parser/)) against
the frozen upstream syntax verdicts. A matching syntax outcome alone does
not establish command authorization parity: the eventual implementation
must also cover the original option tables and shell-specific capabilities
comprehensively. The experimental reader now compares selected wrappers,
inline shell texts, function definitions/removals, brace list expansion,
plain/quoted env -S input and simple runtime parameters. It does not cover
all original option forms, function source scopes, brace number/range modes,
word expansions, env escapes/interpolation or all shell-specific parsing.
Windows is a separate workstream.

```sh
cargo run --manifest-path tests/command_parser_probe/Cargo.toml -- tests/fixtures/upstream_command_decisions_linux.json
```

The experiment-only GitHub Actions workflow uses the committed, independently
verified dependency lockfile and retains it and the serialized syntax tree
as artifacts. It never changes the main Cargo dependency graph.
The probe emits discrepancies rather than accepting or rejecting any
actual process. It never executes its inputs. Keep the existing locally
configured exact commands and their one-time review policy unchanged.
Do not expose a configurable upstream-compatible blocklist until a
complete differential verdict suite (including shell-specific behavior
and matched-rule details) passes.
