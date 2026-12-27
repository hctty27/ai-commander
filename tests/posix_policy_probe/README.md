# POSIX command policy AST probe (nonactivating)

This is an independent, unpublished Rust crate. It imports
`src/command_policy/posix.rs` only within the probe, not from the device runtime.
It does not execute input, resolve executables, read referenced scripts, grant
filesystem access or call agent/session/relay code.

Reference: the actual frozen Desktop Commander v0.3.9
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4` MIT source and pinned lockfile;
[actual Linux parser-only job 161010662200](https://github.com/hctty27/ai-commander/actions/runs/52072614800/job/161010662200).
Its original-verdict-Linux artifact ID 17961521033 has archive SHA256
`43e163ba6ff9521d22adfd3bf04312f717fd0c070b97424aac2f0a96e2507876`.
The JSON gold in this directory was extracted from the 90 actual timestamped
`ORIGINAL_VERDICT` log records. The gold JSON SHA256 is
`4510b9c3b520bd1955bd41a11d5000f2256f56bb26a2b82384f34b581e10e8a2`,
not the archive hash. Both actual shells had 10 allowed, 27 blocked,
5 unseen, and 3 failed verdicts; canary absent. No input executed.

Parser dependency: `brush-parser = "=0.4.0"`, the public
[brush-parser-v0.4.0 tag](https://github.com/reubeno/brush/tree/brush-parser-v0.4.0).
Exact tag commit: `96a26d0c66cbc018a1517e9562944418fef5b272`.
Its workspace declares Rust MSRV 1.88, edition 2024, MIT license;
the parser package Cargo blob is b31c466ff2de336ec39c4b567b64f3f914e03bee,
AST source c41a261bd7e73652edf83be3ae4a3b57dc326a4b,
word parser 6413cb4a4e51dd13f19d469b666e2e49a40ef67f, MIT LICENSE
3d3cb786675db5c26359eaa8360899ec152e5608. We import the library as a pinned
dependency, not copy its code. Resolution uses Rust1.91.1; the first CI
captures the isolated exact dependency lock, then builds/tests offline
with that lock. No runtime lock/dependency is changed.

Coverage gate: 25 named cases per shell (50 total) must match actual original
verdict, blocklist name, or parse-error category. All other cases are also
reported; Unsupported is not parity and cannot count toward coverage. This
first proof covers AST-based literal program names, quoting, assignments,
simple file redirection, chains, pipelines, subshells and command
substitution/backquotes, not full shell semantics. Unknown commands,
wrappers, functions, brace expansion, dynamic/unseen programs, and
unhandled syntax are deliberately Unsupported. A later product policy
must not activate from this experiment. The existing local-only receipt
and per-device trusted relay principal binding are separate prerequisites.
