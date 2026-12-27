# Local read-only optional argument parity

Reference: public Desktop Commander MCP v0.3.9, commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`.
Baseline: `b80811ea8db308a5b429697dda82067c965aaf40`.

The original's published Zod schemas distinguish omitted optional properties
from explicit null or wrong JSON types. The baseline could silently interpret
null offsets/length/depth as defaults, invalid `isUrl` and `origin` values as
normal local reads, and invalid history limits as a clamped/default request.
The actual frozen stdio dispatcher rejected these malformed requests.

The candidate rejects those known malformed local arguments after existing
path authority and metadata checks, without changing a valid data request.
Directory/image reads still ignore valid numeric pagination (including
fractions/negative values) just as they did before; ordinary regular-file
pagination retains the existing integer and size limits. List depth retains
existing integer/depth limits. The history query keeps its existing raw JSON,
storage, redaction, retention, order and record semantics, but an explicit
limit must be an integer in 1..=1000; omitted limits still mean 50.

Strict current integer boundaries are intentional: the public original accepts
some fractional/float-form numbers with JavaScript slicing/read semantics
(e.g. history 1.5 means one row). We do not broaden the current contract or
return a default 50 rows when an explicitly supplied limit is malformed.
The separate public URL path, unknown argument warnings, relay, external
permissions and history response shape are untouched.

Actual local validation used the exact static baseline agent/server CI
artifacts (verified archive and inner SHA256), the public frozen source
compiled with its locked Node dependencies (installation scripts disabled),
and a fresh local candidate build with Rust 1.91.1. All subprocesses used
disposable synthetic inputs, the actual stdio dispatcher/loopback MCP
transport, and no external URLs. Original telemetry disabled.

- Pinned `cargo +1.91.1 fmt --check`, locked agent/server build, all 76 library
  tests passed, including two new focused argument tests.
- `python3 tests/read_argument_parity.py candidate /path/to/frozen-upstream`:
  239 PASS checks, including 77 native status observations, 70 original status
  observations, and 31 exact full ordinary responses (text/directory/image and
  structured metadata). Integer limits, outside/escape refusal, unauthenticated
  and wrong-device refusal, response cap and native retained history were
  checked with actual MCP calls.
- Candidate-only regression: 130 PASS from `python3 tests/read_argument_parity.py candidate`
  against the built `target/debug` binaries.

No production changes or tests against the user's device/files.
