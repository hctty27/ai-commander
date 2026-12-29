# Ordinary text edit mutation intent

Reference: public DesktopCommanderMCP v0.3.9 frozen commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`, actual stdio dispatcher,
with telemetry disabled and a private synthetic allowed directory.
Baseline: exact eighteenth integration `98e9af11bdac3ab06a492b50a57b0a8d4511a33d`,
with the exact CI static agent and server ZIPs verified (outer and inner SHA-256).
Both were called through their real MCP transports, never a simulated handler.

The baseline could mutate ordinary text despite an explicit JSON null
`expected_replacements`, an invalid non-string `range`, or a meaningful
range/content pair in a request also providing old/new strings. The reference
refuses these without changing bytes, mode or mtime. Content is optional and
Zod accepts any JSON value: range mode is selected by a nonempty range string
and **present** content other than the empty string. Null, false, zero and
empty arrays/objects are therefore meaningful content in a range request.
Empty or partial optional placeholders still permit normal text replacement.

The narrowly scoped guard runs after existing write-authority, path and regular
file checks, before a plain-text read/edit/publish. No document handler, write
authorization, atomic replacement, history, or resource limit changes. Error
messages do not interpolate caller values. The existing stricter exact-integer
policy remains: for example the reference accepts numeric 1.0, while the Rust
agent refuses it; invalid count and count mismatch remain no-write errors
rather than the reference's non-error diagnostic. Do not claim exact diagnostic
text parity.

Run the native regression with the current binaries:
```
python3 tests/edit_intent_parity.py candidate
```
For differential proof, supply a separately built pinned reference checkout,
with its TypeScript dist and dependencies available:
```
AIC_BIN=/path/to/verified-baseline python3 tests/edit_intent_parity.py baseline /path/to/frozen-upstream
AIC_BIN=/path/to/candidate python3 tests/edit_intent_parity.py candidate /path/to/frozen-upstream
```
The baseline mode explicitly asserts the observed defects, while candidate
mode requires the corrected ordinary-text behavior. Each test uses its own
fresh synthetic fixture; bytes are SHA-256 checked, mode checked, and all
refusals leave mtime unchanged. Readonly device, outside-root and escaping
symlink refusals are independently exercised. No writes target real data.

Local pinned proof: 235 baseline/reference assertions, 261 candidate/reference
assertions, and 80 Rust library tests passed.
