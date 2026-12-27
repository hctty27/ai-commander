# Optional terminal initial wait (hosted remote schema)

Frozen Desktop Commander MCP v0.3.9 source f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4
declares start_process.timeout_ms required in src/tools/schemas.ts. Actual
compiled local handler rejects omission ("timeout_ms Required"), and returns
finished on a harmless explicit 1000 ms command. The separately observed
official *hosted remote* connector declares this argument optional and
successfully runs a harmless approved synthetic printf with omission. Its
private forwarding/default implementation is not available; no claim is
made about the hosted default duration.

AI Commander baseline ad7117aa9f2500ea0240b04ada2040b5aa78c767
(CI 51558703189 exact static agent/server artifacts, ZIP and inner SHA-256
verified) advertised timeout_ms required through real MCP tools/list, but
accepted omission through real tools/call, using its existing 1000 ms
default. A synthetic 1.4 second command returned running at 1000 ms with
both omission and an explicit 1000 ms argument, and finished when called
with 2000 ms. Short approved commands succeeded both ways. Tested original
and Rust fixtures are strictly synthetic.

Change: advertise timeout_ms as optional to hosted MCP clients by removing
only that entry from the required array. Command stays required. Device
selection and remaining schema unchanged; actual agent default is still
1000 ms, per-call cap 2000 ms, exact approved command enforcement and
one-use owner review unchanged.

The separate review_device_call.client_error field remains required by
design here: the current relay refuses missing or non-block/confirmation
context. Matching a hosted optional declaration without verifying its
closed review authority semantics would risk weakening this guard.
This change does not update the installed external client plugin metadata.

Regression: `python3 tests/terminal_optional_timeout.py` against actual local
relay/agent binaries, or `--baseline` to confirm the previous advertised
schema. The fixture verifies tools/list, omission/explicit short and long
waits, unapproved and review-only rejection, missing client_error rejection,
exact review arguments with timeout omitted, approved call once, and
ordinary repeat refusal. The pinned original local handler can separately
be checked with `node tests/upstream_terminal_optional_timeout.mjs /path/to/compiled/upstream`.

The statements above describe the historical timeout compatibility milestone. The current relay removes dashboard review creation; review-only commands remain denied, and the updated fixture checks explicit review_unavailable rather than dashboard approval. Timeout defaults, ordinary command behavior and local authorization remain unchanged.
