# Terminal prompt and echo output parity

Source: DesktopCommanderMCP v0.3.9, pinned MIT commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`,
[`src/utils/process-detection.ts`](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4/src/utils/process-detection.ts).

The interaction output now follows the original prompt/echo cleanup: identify
a recognized prompt at the time of input, remove only the input's corresponding
echoes and bounded REPL prompt tokens, and retain a repeated input when it is
the process's actual answer. Continuation prompts report that input is still
needed. The text state includes the detected prompt, as the original does.
Ordinary noninteractive output remains intact in the tested examples.

The retained raw buffer is not modified: `read_process_output` still returns
the complete retained transcript (including the echoed input and prompt),
subject to existing buffer limits and ownership checks. If a snapshot was
clipped, the interaction view does not infer an echo from incomplete leading
bytes. Exact allow/review commands, process ownership, request limits,
termination, and all authorization rules are unchanged.

Local verification:

- Actual original pure cleanup/state oracle, 35 synthetic rows:
  `node tests/upstream_process_prompt_cleanup.mjs /path/to/compiled/upstream tests/fixtures/upstream_process_prompt_cleanup.json`.
- Locked Rust process tests: `cargo test --locked --lib process::tests::`.
- Full tool responses through real localhost MCP relay and installed test
  device: `cargo build --locked --bins`, followed by
  `python3 tests/terminal_prompt_parity.py` (golden original synthetic responses)
  or `python3 tests/terminal_prompt_parity.py /path/to/compiled/upstream`
  (also runs the actual original handlers again). Four scenarios compare
  full start/interact/raw-read/terminate responses including structured data.
- Existing actual original process suite compares exact prompt responses now:
  `cargo build --locked --example process_reference` then
  `node tests/upstream_process_reference.mjs /path/to/compiled/upstream target/debug/examples/process_reference`.

These are deterministic bounded examples, not a claim of complete original
terminal parity. Existing cross-stream delivery ordering and buffer limits
remain, as do the independently documented local command and OS authorization
boundaries. Native Windows shell launch and `node:local` are not implemented by
this change.
