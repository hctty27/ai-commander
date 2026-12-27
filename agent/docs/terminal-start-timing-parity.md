# Start-process verbose timing parity

The frozen Desktop Commander v0.3.9
[`terminal-manager.ts`](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4/src/terminal-manager.ts)
and [`improved-process-tools.ts`](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4/src/tools/improved-process-tools.ts)
return a timing diagnosis for the explicitly requested `start_process`
`verbose_timing=true`. The previous Rust preview returned only
`📊 Timing: Nms`, despite matching the original initial output and structured
process state in the five synthetic reference cases.

The start call now captures an in-memory opt-in trace of output chunks during
its own initial wait, including the original-style exit reason, total
duration, time to first output, output window, event order/source, length,
snippet, and stdout quick-prompt marker. The original JavaScript labels its
UTF-16 code-unit lengths as `b`; this view preserves that convention. Snippets
stop at a complete Unicode scalar instead of returning an unmatched surrogate.
The trace is capped at 128 events with an explicit omitted-events note, and
is detached after this start response or a failed wait. There is no separate
trace persistence, logging, or external telemetry. The returned diagnostic
text remains ordinary MCP response content, subject to the existing call-result
history and retention behavior just like other process output. It never changes the owned raw output
buffer or the normal structured process status.

The monotonic clock values and OS pipe chunk delivery naturally differ; the
reference tests normalize only clock values and PIDs. The Rust waiter retains
its existing event/condition-variable scheduling, so the original stdout
quick-pattern / stderr periodic-check labels describe the corresponding
prompt observation; they do not imply identical Node event-loop timing or
chunk segmentation on every device. Current wait ceilings, buffer/resource
limits, process ownership and exact local permission/review rules are
unchanged. `interact_with_process` and `read_process_output` verbose timing
are not modified by this item.

## Synthetic reference and real MCP regression

The original source produced five harmless synthetic tool responses (exit
with stdout/stderr/CJK, stdout prompt, stderr prompt, timeout with output, and
silent exit). Exact baseline build `4527cc33a26af7f61d319e59fee8a7801ae6ef5b`
from CI 51543231822 reproduced the missing requested diagnostics for all five.
The fixture contains only normalized synthetic original responses.
For a locally built isolated relay and agent:

```sh
cargo test --locked --lib process::tests::
cargo build --locked --bins
python3 tests/terminal_start_timing.py
```

To also regenerate and compare the actual original result using the pinned
compiled source, run:

```sh
python3 tests/terminal_start_timing.py /path/to/frozen/upstream
```

The optional `--baseline` mode verifies the pre-fix missing timing diagnosis
on the baseline binaries. The actual MCP test also confirms a subsequent
nonverbose interaction, original raw transcript, ordinary start without
timing, and unapproved verbose start refusal. No new tool names or access
permissions are introduced.
