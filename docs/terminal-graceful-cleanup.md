# Owned-group graceful terminal cleanup

The frozen original DesktopCommanderMCP v0.3.9
[process-tree.ts](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4/src/utils/process-tree.ts)
sends SIGTERM, allows up to one second for cleanup and then sends SIGKILL to
survivors. AI Commander already reserves the owned group leader with
`waitid(WNOWAIT)` before cleanup/reap. But the old explicit termination loop
called `refresh()` during the TERM grace: if the root exited immediately,
its existing unexpected-exit cleanup killed the group before a descendant's
legitimate TERM handler could finish.

The new explicit owned-group stop holds the same Child reservation during
TERM grace and final SIGKILL, preventing root PID/PGID reuse and background
reaper interference. It uses at most the original one-second grace; a
read-only Linux /proc group-state check can end grace early only when the
reserved leader is observed and no non-zombie group member is visible.
Unknown, hidden/incomplete, unsupported, malformed or time-limited metadata
falls back to full grace. The internal scan reads only bounded mount visibility
metadata (256 KiB) and kernel stat records (4 KiB per entry), with a 25ms
scan budget. It retains no process identities or raw unrelated fields, adds no
list output, and cannot select a signal target. The only signal target remains
the existing negative owned group ID. Natural/unexpected leader exit and
disconnect immediate cleanup behavior are unchanged.

Actual frozen reference: original handler allowed a synthetic child TERM
cleanup that writes a marker after 350ms. The exact pre-fix integration
`39649a240ba01085e3c6043b0bbed51a516a3034` static relay/agent from
CI 51532191844 returned termination success in ~8ms but the marker was
still absent after 650ms. This candidate preserves the marker. Test also
covers concurrent two termination requests and an owned raw read, bounded
completion, a TERM-ignoring owned group, and an intentionally separate
synthetic escaped group which is not signaled and exits on its own.

Run the standalone actual MCP test with the built debug relay/agent:

```sh
cargo build --locked --bins
python3 tests/terminal_graceful_cleanup.py
```

Actual original proof (compiled pinned source):

```sh
node tests/upstream_terminal_graceful_cleanup.mjs /path/to/frozen/upstream tests/fixtures/terminal_graceful_cleanup.json
```

The `--baseline` mode checks the pre-fix missing-marker behavior using the
pre-fix binaries. No test executes a command other than bounded synthetic
fixture commands in its own temporary root. The optional escaped-group check
uses the installed Linux `setsid` and never targets its PID.

## Remaining terminal parity differences

The hosted Desktop Commander relay is closed-source; exact production
review workflow, session/auth binding and transport behavior cannot be
verified from its public device implementation. The principal known
remaining differences are:

- **High: command policy and shell support.** Original configurable
  blocked-program rules normally allow nonblocked commands, annotate unseen
  runtime/file programs and recheck exact reviewed rules. AI Commander
  retains exact locally approved commands and owner-reviewed exact
  commands. The 177 POSIX and 86 native Windows reference diagnostics
  remain non-authorizing experiments, not a universally-equivalent runtime
  parser. Original default shell selection, Bash/CMD/PowerShell, environment
  details and `node:local` virtual sessions are not equivalent to the
  current /bin/sh-only isolated Linux runtime.
- **High: process scope.** Original process listing uses ps aux / tasklist
  and includes visible full command lines; original kill_process can
  signal an arbitrary OS-permitted PID and original termination traverses
  parent descendants. Current listing is same-UID abbreviated metadata;
  termination is owned group only, not an escaped group or arbitrary PID.
  This narrower boundary remains intentional. The original parent snapshot
  also cannot discover already reparented processes.
- **Medium: bounded waits, output and session storage.** Original
  MAX_PROCESS_WAIT_MS is 50 seconds, buffer 50 MiB of characters and
  last 100 completed sessions. Current preview has a 2-second wait ceiling,
  1 MiB retained buffer, 32,768 lines, bounded individual output lines and
  128 KiB pages, 16 active/32 retained completed sessions with expiry, and
  bounded stdin writes. These are different resource/relay contracts, not
  missing permission checks.
- **Medium: stream/timing presentation.** Original same-delivery-turn
  stdout/stderr ambiguity and detailed verbose timing differ from the
  preview's chosen latest stream and simpler timing. The previous actual
  prompt/echo/read comparison proves bounded interaction cases, not every
  cross-stream behavior. Some success/error wording also differs.

Do not interpret the experimental reference results or this cleanup fix as
authorization for unapproved commands or wider OS process access.
