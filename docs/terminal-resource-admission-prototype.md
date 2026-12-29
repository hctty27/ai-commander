# Terminal resource admission prototype (unreleased, test-only)

This is a read-only pressure measurement prototype off the fully verified
v0.4.3 candidate. It intentionally changes **no runtime admission policy**:
the existing 16 active and 32 completed limits remain. Measurements are
snapshots, not reservations. Arbitrary OS-user commands may allocate more
memory, spawn descendants or consume CPU after admission; a probe cannot
promise that those commands will never exhaust a host.

## Measured resource signals

- Linux: available CPU count, effective ancestor cgroup v1/v2 CPU quota
  (where visible), short aggregate CPU busy sample, MemAvailable, strict
  overcommit headroom where enabled, effective ancestor memory and PID
  headroom, kernel maximum threads minus visible aggregate task count,
  process descriptors and soft RLIMIT_NOFILE, and the RLIMIT_NPROC ceiling
  without falsely inferring how many processes/threads another same UID
  already owns. Kernel mountinfo and cgroup membership determine actual
  hierarchy; unknown/unreachable limits are not inferred as unbounded.
- Windows: available CPU count, aggregate GetSystemTimes busy sample,
  physical and commit headroom via GetPerformanceInfo, current process
  handle count and host thread count, current Job active-process limit and
  accounting when queryable. A Windows active-process Job limit is **not**
  a thread limit. Nested parent Jobs, exact current Job memory usage,
  Windows CPU-rate hard limits, and external concurrent allocations need
  more native verification; they do not justify raising admission.
- Probe cancellation prevents sample completion after cancellation and
  never executes a command. The probe is only compiled by tests.
- Tests exercise exact mount mapping/ancestor limits, zero headroom,
  cancellation and real native pressure on Linux/Windows. Existing
  ignored standard-account scrollback proof also calls the probe.

## Why not replace 16 with a free-RAM number?

The active path creates two pipe reader threads per child and one 50ms
polling reaper per child. Each owns bounded output, potentially private
disk scrollback, pipe/Job resources and native process ownership. A
free-memory calculation cannot bound thread/FD allocation across these
workers, or guarantee that authorized OS-user descendants stay within a
budget. A guessed large cap could make start_process panic on a thread
creation failure after a child is already started, and could starve
existing clients. There is also no general reliable host-wide hard
Windows process/handle quota.

## Proposed production sequence

1. Replace per-child reapers with one condition-driven native ownership
   scheduler; retain exact child mutex and process-group / Job lifecycle.
   Poll only live child handles and signal completion; never forget an
   unconfirmed owned child. Use the same existing cleanup and stop logic.
2. Move the two per-child readers to bounded native I/O workers: Linux
   epoll or equivalent readiness on existing nonblocking pipes, fair
   per-ready-stream byte work and exact EOF/UTF-8 tail handling; Windows
   overlapped pipe I/O plus IOCP, preserving operation lifetime and
   CancelIoEx/Job drain semantics. Keep queues and per-session output
   bounded; archive writes are backpressured and disk capacity managed.
3. Measure actual Agent worker/descriptor/handle/memory costs, use
   process-local reservations before spawning, intersect known cgroup/job
   resource headroom and CPU scheduling capacity, re-check on pressure,
   and reclaim worker reservation only after verified process/pipe cleanup.
   Unknown or incomplete group signals fall back conservatively rather
   than authorizing more concurrency. Explicit busy response before
   spawn, never an implicit delayed command.
4. If a caller wants admission waiting, put it in the existing Cloud
   authenticated request scheduler with a request ID, bounded cooperative
   cancellation, current grant and device generation revalidation right
   before dispatch, and explicit response semantics. An ambiguous spawn
   result is not retried as a new process. Local MCP either submits a
   live request or receives explicit busy; it must not receive a PID
   for a command not started. No privilege or command policy change.
5. Before raising concurrency, run actual ordinary Linux/Windows
   workloads of mixed idle shells, output bursts and short commands;
   same-host before/after latency, P95, peak RSS/threads/FD/handle and
   call fairness; constrained cgroup pids/memory and Job active-process
   tests; concurrent cancellation/disconnect, descendants cleanup, and
   partial read EOF. Verify no lost output/ownership or process start
   after revocation.

A complete event-driven backend requires separate native implementation
and regression work; the test-only probe here is not a release-ready
admission replacement.

