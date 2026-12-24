# Reproducible same-machine Desktop Commander device benchmark

This is a measurement harness, not an optimization or an assertion that Rust is faster. The original public device/local code is pinned at `f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4` (v0.3.9). The proprietary vendor relay is not available in that source tree, and is never contacted. The benchmark has no production credentials and may neither read a user's files nor be used as a general-purpose device client.

## Targets and fair comparison boundaries

| Target | What is included |
|---|---|
| `rust_core` | Actual Rust device `Executor` with the ordinary capability-limited root, production release/musl build, plus a benchmark JSON-lines driver. |
| `upstream_handlers` | Actual pinned Node file/search/process handlers with original config manager and original command policy, plus the same small JSON-lines driver. |
| `rust_loopback_mcp` | Actual Rust relay and independently paired real agent over private loopback HTTP/WebSocket MCP with generated, disposable credentials and no public endpoint. Client wall time includes MCP, relay, device, and any deferred result retrieval. |
| `upstream_device_stdio` | Original remote-device `DesktopCommanderIntegration`, actual SDK stdio transport and original child server. No original remote channel, OAuth or vendor-hosted relay. |

Compare **core to core** for engine behavior. The two transport modes are separate diagnostic observations, not an apples-to-apples full remote comparison: the Rust mode includes a local relay, the upstream mode only the original device's internal stdio hop. Do not extrapolate these figures to vendor/cloud latency, real WAN throughput, user account security, old-kernel performance, or full platform parity. For those comparisons, use independent real-device tests with matched network conditions. The benchmark does not weaken either program's file/command policies. The exact single benign command is preapproved in the Rust locally initialized fixture; no arbitrary user commands are allowed.

## Controls and results

* One Linux runner, same CPU affinity (up to four available CPUs), same generated absolute paths and warm FS cache, one target at a time.
* Unmodified original checkout and lock file; original Node 22, GitHub runner metadata, actual system ripgrep. Rust uses 1.91.1 static release build matching deployed architecture.
* Three separate process launches per target, fresh disposable HOME and database, rotating/reversing order.
* Every launch measures ready and process spawn → first **validated** 32-line read; for Rust loopback this includes synthetic local pairing. Do not equate that startup number with the original's omitted vendor authentication flow.
* Eight warm reads and three warm invocations of each remaining operation per launch, then 120 reads, 24 unique filename searches, 24 complete content searches, 30 fresh short process launches/output verifications. Total samples in each target: 360, 72, 72 and 90.
* 2,000 deterministic text files in nested directories, total bytes reported, 25 unique literal content matches. Searches use identical filter/result bound, literal pattern, case policy and completed result verification; full search includes paging, polling and session cleanup. A timed-out/partial/truncated result is NOT valid.
* Parent-monotonic wall p50/p95 (nearest-rank p95), min/max/mean. Direct driver and original wrapper also record per-read service-side duration, distinct from parent pipe wall time. Apparent content-search MiB/s is corpus size divided by complete warm search wall time, not storage bandwidth.
* Median after-warmup and after-work process-tree RSS across three runs. RSS sums the live children and root(s), so shared mappings can count twice. This is a settled footprint, not peak memory.
* No external network during execution; Linux isolated namespace has only loopback. The upstream telemetry opt-out and private HOME are also explicit. The Python controller and both implementations run as an ordinary user, not root.
* Only after **all semantic checks** pass is a summary emitted. Keep raw data and machine metadata; do not silently discard slow samples. A run with semantic differences is invalid; diagnose that difference before comparing throughput.

## How to run

GitHub Actions: the dedicated `Device performance baseline (synthetic)` workflow runs on `bench/**` branches or by manual dispatch. Its `device-performance-baseline` artifact contains raw samples, machine metadata, JSON summary and a compact Markdown table. It does not change or deploy production code, nor does it gate the existing functional suite.

For reproducing locally on Linux, follow the workflow: build the pinned exact upstream with its lockfile, compile release/musl Rust `agent`, `server`, and `performance_driver`, install Node 22 and ripgrep, and invoke `tests/performance_benchmark.py` only inside a new no-egress network namespace. The workflow explicitly brings up loopback and drops to the unprivileged runner before executing user code. Set no real account secrets. Keep the generated fixtures private and ephemeral.

The harness intentionally measures a common, small subset. PDF/DOCX/XLSX performance, concurrent load, one-time review paths, remote device reconnect/startup, Windows and the CentOS 7 compatibility gate need their own matched scenarios. No optimization should be chosen from language/runtime assumptions alone; use repeated results, investigate slower paths, then re-run the baseline on the candidate commit without reducing safety or workload.
