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
* Eight warm reads and three warm invocations of each remaining operation per launch, then 120 reads, 12 unique filename searches, 12 complete content searches, 30 fresh short process launches/output verifications. Total samples in each target: 360, 36, 36 and 90.
* 2,000 deterministic text files in nested directories, total bytes reported, 25 unique literal content matches. Searches use identical filter/result bound, literal pattern, case policy and completed result verification; full search includes paging, polling and session cleanup. A timed-out/partial/truncated result is NOT valid.
* Parent-monotonic wall p50/p95 (nearest-rank p95), min/max/mean. Direct driver and original wrapper also record per-read service-side duration, distinct from parent pipe wall time. Apparent content-search MiB/s is corpus size divided by complete warm search wall time, not storage bandwidth.
* Median after-warmup and after-work process-tree RSS across three runs. RSS sums the live children and root(s), so shared mappings can count twice. This is a settled footprint, not peak memory.
* No external network during execution; Linux isolated namespace has only loopback. The upstream telemetry opt-out and private HOME are also explicit. The Python controller and both implementations run as an ordinary user, not root.
* The first full-run benchmark at 24 searches/type was stopped by the Rust retained-search capacity limit (see [run 51515832394](https://github.com/hctty27/ai-commander/actions/runs/51515832394)): 32 completed/stopped searches were still retained, and the 33rd was refused. The original retains complete results as well, but does not have the same total-session cap. The revision deliberately measures successful common latency workloads within 30 searches per launch (including warmups), then runs up to six further exact-name searches as an explicit capacity probe. This probe reports actual completed count and a documented cap refusal, with no retry. A cap refusal is not a passed search or a latency sample. All other search errors invalidate the run.
* Only after **all semantic checks** pass (apart from a separately recorded capacity refusal) is a summary emitted. Keep raw data and machine metadata; do not silently discard slow samples. A run with semantic differences is invalid; diagnose that difference before comparing throughput.

## How to run

GitHub Actions: the dedicated `Device performance baseline (synthetic)` workflow runs on `bench/**` branches or by manual dispatch. Its `device-performance-baseline` artifact contains raw samples, machine metadata, JSON summary and a compact Markdown table. It does not change or deploy production code, nor does it gate the existing functional suite.

For reproducing locally on Linux, follow the workflow: build the pinned exact upstream with its lockfile, compile release/musl Rust `agent`, `server`, and `performance_driver`, install Node 22 and ripgrep, and invoke `tests/performance_benchmark.py` only inside a new no-egress network namespace. The workflow explicitly brings up loopback and drops to the unprivileged runner before executing user code. Set no real account secrets. Keep the generated fixtures private and ephemeral.

The harness intentionally measures a common, small subset. PDF/DOCX/XLSX performance, concurrent load, one-time review paths, remote device reconnect/startup, Windows and the CentOS 7 compatibility gate need their own matched scenarios. No optimization should be chosen from language/runtime assumptions alone; use repeated results, investigate slower paths, then re-run the baseline on the candidate commit without reducing safety or workload.

### Windows local stdio (separate from the Linux driver)

From `agent/`, build `cargo build --locked --release --bin agent` and run `python -I tests/windows_mcp_benchmark.py --rounds 15 --check`. This runs the real `agent mcp` with `--allow-dir` scoped to a temporary directory, using the current ordinary Windows account and its normal local configuration. The fixture expects a read limit of at least 40 lines. No cloud or upstream process is involved.

One warm-up per case is excluded. The script checks the returned lines, all ten batch payloads and the exact 100-file listing before counting samples. It prints JSON with startup time, peak process working set, raw round trips and medians. Omit `--check` to measure without enforcing the local 3/10/20 ms median targets. These are not cross-machine CI limits.

### Before/after runtime optimization experiment

This isolated branch retains the already-tested search admission fix. The pre-optimization driver is compiled from exact commit `09016247aef42b50905ec8141ad411f386dd8279`, copied to its own location, and compared with the candidate and frozen upstream on the **same runner / same fixture / interleaved launch order**. No vendor WAN benchmark is implied.

Initial same-CPU pair found 58.00ms vs 22.03ms content search p50, and 5.54ms vs 4.26ms terminal p50. For literal searches only, a negative full-file match of the already-compiled escaped literal regex can safely skip materializing and scanning individual lines. Positive scans retain the old line-by-line result logic, permissions, file limits, deadlines, context and paging. Explicit cancellation/deadline is checked immediately before and after the bounded prefilter. Arbitrary regex is excluded (line anchors etc. cannot be prefiltered this way).

Terminal reader previously incurred a fixed 5ms sleep whenever the nonblocking pipe initially had no data. A `poll(POLLIN,5)` wait retains the closure check interval but wakes immediately on output/EOF. Actual nonblocking reads, HUP-to-EOF, UTF-8 decoding, error handling, closing bound and output buffer/cursor semantics are unchanged. No permission check is altered.

A separate, diagnostic-only `strace -f -c` run reports syscall aggregates for eight matched content scans and twenty fixed-command terminal starts per build. Tracing changes timing; those times are NOT comparable with untraced latency samples. The actual relay startup was SIGSEGV on isolated Azure Linux runners despite successful legacy CI; a bounded strace reproducer logs sanitized syscall tails under the same unprivileged UID, synthetic auth and isolated network. The diagnostic worker-stack test is not production configuration. Direct measurements remain valid if local transport is incomplete; do not assert end-to-end superiority.

First same-run comparison (51519186173) proved the literal prefilter cut content p50 58.891ms to 44.225ms, but still lagged upstream 22.743ms. Syscall aggregates reported ~147,600 reads across eight corpus scans. The validated metadata length now supplies a bounded allocation hint to reduce repeated small reads/reallocations. The actual read remains limited to max+1, complete EOF handling and regular-file/no-follow validation remain unchanged. The test verifies empty/exact/oversized/symlink cases.

The readiness poll improved terminal p50 from 5.531ms to 0.910ms (upstream 4.275ms), but p95 grew from 5.611ms to 26.076ms. EOF wakeup can race leader reaping before the existing 25ms fallback interval. A single 5ms observation window after both readers close uses at most 1ms waiting intervals, then resumes the 25ms interval even if the process keeps running. It does not extend caller deadlines, guess process status or signal another PID. A deterministic test verifies the short window and normal interval.


Verified second runtime comparison: [run 51520505247](https://github.com/hctty27/ai-commander/actions/runs/51520505247), artifact 17741059010, AMD EPYC 9V74 two pinned CPUs. Three launches each; before admission-only / optimized / frozen Node upstream p50,p95 ms: content 65.608,81.437 / 33.648,44.197 / 24.958,27.806; terminal 5.581,6.762 / 1.849,1.956 / 4.492,6.310; exact filename 12.997,16.198 / 13.036,18.010 / 11.789,13.006; small read 0.0989,0.1329 / 0.1351,0.1735 / 1.2456,2.4414. Startup-to-first-read 1.878 / 1.708 / 405.574 ms and warm RSS 3.82 / 3.62 / 99.21 MiB. Each launch completed 36 searches without refusal. Eight content scans yielded 147488 -> 33812 read syscalls in separate strace diagnostics. Focused CI run 51521086454 passed 8 search + 6 terminal tests at matching formatted source 13c87563. Content search remains slower than original; filename p95 variation remains slower; small reads remain faster than original but should be watched. Isolated loopback startup SIGSEGV remains a diagnostic issue, not a WAN comparison. Separate transport diagnostic continues; actual production service unchanged.
