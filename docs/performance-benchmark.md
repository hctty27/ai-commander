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

## v0.5.2 native-path validation measurements

The explicit `bench/v052-agent-native` workflow compares the publisher-signed
v0.5.0 Agent with the candidate in the same Rust 1.91.1 release profile.
Both use actual ordinary-account local MCP, generated files and alternating
three launch pairs with verified output. The timed workload includes 20
read/batch/list/name/content/short-terminal calls and 10 mixed-size content
searches per launch. One second idle CPU and total workload CPU measure only
the Agent process, not terminal children. No cloud/vendor network latency.

Linux native [run 52862588922](https://github.com/hctty27/ai-commander/actions/runs/52862588922)
job 163647660104, artifact 18287042406, source e17ac962b6313a5319c6a6bad5bb15bc7c5c0dce:

| Operation (ms) | v0.5.0 p50/p95 | Candidate p50/p95 |
|---|---:|---:|
| Read 32 lines | 0.365/0.385 | 0.328/0.349 |
| Batch 10 files | 1.809/1.854 | 1.559/1.598 |
| List 100 files | 13.247/13.374 | 10.864/11.077 |
| Exact filename | 1.809/1.868 | 1.615/1.686 |
| Exact content | 2.394/2.571 | 2.217/2.375 |
| Mixed content | 2.726/2.870 | 2.537/2.739 |
| Short terminal | 1.195/1.319 | 1.179/1.236 |

Median workload CPU 490→420ms; idle CPU 0ms sampled in both; working RSS
14.69→10.34MiB and peak 15.82→11.45MiB; startup first read modestly slower
2.333→2.477ms. Linux fresh named path/control checks remain intact:
only duplicate metadata on the same immutable pinned descriptor is reused.
The search buffer allocation hint uses length-relative reserve without
changing bounds or EOF/identity validation.

Separate actual frozen original core-only reference, same runner Intel Xeon
6975P-C, four pinned CPUs, no-egress namespace, Node22.12.0/ripgrep14.1.0,
2,000-file/6,720,550-byte corpus with 25 matches. Original v0.3.9 vs candidate
Rust core p50/p95 ms: read .6023/1.1426 vs .0534/.0724; filename
7.6521/8.4336 vs 5.9810/6.1945; content 9.5269/9.8241 vs 8.7944/9.6321;
terminal 2.0980/2.6386 vs .5558/.6076; settled tree RSS 98.02 vs 4.16MiB;
all three launches accepted 36 searches. Core-only measurements omit the
actual OS-account path guards and remote transport; do not conflate the tables.

Independent matched repeat on AMD EPYC 9V45,
[run 52863744723](https://github.com/hctty27/ai-commander/actions/runs/52863744723)
artifact 18288270826 (source 292d4dd073f6e223c54810868ec5289c89fb83c0):
P50/P95 ms v0.5.0→candidate read .636/.662→.568/.600,
batch 3.547/3.728→3.056/3.191, list 28.765/30.302→24.059/25.100,
filename 3.190/3.360→2.865/3.040, content 3.819/3.998→3.441/3.605,
mixed 5.185/5.790→4.832/5.170, terminal 1.749/2.805→1.697/1.784.
Agent workload CPU 960→820ms; idle CPU sampled 0ms in both; RSS 14.73→10.37MiB
and peak 15.72→11.25MiB; validated first-read startup 3.090→3.383ms.
Core-only frozen upstream p50/p95→candidate: read .7224/.9806→.1086/.1302,
filename 9.867/16.3885→6.4196/6.8162, content 12.5703/14.8387→8.2728/10.0688,
terminal 3.4693/4.7871→.5845/.9831; RSS 98.09→4.16MiB. All semantic
checks passed, independent of the first runner. Compare within pairs only.

### Rejected Windows path-worker trial

Run [52864968101](https://github.com/hctty27/ai-commander/actions/runs/52864968101), head `973aadda118f036f68ead226cfbf037a4acceb60`, compared the signed Windows v0.5.0 release with a trial that parallelized the already-fresh cwd/home path checks. Both ran three launches with 20 measured rounds; the standard-account fixture used explicit native cmd.exe echo and verified exit status. Default PowerShell did not complete within 10 seconds in two prior signed-baseline fixture runs, so no PowerShell latency claim is made. Windows results, in milliseconds (P50 / P95):

| Operation | Signed v0.5.0 | Trial |
| --- | ---: | ---: |
| Read file | 1.087 / 1.147 | 1.122 / 1.243 |
| Batch read | 4.841 / 4.964 | 4.825 / 5.001 |
| List directory | 3.473 / 3.679 | 3.527 / 3.702 |
| Filename search | 4.765 / 4.992 | 4.904 / 5.125 |
| Content search | 7.497 / 8.089 | 7.561 / 8.205 |
| Mixed content search | 6.132 / 6.331 | 6.248 / 6.578 |
| Short cmd terminal | 20.360 / 27.643 | 23.345 / 26.306 |

Process CPU was 1031.25→843.75 ms, idle CPU zero for both, working set 12.05→11.98 MiB, peak 14.27→14.86 MiB, startup 42.26→78.00 ms. The trial was rejected: lower CPU did not compensate for worse latency or startup, so the Windows-specific path-worker change is removed. Only the shared buffer correction remains under evaluation; it must not be represented as a demonstrated Windows speedup.

The same run independently reproduced Linux native latency improvements (read 0.843/0.872→0.728/0.757 ms, batch 4.746/4.837→3.956/4.065, directory list 38.269/38.676→30.653/31.173, filename 4.251/4.352→3.643/3.787, content 4.959/5.116→4.356/4.569, mixed 6.377/7.033→5.750/6.257, short terminal 1.984/2.557→1.914/1.954). CPU 1260→1040 ms, working set 14.71→10.36 MiB, peak 15.82→11.19 MiB; idle CPU zero. Startup 2.849→3.067 ms (slightly slower). Linux source did not change in the trial correction.

### Windows no-change conclusion after rejecting the trial

On [run 52865955739](https://github.com/hctty27/ai-commander/actions/runs/52865955739), head `1d8cbe08a8a93439026d1fc8b9980316f35afb4d`, the Windows-specific change was fully reverted; only the shared buffer correction remained in the native Windows runtime. Signed Windows v0.5.0 vs candidate P50/P95 (ms): read 1.079/1.215→1.096/1.203, batch 4.830/5.023→4.800/5.001, directory 3.465/3.675→3.523/3.666, filename 4.805/5.107→4.904/5.163, content 7.531/8.152→7.573/8.155, mixed 6.151/6.340→6.208/6.457, short terminal 24.110/27.607→24.595/27.809. Process CPU 984.375→1296.875 ms, RSS 11.93→12.15 MiB; idle CPU remained zero. These data do not demonstrate a benefit from the shared buffer correction, so it is also removed. Final product source change is Linux-only; Windows does not need a new release. Linux native retest is required against that reduced patch.

### Final Linux-only runtime result

The final product source is `src/os_user_path_unix.rs` only. On [run 52866677557](https://github.com/hctty27/ai-commander/actions/runs/52866677557), head `7b0fbb05e2efdec84e0701feed235c7b259252cf`, the signed Linux v0.5.0 and candidate were compared on one Intel Xeon 6975P-C host, three launches with 20 warm measured rounds each.

| Native operation | Signed v0.5.0 P50/P95 (ms) | Linux candidate P50/P95 (ms) |
| --- | ---: | ---: |
| Read file | 0.370 / 0.399 | 0.332 / 0.361 |
| Batch read | 1.835 / 1.890 | 1.580 / 1.636 |
| List directory | 13.447 / 13.626 | 11.004 / 11.095 |
| Filename search | 1.870 / 1.973 | 1.665 / 1.741 |
| Content search | 2.470 / 2.581 | 2.273 / 2.372 |
| Mixed content search | 2.920 / 3.099 | 2.688 / 2.922 |
| Short terminal | 1.337 / 1.425 | 1.317 / 1.514 |

Workload CPU 510→440 ms, RSS 14.70→10.26 MiB, peak 15.95→11.38 MiB; idle CPU zero for both. Startup 1.896→2.095 ms and terminal P95 slightly slower. Actual ordinary-user Windows on the same run passed with unchanged runtime code, so no Windows improvement or release is claimed. A separate frozen DesktopCommanderMCP v0.3.9 core comparison gave read 0.735/1.134→0.071/0.090 ms, filename 7.989/9.433→6.079/6.401 ms, content 9.801/11.376→8.910/10.007 ms, terminal 2.140/2.777→0.578/0.788 ms and settled process-tree RSS 97.78→3.96 MiB. Core excludes the remote network and full production guards.

Evidence: [native CI 52866684586](https://github.com/hctty27/ai-commander/actions/runs/52866684586) and [component compatibility rehearsal 52866684698](https://github.com/hctty27/ai-commander/actions/runs/52866684698). The temporary branch-specific benchmark workflow used to obtain these measurements was restored byte-for-byte to the pre-task workflow; the reusable harness remains. The historical run links retain the exact trial definitions, artifacts, and frozen original reference.
