# Content search optimization (2026-12-24)

The production candidate changes only the content matching scan in `src/search.rs`: literal-like default queries get a whole-file negative prefilter; sparse nonempty line-local literals map matches to original line numbers and fall back to the original per-line scan for dense hits. No path/authorization changes. Anchored/complex regular expressions retain their existing scan.

Frozen upstream: Desktop Commander MCP v0.3.9, `f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`. Tests use synthetic data; direct handler measurements are not WAN or relay round trips.

- [First same-host comparison](https://github.com/hctty27/ai-commander/actions/runs/51530084106) (Intel Xeon 6973P-C, four CPUs): 9/9 tests, 648 exact-result searches. Baseline `b2cb80d` / candidate `6b18db3` / frozen upstream p50 ms: small literal 13.854 / 14.067 / 10.264; small default 23.724 / 14.004 / 9.947; large sparse literal 32.206 / 21.621 / 7.518; large sparse default 32.171 / 18.500 / 7.415; anchored complex 31.879 / 32.063 / 7.609; dense literal 4.566 / 4.516 / 7.540.
- [Same-host threshold re-test](https://github.com/hctty27/ai-commander/actions/runs/51531101376) (AMD EPYC 9V74, four CPUs, 72 observations per workload/version, 1080 total). Baseline / candidate / 8 KiB threshold p50/p95 ms: small literal 27.290/27.689, 27.199/27.665, 27.345/27.652; small default 37.314/40.984, 24.303/27.721, 24.081/27.487; large sparse literal 39.434/39.938, 22.000/22.520, 22.013/25.344; large sparse default 39.332/39.780, 22.007/22.258, 22.060/25.529; dense literal 4.810/4.985, 4.835/5.033, 4.835/5.026.

Decision: retain `6b18db3`, not the threshold change. The small explicit literal regression of the first run did not reproduce. The threshold worsened tail latency in the large-file re-test. The original remains faster on several workloads, so these results establish targeted gains, not universal superiority.

## Strict anchored literal follow-up

Baseline: `c64c143c6f2e291b0c7ce9a7850234a52ad8920c`. This follow-up additionally admits only nonempty regex patterns `^literal$` and `^literal\r?$` when escaping the body leaves it unchanged and the body contains no CR/LF. It uses an optional LF-based multiline matcher with the existing case sensitivity and regex size limit. Compilation failure or any other grammar falls back to the old regex behavior. Dense matches still use the original per-line regex; file validation, matching limits, cancellation checks and output rendering are unchanged.

Reproduction (Linux, Rust 1.91.1, Node 24, rg 15.2.0):
- Build the exact baseline and candidate's existing `performance_driver` example with `cargo build --locked --release --no-default-features --features device-runtime --example performance_driver` in separate target directories. Confirm the two executable SHA-256 values differ. Compile the frozen original at the SHA above using `npm ci --ignore-scripts` and `npx tsc`. Use the existing `tests/performance_benchmark.py` Direct harness (`rust_core` and `upstream_handlers`); it uses synthetic homes, no private credentials or WAN service.
- Generate a disposable allowed tree: all-positive and mixed directories each have 12 files, each 50,000 CRLF lines of `ordinary 1234567`. Insert `AIC_BENCH_NEEDLE_9271` on one-based lines 101, 2201, 27001 and 50000 in every all-positive file and every other mixed file. The negative control searches the all-positive directory for `^AIC_ABSENT_TOKEN\r?$`. Dense control is one file with 96 LF token lines; small control is 400 files with 20 LF lines of `ordinary`, with the token on line 11 in every twentieth file. Use independent allowed subfolders for each workload (three by two nested groups for the 12 files, groups of 20 for the small files).
- Use content search, exact case, no hidden files, `filePattern="*.txt"`, `earlyTermination=false`, `maxResults=128`, `contextLines=0`, timeout 10 s. For large cases use `^AIC_BENCH_NEEDLE_9271\r?$`; use `^AIC_BENCH_NEEDLE_9271$` for dense/small anchored; use explicit literal mode for dense/small nonanchor controls. Poll `get_more_search_results` offset 0 length 512 at 1 ms until completed, and call `stop_search` after each observation. Time start to completed page. Verify each expected filename/line, complete before/after response equality (normalize only random session ID and runtime), and original common metadata and row multiset equality. Original file scheduling differs in some cases, not exact row order. Verify all fixtures' SHA-256 before/after. Warm twice, then record 36 randomized warm samples (seed 20261224) plus 3 fresh initialized process-cold samples per case and engine; OS cache not flushed. Record median and nearest-rank p95 latency and `/proc/PID/status` process RSS/HWM; original ripgrep child memory excluded. Preserve direct local handler/stdio scope, not MCP relay round-trip time.

Local same-host results on Intel Xeon Platinum 8573C, 9 logical CPUs (shared executor activity may affect tails), 425 synthetic files, 21,674,732 bytes, 819 timed eligible observations; all seven workloads passed before/candidate exact response and frozen common-row/metadata checks. All 16 release search unit tests passed, including deterministic span/context/encoding/cancellation regressions.

Warm p50/p95 milliseconds:

| Workload | Exact baseline | Candidate | Frozen original |
| --- | ---: | ---: | ---: |
| Large anchored all-positive | 35.961/50.634 | 16.130/19.410 | 9.773/16.683 |
| Large anchored mixed | 34.579/39.612 | 10.625/12.268 | 9.149/11.524 |
| Large anchored all-negative | 43.726/48.082 | 4.189/6.181 | 8.689/14.933 |
| Dense anchored | 0.792/2.061 | 0.843/1.038 | 8.054/11.687 |
| Dense literal control | 0.772/3.869 | 0.769/1.885 | 8.413/14.232 |
| Small anchored | 4.209/5.804 | 3.218/4.627 | 9.591/16.359 |
| Small literal control | 3.169/4.123 | 3.131/4.491 | 9.613/14.640 |

The large positive/mixed/negative medians improved 55%/69%/90%; frozen remains faster in large positive/mixed. Dense anchored median increased 0.051 ms and small literal-control p95 increased 0.368 ms in this run; no universal improvement or zero-regression claim. Typical warm process RSS baseline 8340 KiB, candidate 7608 KiB, frozen about 94800 KiB (not including ripgrep). No changes to authorization or content/result limits.
