# Content search optimization (2026-12-24)

The production candidate changes only the content matching scan in `src/search.rs`: literal-like default queries get a whole-file negative prefilter; sparse nonempty line-local literals map matches to original line numbers and fall back to the original per-line scan for dense hits. No path/authorization changes. Anchored/complex regular expressions retain their existing scan.

Frozen upstream: Desktop Commander MCP v0.3.9, `f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`. Tests use synthetic data; direct handler measurements are not WAN or relay round trips.

- [First same-host comparison](https://github.com/hctty27/ai-commander/actions/runs/51530084106) (Intel Xeon 6973P-C, four CPUs): 9/9 tests, 648 exact-result searches. Baseline `b2cb80d` / candidate `6b18db3` / frozen upstream p50 ms: small literal 13.854 / 14.067 / 10.264; small default 23.724 / 14.004 / 9.947; large sparse literal 32.206 / 21.621 / 7.518; large sparse default 32.171 / 18.500 / 7.415; anchored complex 31.879 / 32.063 / 7.609; dense literal 4.566 / 4.516 / 7.540.
- [Same-host threshold re-test](https://github.com/hctty27/ai-commander/actions/runs/51531101376) (AMD EPYC 9V74, four CPUs, 72 observations per workload/version, 1080 total). Baseline / candidate / 8 KiB threshold p50/p95 ms: small literal 27.290/27.689, 27.199/27.665, 27.345/27.652; small default 37.314/40.984, 24.303/27.721, 24.081/27.487; large sparse literal 39.434/39.938, 22.000/22.520, 22.013/25.344; large sparse default 39.332/39.780, 22.007/22.258, 22.060/25.529; dense literal 4.810/4.985, 4.835/5.033, 4.835/5.026.

Decision: retain `6b18db3`, not the threshold change. The small explicit literal regression of the first run did not reproduce. The threshold worsened tail latency in the large-file re-test. The original remains faster on several workloads, so these results establish targeted gains, not universal superiority.
