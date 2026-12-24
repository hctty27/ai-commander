# Mixed batch file reads: 2026-12-24

A dedicated [same-host benchmark](https://github.com/hctty27/ai-commander/actions/runs/51547589070) compared production base `4527cc33a26af7f61d319e59fee8a7801ae6ef5b` with frozen DesktopCommanderMCP v0.3.9 `f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`.

The reproducible isolated test-only commit is [67209d5](https://github.com/hctty27/ai-commander/commit/67209d5019a2bcc61ae1565bb258c182aa12d00f). Ten synthetic files per request: six UTF-8 text, Markdown, JSON, CSV, log and source files; two XLSX files; two PNG images. 274,388 input bytes; 302,462 output bytes. Each engine: 160 measured batches, plus 12 warm-ups; validate individual content, order, type, image bytes, and exact full response. Intel Xeon 6975P-C, four CPUs.

| Metric | Rust | Frozen upstream |
|---|---:|---:|
| Handler P50 (ms) | 6.9508 | 8.0391 |
| Handler P95 (ms) | 7.5497 | 14.5057 |
| Local driver roundtrip P50 (ms) | 8.5049 | 10.5101 |
| Local driver roundtrip P95 (ms) | 9.1636 | 17.2335 |
| Warm RSS median (MiB) | 3.566 | 129.916 |
| Sampled RSS median (MiB) | 3.678 | 146.461 |
| Sampled RSS max (MiB) | 3.707 | 155.402 |

All 320 measured batches and warm-ups passed exact-response checks. Handler P95 was 48% lower, and sampled RSS median 97.5% lower. Measurements exclude public network latency and do not establish a maximum instantaneous memory footprint or global superiority. The benchmark fixture is synthetic and the production-base results do not measure later candidate date/timing changes. No runtime performance changes were warranted by this comparison. [Raw artifact](https://github.com/hctty27/ai-commander/actions/runs/51547589070/artifacts/17752191551).
