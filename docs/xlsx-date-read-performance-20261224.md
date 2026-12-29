# XLSX date read performance regression and correction (2026-12-24)

The initial date compatibility change at `d3cbe4b` corrected the previously wrong date values, but a [same-host regression run](https://github.com/hctty27/ai-commander/actions/runs/51550752545) showed a material increase in read latency even for the plain numeric sheet. The extra independent ZIP/style/worksheet traversal was unnecessary.

The new candidate reuses the existing validated worksheet layout and retains numeric cell positions, previously decoded raw style hints, and spans of the same bounded immutable XML. It resolves dates only after the selected nonempty range passes the existing limits. Metadata and edit callers do not construct the date index. Actual date styles and cached values remain unchanged; malformed or oversized input still fails under the existing bounds, and no formulas are evaluated.

A [four-way same-host benchmark](https://github.com/hctty27/ai-commander/actions/runs/51553508251) used two 500x24 synthetic sheets, 96 measured samples per engine per workload (1,152 total), AMD EPYC 9V45 four cores. Tested exact optimization `7c2e006`; final `2d2ff20` differs only by rustfmt line wrapping.

| Handler latency ms (P50/P95) | Old production 4527cc3 | Correct d3cbe4b | Optimized correct | Frozen upstream v0.3.9 |
|---|---:|---:|---:|---:|
| Mixed date cells, whole sheet | 38.022/40.695 | 52.435/55.030 | 41.003/43.855 | 45.749/62.826 |
| Plain sheet | 33.064/36.522 | 39.816/43.522 | 30.860/33.024 | 42.162/62.283 |
| Mixed, 20-row page | 36.495/38.931 | 50.436/53.816 | 38.808/45.906 | 41.213/60.800 |

Old production has known incorrect date values, so its mixed-date performance does not establish correct-output superiority. The correct and optimized variants match the frozen ExcelJS complete responses on these fixtures; all 1,152 measured batches were checked. Three focused date tests and actual frozen reference passed, including merged masters, empty ranges, malformed styles/caches and structural/extent validation precedence. Sampled median RSS 4.289–4.293 MiB optimized, 4.152 MiB unoptimized, 236–269 MiB upstream; sampled RSS is not peak allocation. These are local handler measurements, not WAN latency or universal superiority. [Raw benchmark data](https://github.com/hctty27/ai-commander/actions/runs/51553508251/artifacts/17753818731).
