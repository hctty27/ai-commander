# Linux Agent v0.5.1

- Optimize native Linux path resolution, reducing both warm file operation latency and working-set memory while retaining the same current-account permission and path identity checks.
- A same-host signed v0.5.0 baseline comparison (three launches, 20 warm measured rounds each) measured P50 improvements of 10.3% for reads, 13.9% for batch reads, 18.2% for directory listing, 11.0% for filename search and 8.0% for content search. Settled RSS decreased from 14.70 to 10.26 MiB and peak RSS from 15.95 to 11.38 MiB. Startup and short terminal P95 were slightly slower; this is native local latency, not Internet or relay throughput. See [full measurements](../performance-benchmark.md#final-linux-only-runtime-result).
- Retain the existing stopped-upgrade receipt and pairing validation, accepting the exact publisher-signed Linux v0.5.0 source alongside all previously admitted historical sources. Native compatibility regression tests verify root and ordinary-user stopped upgrades and reject a mismatched source.

Linux-only independent release. Windows Agent remains v0.5.0; Cloud has its own release and activation process. Existing installations and pairings are not changed by package publication.
