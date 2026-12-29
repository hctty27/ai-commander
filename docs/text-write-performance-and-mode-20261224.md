# Text writes and edits: parity and measured performance (2026-12-24)

The [same-host benchmark](https://github.com/hctty27/ai-commander/actions/runs/51556777429) compared `84f6f66` against frozen DesktopCommanderMCP v0.3.9 (`f293ae3f`), AMD EPYC 7763 four CPUs, ext4, 128 measurements per engine per workload (1,280 successful operations), fresh synthetic LF/CRLF/CJK files per operation, restricted 0600 mode. Every measured response and resulting byte sequence matched; rejected count and implicit overwrite probes preserved bytes and mode, but the original and Rust error flags differ. These are local handler measurements, not WAN latency.

| Handler P50/P95 (ms) | AI Commander | Frozen original |
|---|---:|---:|
| Small rewrite | 0.496/0.648 | 0.645/0.872 |
| 409.5 KB rewrite | 1.944/2.285 | 5.143/5.500 |
| Large append | 1.237/1.538 | 0.461/0.605 |
| Small edit | 0.571/0.776 | 1.351/1.624 |
| Large edit | 1.924/2.422 | 7.115/9.391 |

Sampled RSS median range: Rust 2.92–2.93 MiB; original 94.7–131.2 MiB. The Rust append path rewrites the bounded file with fsync and atomic rename while the original appends in place. Do not equate these durability semantics or remove atomicity for speed. [Raw data](https://github.com/hctty27/ai-commander/actions/runs/51556777429/artifacts/17756502301).

The same test found that rewriting/appending an existing 0640 text file used to leave 0600, unlike upstream. The [focused correction](https://github.com/hctty27/ai-commander/actions/runs/51558229112) passed actual native MCP and direct executor tests: existing ordinary mode 0640/0600 retained for same-owner/group atomic replacement; new files stay 0600, privilege bits not copied, existing symlink rejection and atomic hardlink-alias behavior unchanged. A real cross-group test retained private 0600 instead of propagating old permissions to a new group, and stale-inode/mode checks reject unverified mode propagation. The checks are not a conditional rename or complete TOCTOU elimination; the existing rename and permission policies are otherwise unchanged. Exact tested core `def554e`; final `756adee` only applies rustfmt to test code. [Focused artifact](https://github.com/hctty27/ai-commander/actions/runs/51558229112/artifacts/17755858582).
