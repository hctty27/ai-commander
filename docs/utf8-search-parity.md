# UTF-8 BOM and Unicode search context parity

Baseline: exact fourteenth integration `ea16ba2de20ec4c69cb529722b8e7db35402cadc`, verified static agent/server from CI 51669413398 (outer archive and inner SHA-256 manifests checked). Reference: frozen public DesktopCommanderMCP v0.3.9 source `f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`, compiled with its npm lock and TypeScript; actual search handlers using their supported system-ripgrep fallback (local ripgrep 15.2.0).

Synthetic MCP fixtures confirmed three concrete mismatches, after excluding only run-specific session ID, runtime and temporary-root path:
* UTF-8 BOM + `^needle` and `^中文`: reference returns one first-line match and following context each; baseline returns zero matches.
* Context rows: reference uses ECMAScript trim (strips surrounding U+FEFF, keeps U+0085); baseline used Rust trim and had the opposite outcome.
* Seven other valid cases were already exact: plain UTF-8 anchor, BOM literal, BOM-only, internal FEFF anchor/literal, UTF-16LE and UTF-16BE. Four binary/invalid no-BOM and BOM cases remained skipped despite the reference finding ASCII; this established restrictive behavior is unchanged.

The candidate strips one UTF-8 byte-order mark in the borrowed **search** view, only after the existing NUL check, and retains strict UTF-8 validation. It preserves all interior FEFF and leaves `read_file` and file bytes untouched. Text context uses the same ECMAScript whitespace set as the existing DOCX/terminal renderers, not an alternate Unicode case/regex engine; matched text remains unchanged. Input/decoded limits, capability authorization, traversal and other search semantics are unchanged.

Focused checks compare actual complete search pages to the frozen original, preserve all source bytes, verify `read_file` retains its BOM, deny outside-root access and reject an over-limit source even if removing the BOM would reduce the payload. Existing UTF-16 and search-page regression suites accompany the native test. No original-hosted service or Windows runtime claim; the tested Linux relay/agent uses only throwaway synthetic data.
