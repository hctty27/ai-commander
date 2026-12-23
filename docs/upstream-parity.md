# Desktop Commander → AI Commander parity baseline

Source inspected: DesktopCommanderMCP v0.3.9, commit `f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`, MIT: https://github.com/wonderwhy-er/DesktopCommanderMCP/tree/f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4 . Remote hosted manifest/docs commit `5e82f45f26433ecc9071ac048cd27b20d70bb2b7`: https://github.com/desktop-commander/remote-desktop-commander/tree/5e82f45f26433ecc9071ac048cd27b20d70bb2b7 . Hosted service implementation is not open source; independently implement equivalent behavior. Preserve public tool names/argument/result semantics, including special file formats, error messages where meaningful, status transitions, security checks and UI workflow. No invented functionality or hidden vendor impersonation.

## Public remote tool inventory (33 names from connected tool surface + documented ping)

Statuses are not a release claim. `preview` means only the explicitly implemented subset in this milestone; `pending` means not exposed until real implementation and tests pass.

| Tool | Status | Required original behavior |
|---|---|---|
| list_devices | preview | Paired devices, names, IDs, status, version, selection guidance |
| who_am_i | preview | Authenticated account identity (local test owner only) |
| get_config | preview | Allowed directories, blocked commands, file limits and other agent settings |
| read_file | preview | Text, offset/tail/length, URL, PDF/image/Word/Excel handling and UI metadata |
| read_multiple_files | preview | Per-file content or error with batch limits |
| list_directory | preview | Depth, type, stable listing, preview metadata |
| get_file_info | preview | Size, timestamps, type and format-specific details |
| list_remote_tool_calls | preview | Own-device tool history and status; read-only audit excerpts |
| get_tool_result | preview | Result retrieval, ownership and expiry |
| start_search | preview | Filename/content async searches |
| get_more_search_results | preview | Paged/session search results |
| stop_search | preview | Cancellation |
| list_searches | preview | Active search sessions |
| write_file | preview | Rewrite/append, file formats, limits and permission |
| write_pdf | preview | Markdown / page operations |
| edit_block | preview | Exact targeted edit, replacements/range, structured formats |
| move_file | preview | Move or rename |
| create_directory | preview | Authorized directory creation |
| start_process | preview | Shell session, timeout, original local review/blocklist |
| read_process_output | preview | Pid, output offset/tail, length, timeout |
| interact_with_process | preview | Input, prompt detection, timeout |
| list_sessions | preview | Running session list |
| force_terminate | preview | Terminate owned process session |
| list_processes | preview | System process metadata |
| kill_process | preview | Scope and validate PID, protect agent |
| review_device_call | preview | Original local review / one-time approvals; no server bypass |
| shutdown | preview | Graceful shutdown of selected authorized device |
| ping | preview | Documented probe |
| set_config_value | preview | Settings update, local security policy |
| get_recent_tool_calls | preview | Recent tool history |
| get_usage_stats | preview | Actual local usage statistics |
| search_remote_support | preview | Equivalent support docs for our own service (not vendor-private support) |
| read_remote_support_article | preview | Read matching support documentation |
| report_remote_support_outcome | preview | Equivalent feedback flow |

Upstream npm local-only tools and frontend resources are additionally inventoried in `upstream-local-tools.txt` and `upstream-ui-resources.txt`. Original local tool implementations include feedback, prompt library and MCP app resources; preserve these when they are part of the documented remote experience, without adding unrelated functions.

## Remote workflows

| Original workflow | Milestone status |
|---|---|
| OAuth device code + browser verification | Local device-code flow; test owner bearer approves, real browser login/OAuth pending |
| Connect ChatGPT/Claude/Codex via remote MCP HTTP and OAuth | Local Streamable HTTP via official Rust SDK with resource discovery and introspected OAuth tokens tested using mock issuer; actual independent local authorization server and token lifecycle tested; Google/email login, client registration and actual clients pending |
| Persistent identity, restart/revoke, logout | SQLite device identity and revocation; private agent session, restart tested; OAuth expiry/rotation/logout pending |
| Dashboard account, devices, connect instructions, revoke, online status | Embedded loopback dashboard with test owner sign-in, pairing identity confirmation, devices/status/disconnect/revoke, endpoint instructions and exact-call review; production auth and full parity pending |
| Device outbound private transport, heartbeat, reconnection | Dedicated loopback websocket; secure TLS and reconnect/persistence pending |
| Original terminal/files/search, rich documents, settings and approvals | See inventory; must complete, compare fixtures and verify original behavior before release |
| Old Linux | Static musl build target; genuine old-kernel VM verification pending |

## First acceptance gate

A separate agent process with a synthetic fixture pairs using PKCE, authenticates to relay, receives a real MCP read call through rmcp, rejects unauthenticated calls, invalid pairing proof, path escape and wrong-device calls; records outcome without secrets; owner can revoke device, close socket and deny future reads. Only test locally, never point this preview at production. Production public endpoint stays disabled until real OAuth resource/audience validation, durable state, authorization review, secure transport and target OS/client tests pass.

## Milestone 2026-12-23

Initial local isolated smoke test passed 20 assertions through actual separate relay and agent processes (Rust 1.91.1, Debian 13 modern kernel). Authenticated official Rust SDK MCP round-trip read of a fixture, negative-offset tail, unauthorized owner / token scope, wrong verifier, one-time code replay, traversal and external symlink denial, offline-device denial, revocation and transport close, and secret-free audit. No hosted ChatGPT OAuth or CentOS 7 VM test yet; no production deployment.

Second milestone: 39 end-to-end checks plus 1 Rust unit test passed. 21 tool names now have a local preview implementation. Text rewrite/append/exact edit/create/move work only after local opt-in; rich file formats, preservation semantics, original process review policy and full system process control remain pending. Process preview only executes exact locally preauthorized commands, and handles owned sessions; search supports bounded async filename/content matching, glob filters, paging and cancellation, not yet all original ripgrep/rich-document behaviors. No external listener, hosted OAuth, production persistence, UI, real old-kernel certification or deployment.

Third milestone: 46 end-to-end checks and one unit test passed. SQLite and secret-file state survive actual relay and agent process restarts, preserve device ID, retain the audit and reject a revoked stored credential after restart. Database and credential modes 0600 validated. Production OAuth/TLS and UI are not yet implemented.

Fourth milestone: all 34 original public tool names have a functioning local preview path, tested with real MCP calls. Includes durable deferred call IDs/outcomes, uncertain-call non-replay on restart, one-time owner review (still enforces local device policy), ping and shutdown, bounded local process listing and owned-session termination, local usage/history, non-security configuration subset, independent support case workflow, basic PDF generation/deletion/flat-page insertion/import, text PDF/DOCX/XLSX and image content read, typed Excel range and mixed-file reads. This does **not** mean full parity: full rich Markdown/CJK PDF, structured-format editing, URL reads, advanced search, arbitrary system process control under original approvals, complete config and OAuth/device scopes, original UI and actual target legacy kernel/client checks remain pending. Support articles are independent and never sent to vendor.

Fourth milestone final local validation (2026-12-23): `cargo fmt --check`, `cargo build --locked`, **89 real integration assertions**, and 1 Rust unit test passed on modern Debian. Tool manifest exact-set test confirms all 34 public reference names and no unrelated tool additions. Tests cover 500 ms deferred calls, exact one-time review and cancellation, real owner-side result lookup, durable interrupted-call marker, process-group cleanup, history/support persistence, actual PDF generation/deletion/insertion/import, real XLSX range, DOCX text extraction, MCP image data, mixed-file response, restart and revocation. Latest static CI still needs checking; old Linux and host-specific client integration were not tested.

Fifth milestone: local management dashboard served from embedded assets; test owner credential stays in page memory. Owner-protected identity verification and pending-review endpoints; exact device and call arguments, one-time Run/Cancel, online/offline list and disconnect/revoke controls. CSP and no-store for assets. 101 integration assertions plus one Rust unit test passed; JS syntax checked. Browser visual and real OAuth/client interop remain pending; no public exposure.

Sixth milestone: RFC 9728 protected-resource metadata, RFC 7662 introspection via existing reqwest HTTP library, strict exact audience, issuer, subject, scope, expiry and bearer type; deny test-owner/device credentials on MCP without forwarding; deny MCP token access to admin; fail closed on unavailable, redirect or oversized responses. 31 isolated OAuth integration assertions including actual paired-agent file read and revocation on next request. The mock issuer is test-only and literal-loopback restricted. No real authorization server or browser login yet. Existing dashboard/MCP tests retained.

Seventh milestone: separate local-only auth_server uses Oxide Auth 0.6.1 state machines, exact public-client/redirect/resource/scope and required S256, explicit one-use owner consent, hashed bounded in-memory storage, five-minute access and 24-hour refresh family expiry, rotation, replay family invalidation, introspection and revocation. Forty integration assertions against real issuer + real MCP relay + actual Rust agent, including concurrent replay, outage and restart, and two expiry unit tests. No persistent authorization sessions, external browser identity, full OAuth client registration or public deployment; local-only JSON consent preview.

Eighth milestone: browser HTML consent view with masked local test credential, explicit same-origin decision, exact Host, CSP, no-store/no-referrer; optional private SQLite grant/token digest store, exclusive lock, identity binding, atomic snapshot, successful refresh/revocation persistence and replay protection across restart, storage errors fail closed. Sixty-three issuer integration assertions including real grant exchange/agent call, security header and HTML form HTTP checks, restart and synthetic SQLite write failure. Still local-only: actual Google/email login, browser visual/interactive verification, full client registration and production security review are pending.

Ninth milestone: OIDC relying-party login uses openidconnect-rs, trusted provider origin allowlist, strict signed ID token/issuer/audience/subject/nonce/PKCE and callbacks bound to browser cookie, explicit authorization after identity, separate 30-minute session/CSRF and logout. In OIDC mode the old test credential cannot approve calls. 29 real HTTP integration checks with synthetic RSA-signed provider responses and actual MCP access token. Google provider configuration is implemented but real Google login and email OTP are not verified or enabled for public service.

Tenth milestone: single-origin combined server merges independent issuer and relay routes, requires matched OIDC resource configuration and shares verified browser session between management and OAuth consent. Management reads require the browser session; pairing/verify/disconnect/revoke/review actions require Origin+CSRF. Old test owner and MCP tokens cannot administer this mode. The 55 OIDC/combined HTTP assertions include actual agent pairing, read, owner-only review, revocation and logout using synthetic identity. No public domain or real Google/email account login yet; client registration and full behavior parity remain pending.

Eleventh milestone: opt-in RFC7591 DCR public client compatibility, multiple exact loopback or individually allowlisted HTTPS callbacks, distinct client IDs, safe explicit consent, RFC9207 issuer in response, durable per-client registration/grant binding with migration from legacy schema. 32 DCR assertions plus one new default-off test; cross-client code theft, refresh, revocation and spent-token replay prevented by explicit checks before library flow, including across restart. CIMD and real client interoperability remain pending.

Twelfth milestone: explicit CIMD policy (exact canonical HTTPS allowlist with pinned public DNS results, separate same-interface literal loopback mock), 32 KiB document cap, no redirects/proxy/referenced URLs, strict identity/redirect/public method; refetch on authorize/consent/token, transient fail closed, invalid/changed metadata revokes only affected client durably. 24 CIMD assertions, one default-policy negative assertion, two address/URL unit tests. Real public HTTPS metadata and client interoperability remain unverified.

Thirteenth milestone: actual local TLS listener using rustls/Axum Server, HTTPS pairing, WSS device transport and independent CA/hostname validation on saved-credential reconnect; Secure-prefixed owner session/flow cookies and HTTPS OAuth discovery, token exchange and introspection. 16 transport assertions and 10 additional secure OIDC integration assertions; no plaintext downgrade on TLS listener or explicit-CA agent. Synthetic CA only and loopback binding retained; real external certificates, remote deployment, complete tool semantics and legacy host compatibility remain release gates.

Fourteenth milestone: text-mode `edit_block` now normalizes input/replacement line endings to the existing file (LF, CRLF, CR), counts nonoverlapping matches, returns the original-style edited line preview, provides the original recursive Levenshtein nearest-match algorithm and character-level diagnostic with the 70% threshold, and never writes on ambiguous/fuzzy matches. Existing ordinary Unix permission bits survive the atomic replacement; symlinks and unsupported structured files remain rejected. Fuzzy work and output are bounded to protect the isolated agent. Unlike the original non-error diagnostic reply, this preview deliberately sets MCP isError on a refused write, so review/call history cannot mark a no-op as an applied edit. No telemetry or raw diagnostic logging added. UI-origin metadata and structured file edits remain pending. Seven matching reference fixtures were run against the actual upstream v0.3.9 compiled text edit function (telemetry disabled, disposable HOME) and against the new MCP path: CRLF/CJK, overlap, ambiguity, fuzzy English/CJK diff, below-threshold and deletion. Reproduce the reference with `node tests/upstream_edit_reference.mjs /path/to/compiled/upstream`; the normal CI smoke tests use only local Rust binaries.

Fifteenth milestone: original DOCX text editing over the pretty-printed XML view. Matches original body-first, then numbered headers, then numbered footers selection; exact replacement and ambiguity/missing refusal. Nonzero read_file offset returns original-style XML pagination for direct copy into edit_block. Repackages only the selected XML part, retaining remaining package-member contents and ordinary file permissions. Eight matching fixtures exercised the actual upstream v0.3.9 DocxFileHandler and Rust MCP. This preview also refuses malformed XML, unknown entities, DTD, unsafe ZIP names, symlink/encrypted parts, excessive entries/declared expanded size and oversized input/output; on errors original bytes remain unchanged. XML structural validation is not OOXML schema validation. Intentionally count nonoverlapping edits consistently; upstream DOCX overlapping count has a known count/replace mismatch. Default outline, DOCX creation, Excel range writes, PDF rich rendering, and full UI metadata still pending. Reference: `node tests/upstream_docx_reference.mjs /path/to/compiled/upstream`.

Sixteenth milestone: DOCX default read returns the actual v0.3.9 outline representation (body children/counts, styled paragraph XML fragments, table rows/cell truncation, content controls, drawing placeholder, section properties, numbered header/footer text, XML pagination instructions). Original write_file rewrite creates the same five OOXML package XML members for plain text, Markdown heading markers 1–6, blank paragraphs, preserved whitespace, escaped XML and non-ASCII text. Refuses DOCX append as upstream, invalid XML control characters, out-of-root links and unsupported structured-format text overwrites; atomic rewrite retains ordinary existing permission bits. Exact outline and every created XML member were compared to a fixture generated by the actual compiled upstream handler with isolated synthetic data; see tests/docx_outline_fixture.json and tests/upstream_docx_outline_reference.mjs. This is bounded DOCX preview, not a full Word layout/rendering engine or proof of every complex document. Complete Excel editing/creation, PDF rich formatting, URL and search/process behavior remain pending.

Seventeenth milestone: original XLSX `edit_block` range mode for existing worksheets, through the same tool name and schema; handles quoted sheet names, JSON arrays or JSON strings, single-cell anchor, two-corner range (including reversed corners), string/number/boolean/null and equals-prefixed formulas. Explicit range limits and Excel row/column limits enforced, targeted cell styling retained, untouched cells/formulas/other package-member bytes preserved, new cells/rows and dimension expanded as needed, atomic replace retains ordinary permissions. Tests use a real upstream ExcelJS-generated styled two-sheet workbook and reference original range results; Rust output is re-opened by the original ExcelJS reader for semantic comparison. Safety refusals include malformed values, overflow, missing worksheet, merged cells, shared/array formula modifications, calculation-chain formula edits, unsafe package paths/ZIP and nonstandard XML; original bytes remain untouched. Existing formula caches and non-target members are retained, no formula evaluation is performed. Whole-sheet replacement, new sheet, complex object-valued cells, XLS/XLSM edit, Excel write_file and exact original read/metadata remain pending. Reference: tests/excel_range_fixture.json and tests/upstream_excel_reference.mjs.

Eighteenth milestone: XLSX whole-sheet data replacement (including empty array clearing the sheet), typed writes at A1 preserving existing styled blanks, and missing-sheet creation for range or whole sheet, preserving actual workbook order, other sheets, styles and unrelated package parts. New worksheet uses collision-checked part name, sheet ID and relationship ID; updates workbook sheets, relationships and content types in the same atomic replacement, verifies decoded relationship and XML roundtrip. Original ExcelJS reference workbook and actual upstream re-read of Rust output confirm same sheet names, values, formulas, style-preserving clears and unchanged other-sheet semantics. Rejects unsafe relationship paths, case-insensitive duplicate/reserved/invalid sheet names, merged whole sheets and other previously documented unsupported formula/complex-cell cases without modifying input. Existing range empty content now no-ops, missing sheet may create an empty sheet. Excel write_file rewrite/append, exact read/metadata, complex cell values and other formats remain pending.
