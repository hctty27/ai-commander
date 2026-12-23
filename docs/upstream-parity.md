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
| get_tool_result | pending | Result retrieval, ownership and expiry |
| start_search | preview | Filename/content async searches |
| get_more_search_results | preview | Paged/session search results |
| stop_search | preview | Cancellation |
| list_searches | preview | Active search sessions |
| write_file | preview | Rewrite/append, file formats, limits and permission |
| write_pdf | pending | Markdown / page operations |
| edit_block | preview | Exact targeted edit, replacements/range, structured formats |
| move_file | preview | Move or rename |
| create_directory | preview | Authorized directory creation |
| start_process | preview | Shell session, timeout, original local review/blocklist |
| read_process_output | preview | Pid, output offset/tail, length, timeout |
| interact_with_process | preview | Input, prompt detection, timeout |
| list_sessions | preview | Running session list |
| force_terminate | preview | Terminate owned process session |
| list_processes | pending | System process metadata |
| kill_process | pending | Scope and validate PID, protect agent |
| review_device_call | pending | Original local review / one-time approvals; no server bypass |
| shutdown | pending | Graceful shutdown of selected authorized device |
| ping | pending | Documented probe |
| set_config_value | pending | Settings update, local security policy |
| get_recent_tool_calls | pending | Recent tool history |
| get_usage_stats | pending | Actual local usage statistics |
| search_remote_support | pending | Equivalent support docs for our own service (not vendor-private support) |
| read_remote_support_article | pending | Read matching support documentation |
| report_remote_support_outcome | pending | Equivalent feedback flow |

Upstream npm local-only tools and frontend resources are additionally inventoried in `upstream-local-tools.txt` and `upstream-ui-resources.txt`. Original local tool implementations include feedback, prompt library and MCP app resources; preserve these when they are part of the documented remote experience, without adding unrelated functions.

## Remote workflows

| Original workflow | Milestone status |
|---|---|
| OAuth device code + browser verification | Local device-code flow; test owner bearer approves, real browser login/OAuth pending |
| Connect ChatGPT/Claude/Codex via remote MCP HTTP and OAuth | Local Streamable HTTP via official Rust SDK; standard OAuth discovery and actual clients pending |
| Persistent identity, restart/revoke, logout | SQLite device identity and revocation; private agent session, restart tested; OAuth expiry/rotation/logout pending |
| Dashboard account, devices, connect instructions, revoke, online status | API semantics in test; UI and full parity pending |
| Device outbound private transport, heartbeat, reconnection | Dedicated loopback websocket; secure TLS and reconnect/persistence pending |
| Original terminal/files/search, rich documents, settings and approvals | See inventory; must complete, compare fixtures and verify original behavior before release |
| Old Linux | Static musl build target; genuine old-kernel VM verification pending |

## First acceptance gate

A separate agent process with a synthetic fixture pairs using PKCE, authenticates to relay, receives a real MCP read call through rmcp, rejects unauthenticated calls, invalid pairing proof, path escape and wrong-device calls; records outcome without secrets; owner can revoke device, close socket and deny future reads. Only test locally, never point this preview at production. Production public endpoint stays disabled until real OAuth resource/audience validation, durable state, authorization review, secure transport and target OS/client tests pass.

## Milestone 2026-12-23

Initial local isolated smoke test passed 20 assertions through actual separate relay and agent processes (Rust 1.91.1, Debian 13 modern kernel). Authenticated official Rust SDK MCP round-trip read of a fixture, negative-offset tail, unauthorized owner / token scope, wrong verifier, one-time code replay, traversal and external symlink denial, offline-device denial, revocation and transport close, and secret-free audit. No hosted ChatGPT OAuth or CentOS 7 VM test yet; no production deployment.

Second milestone: 39 end-to-end checks plus 1 Rust unit test passed. 21 tool names now have a local preview implementation. Text rewrite/append/exact edit/create/move work only after local opt-in; rich file formats, preservation semantics, original process review policy and full system process control remain pending. Process preview only executes exact locally preauthorized commands, and handles owned sessions; search supports bounded async filename/content matching, glob filters, paging and cancellation, not yet all original ripgrep/rich-document behaviors. No external listener, hosted OAuth, production persistence, UI, real old-kernel certification or deployment.

Third milestone: 46 end-to-end checks and one unit test passed. SQLite and secret-file state survive actual relay and agent process restarts, preserve device ID, retain the audit and reject a revoked stored credential after restart. Database and credential modes 0600 validated. Production OAuth/TLS and UI are not yet implemented.
