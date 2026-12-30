# Native resource continuations (v0.4.3 candidate)

The standalone Agent and paired HTTPS/WSS runtime retain existing OS-user
authorization, command policy and legacy MCP behavior. No new configuration
knobs are required. Remote enhanced arguments require exact
`x-aic-resource-streaming: resource_streaming_v1` negotiation on that device's
current authenticated connection; an old peer remains usable with old arguments.

| Tool | Optional scalable form |
| --- | --- |
| read_file | `streaming:true`, initial UTF-8/UTF-16 LE character-aligned `byteOffset`, requested `byteLength` (up to 32 KiB of raw input per page), then returned opaque `nextCursor` with same path. |
| list_directory | `streaming:true`, normal root/depth, requested `length` (up to 512 entries, default 512; the existing 128 KiB and time budgets may end a page earlier), next cursor. Live traversal order, not a sorted snapshot. No link/reparse traversal; unverifiable entries explicitly count as partial. |
| read_multiple_files | Repeat the same `paths` list and use `offset`/`length` and returned `nextOffset`. At most 32 files and a bounded serialized response per page, not a total path count. |
| start_search / get_more_search_results | Start with `streaming:true`; advance `offset` and acknowledge only rows actually consumed with `ackOffset`. Bounded producer queue applies backpressure instead of silently discarding rows. Explicit caller limits still apply. |
| read_process_output | `absoluteOffset` rather than legacy relative/automatic cursor. Reports closed-line ranges, next absolute offset, total closed lines, archive state and any exact missing range. |

Cursor state is per native engine/session, not transferable across connections;
same-page retry is stable for unchanged underlying inputs. Streams can be
cancelled with an active cursor. Inactive abandoned cursors expire and handles
are released at disconnect. Text source identity/metadata and directory frames
are checked across continuation; a concurrent mutation may require restart.
Malformed text, unsupported document/image paths and unverifiable native aliases
do not become arbitrary byte-stream operations. Use the existing binary file
transfer for raw files. Terminal scrollback is ephemeral, private to the current
OS account and supported scratch filesystem, with disk headroom checks; disk
pressure or unsupported anonymous-file semantics report explicit gaps rather than
pretending output is complete.

## Remaining resource and correctness constraints

- Native in-place text edit/write retains the existing approximately 10 MiB
  mutation boundary. The implementation holds and verifies the source, prepares
  a complete replacement or exact rollback, and must not replace a different
  inode/path discovered after authorization. Removing the bound requires a
  streaming encoding-aware match/replace transaction, version/identity and loss
  detection, filesystem-specific safe publication, cancellation and crash
  semantics on both platforms. Locking only this Agent is not sufficient
  against writes by other local processes. A safer alternative for very large
  inputs is a new no-clobber destination edited copy, verify its contents, and
  leave the original intact; this release does not add such a mutation tool.
- DOCX raw XML and Excel output now page complete lines/rows based on actual
  response size; repeat using the displayed next offset. Worksheet parsing may
  still decompress/scan data on each request, and dense worksheet materialization,
  ZIP/XML ratio/size, worker memory/CPU, single oversized cell/row and PDF
  renderer constraints remain. Genuine removal requires streaming parser/index
  architecture with resource-aware scratch and safe archive validation, not a
  higher constant. Select a narrower worksheet range or document excerpt.
- Terminal retains active-session scheduling and completed-session retention
  budgets (16 active, 32 completed plus retention time). A child can allocate
  arbitrary resources allowed by the OS account; free RAM alone cannot predict
  safe command execution. A future scalable admission design should consolidate
  per-session polling and pipe reader workers, reserve actual descriptor/thread/
  process and memory headroom using Linux rlimit/cgroup and Windows native
  resource measurements, then expose retryable busy. A non-blocking queue would
  need explicit request identity, current-grant revalidation before actual
  dispatch, cancellation and expiration. Returning a normal PID before it exists
  or silently executing a previously returned request later is incorrect.
- Existing legacy mode preserves its line count/output caps and precise tool
  behavior. New continuation support does not alter native path protections,
  process ownership or approvals, and does not promise infinite OS resources.

