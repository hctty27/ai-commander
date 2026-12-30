# Windows Agent v0.5.0

- Planned idle Cloud handoff and native reconnect retain the same pairing,
  block while a process, transfer or owner authorization prompt is active and
  do not silently replay non-idempotent operations.
- Support exact shared-space native approval/withdrawal via the ordinary user's
  tray control path, delegated file/process/streaming tools and device copies.
  Personal access and unrelated approved shares remain independent.
- Improve large directory enumeration and write/edit behavior while keeping
  native file identity, path, durability and consistency checks. Increase the
  default/max streaming directory page from 128 to 512 entries, retaining
  explicit smaller page sizes.
- Same-host ordinary Windows account benchmark, 48 paired samples per
  candidate, reading 10,000 entries: p50 282.79 to 206.23 ms (-27.1%),
  p95 415.75 to 223.32 ms (-46.3%), MCP requests 79 to 20 (-74.7%),
  median peak working set 13.14 to 9.87 MiB. The comparison is against the
  preceding optimized branch, not Desktop Commander or Internet latency.
- Guard accidental direct MCP installation/startup/process self-management.
  Continue managing the Agent through the trusted local tray or signed update;
  this is not a sandbox for arbitrary same-account programs.
- Preserve Windows 10/11 ordinary-account pairing and historical signed
  installation/upgrade compatibility, and the independent Windows release stream.
