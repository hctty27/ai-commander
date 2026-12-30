# Linux Agent v0.5.0

- Add planned Cloud idle connection handoff: keep the same local process and
  device pairing, refuse handoff while native work or authorization prompts
  remain active, and reauthenticate the next Cloud generation. Unexpected
  connection loss must not replay a non-idempotent command.
- Support shared-space native authorization receipts under the installing
  OS user, including root when explicitly installed and run as root. Sharing
  requires the owner's local approval; membership and receipt withdrawal
  invalidate only the exact shared authority, not unrelated personal access.
- Support delegated file/process/streaming tools and device-to-device file
  transfers under the actual member and local approval, preserving existing
  paired-device and signed-update behavior.
- Prevent accidental direct MCP modification of the Agent installation,
  startup controls and own process. Use trusted local CLI or signed web update
  to manage AI Commander itself. This is not a general-purpose execution
  sandbox for arbitrary programs running with the same OS account rights.
- Increase the default/max large-directory stream page from 128 to 512 entries
  where applicable, retaining explicit smaller page sizes.
- Preserve existing supported local and cloud operation, version reporting
  and independent Linux release channel.
