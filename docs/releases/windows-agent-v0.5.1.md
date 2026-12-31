# Windows Agent v0.5.1

- Support authenticated owner-managed device sharing without repeat local approval, while preserving exact device pairing, ordinary Windows account privileges, per-space receipts and membership/share revocation.
- Older Cloud peers remain compatible with the previous local-tray confirmation protocol; new Cloud peers wait for compatible Agent capability. Existing authorized receipts and ordinary local tray management remain unchanged.
- Explain owner-managed sharing at initial setup and tray re-pair. No new system privileges or automatic device sharing.
- Maintain exact publisher-signed v0.5.0 stopped upgrade compatibility and existing paired credential preservation.

This independent Windows release requires an owner-managed-capable Cloud for the new sharing flow.
