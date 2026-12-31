# Linux Agent v0.5.2

- Support owner-managed device sharing after exact authenticated Cloud capability negotiation. The existing paired owner can explicitly share a device in Cloud without another local confirmation. Existing pair credentials, OS-user/root scope, per-space native receipts and exact membership/share revocation checks are retained.
- An older Cloud remains compatible with the previous local confirmation protocol. New Cloud nodes wait for compatible Agent capability rather than sending a new local approval prompt to an old Agent.
- Explain the owner's ability to share the installed OS-account permissions at pairing, including machine-wide root permissions for explicit UID 0 installations. No automatic sharing or new OS privileges.
- Recognize the exact publisher-signed v0.5.1 stopped upgrade source, retaining all historical pins. The compatibility proof verifies root and ordinary-account existing pair bytes/identity preservation and bad-source refusal.

This independent Linux release requires an owner-managed-capable Cloud for the new sharing flow.
