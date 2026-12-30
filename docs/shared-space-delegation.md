# Shared-space delegated native contract (candidate)

This additive protocol is dormant. No native runtime currently advertises `shared_space_v1`, and no existing paired device is implicitly eligible for delegation.

1. The owner selects a device and a space while authenticated in Cloud; Cloud verifies immutable physical device ownership and creates a fresh share epoch. A pending intent grants nothing.
2. On the exact paired device, the installing OS account explicitly authorizes this space using a local command/tray action. The current OS consent, paired access grant, device identity and exact owner/space/share epoch are bound to a private local receipt with a native-generated consent ID. A relay message alone must never create the receipt. Re-pair, changed local receipt, device revocation, or changed share epoch invalidates it.
3. Only after capability negotiation and locally verified receipt may Cloud and Agent open a **distinct delegated frame**, not an ordinary owner Open. The member's actual account, client digest and OAuth family, member epoch, share epoch and exact session generation are carried independently. Old clients/Agents cannot parse the frame as owner authorization.
4. Agent admits only exact live delegated bindings; every job remains scoped to the native OS account and the original local policy. Terminal/search/file state is partitioned by delegated lease, and device management is not inherited. A removed member or share withdraws only matching epochs/leases and their tasks. Fail closed on transport loss until exact shared permissions are revalidated; initial implementation deliberately does not resume delegated leases offline.
5. Cloud list_devices presents one device row with ownership and authorized shared spaces; no owner's private group information travels to members. Audit stores real actor, device, space, time and outcome, not command output or bearer credentials.

The current protocol module only defines and tests strict wire/identity bindings. Local receipt storage, explicit native consent UI/CLI, negotiation, job routing and revocation of running tasks remain to implement and verify before activation.
