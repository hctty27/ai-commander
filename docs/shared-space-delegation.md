# Shared-space delegation

The device pairing is always bound to the exact installed OS account and current
Cloud owner. Starting with owner-managed sharing, the authenticated paired
account can explicitly add its own devices to its shared spaces in the Cloud
console. Members then use the same OS account permissions (including UID 0 on
an explicit Linux root installation) without another native prompt. Devices are
never shared automatically, and changing the device's owner or pairing cannot
reuse a prior receipt.

Current owner-managed capability is negotiated on the authenticated full
runtime WSS via `x-aic-owner-managed-sharing`. The Cloud echoes the actual
tenant owner from the current account-wide device credential, and only a
current exact Agent pairing, device/grant and generation permits persistence of
a new per-space receipt. The existing owner/member/space/share-epoch identity
checks, revocation, cancellation, audits, and native receipt persistence
continue to apply. New Cloud nodes wait for legacy Agents to upgrade instead
of sending a new per-space native prompt; existing authorized receipts remain
usable. New Agents connected to old Cloud releases retain the old protocol.


1. The owner selects a device and a space while authenticated in Cloud; Cloud verifies immutable physical device ownership and creates a fresh share epoch. A pending intent grants nothing.
2. An owner-managed-capable Agent persists a per-space native receipt only for a fresh owner request matching the authenticated owner echo and exact active device, pairing commitment, OS-user grant and current session generation. Old Cloud releases may still use the original explicit native confirmation. Re-pair, changed local receipt, device revocation or changed share epoch invalidates a prior receipt.
3. Only after capability negotiation and locally verified receipt may Cloud and Agent open a **distinct delegated frame**, not an ordinary owner Open. The member's actual account, client digest and OAuth family, member epoch, share epoch and exact session generation are carried independently. Old clients/Agents cannot parse the frame as owner authorization.
4. Agent admits only exact live delegated bindings; every job remains scoped to the native OS account and the original local policy. Terminal/search/file state is partitioned by delegated lease, and device management is not inherited. A removed member or share withdraws only matching epochs/leases and their tasks. Fail closed on transport loss until exact shared permissions are revalidated; initial implementation deliberately does not resume delegated leases offline.
5. Cloud list_devices presents one device row with ownership and authorized shared spaces; no owner's private group information travels to members. Audit stores real actor, device, space, time and outcome, not command output or bearer credentials.

The native owner can continue to withdraw existing receipts locally. New Cloud and Agent releases are required for owner-managed sharing. A new Cloud never prompts a legacy Agent to approve a new share; it waits for compatible Agent capability while preserving prior authorized receipts and owner access.
