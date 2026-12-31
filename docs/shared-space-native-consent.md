# Native shared-space receipts and compatibility
 
When both peers support authenticated owner-managed sharing, the valid existing
paired device's Cloud owner may add the device to a space in the dashboard.
The Agent verifies the local pairing, exact negotiated owner/current grant
and session, then persists its same per-space native receipt; there is no
extra local prompt, no re-pair and no new OS rights. A new Cloud waits for an
older Agent to update before provisioning a new share; existing receipts
continue to be rechecked and revoked normally. During rolling Cloud upgrades,
new owner-managed requests wait until every live node supports the feature.

The previous native confirmation UI remains for compatibility when a new
Agent connects to an earlier Cloud which negotiates shared spaces but not
owner-managed sharing:
 
* The WSS owner loop calls `PromptMailbox::open` under its existing exact verified native install, current-generation and paired credential checks. It publishes only an authenticated, structurally valid, exact request. The mailbox carries a locally generated random ticket, not a capability supplied by the relay.
* Linux: from the installed account's interactive shell, run `ai-commander share`. The exact installed binary checks the owner-private prefix and displays the space name/ID, owner, device and existing OS grant. Only literal yes/no on an interactive terminal records a decision.
* Windows: while the verified paired native runtime is online, the existing installed tray menu shows **Review sharing request** if a native request awaits confirmation. The existing modeless panel displays the exact space, owner and grant, with explicit Allow/Decline; closing alone does not grant. The native pairing identity is rechecked before writing a choice.
* The runtime retains the one-time LocalTicket in memory and polls the exact request and mutable ticket. It serializes pending prompts (one mailbox per device); repeat probes must not replace a live ticket. Expiry, cancellation, a conflicting prompt, stale generation and changed pairing never activate permission. On Windows a temporary decision-file sharing conflict during tray publication is treated as pending and the same ticket can be polled again. An absent or unsafe record is never silently accepted. Closing the status panel leaves the prompt pending; the explicit Decline button records refusal. One approved decision is not a lease. Before activation, validate the current native runtime and persist receipts through the exact installed owner-private store, then revalidate every delegated actor against the live Cloud authorization and native receipt.
* Persisted receipts contain no device credential. The runtime must restore them only after exact current-pair validation. An active delegated session is never restored simply because a local receipt exists.
 
This is a local confirmation workflow, not isolation from arbitrary code already authorized to run under the same OS account/root. No new OS privileges are granted. Remote tools must not directly expose the mailbox, its private native files or confirmation operation. No real account or device was shared during development.

## Local per-space withdrawal

* Linux: run `ai-commander share revoke` in the installed account's interactive terminal, select the exact displayed space and explicitly type yes. The existing device pairing remains intact.
* Windows: open the tray's **Revoke sharing** submenu, select the intended space, and confirm in the existing modeless panel. Closing the panel does not revoke.
* Withdrawal writes an owner-private durable tombstone bound to the selected local receipt, including its exact pairing, share epoch and local consent identifier. A later approval of a new epoch is a separate operation; stale selections do not revoke new grants. The original receipt is never treated as active after a matching local tombstone, even after restart.
* While running, the native Agent checks for tombstones on delegated admissions and periodically while shares exist; it cancels only affected delegated leases. The user can record a withdrawal offline. The UI reports local recording rather than asserting Cloud synchronization is complete.
* The Cloud sends an authenticated serialized `LocalRevokePoll { stamp }` and the Agent responds `LocalRevoke { consent, stamp }` or `LocalRevokeNone { stamp }`. Exact authenticated Cloud acknowledgement (`LocalRevokeAck`) clears the pending synchronization marker only; the tombstone remains. Native local cancellation does not require an acknowledgement. There are no unsolicited WSS withdrawal frames, no automatic owner impersonation, and no global unpair.
