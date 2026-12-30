# Authenticated family ownership and short reconnect grace

A new Agent/Cloud pair may explicitly negotiate
`x-aic-runtime-family-lease: runtime_family_lease_v1` on the existing
authenticated TLS device connection. A legacy peer never gets leased frames
and retains its original generation cleanup. No new account permissions or
operating-system privilege are granted.

- Every leased invocation is bound to the actual currently authorized OAuth
  account, client digest and token family, exact native device grant and
  generation, a lease ID, Agent-generated nonce and monotonic job sequence.
  The Cloud must recheck the actual durable family/grant before dispatch,
  renewal, result delivery and resume; the wire claims alone are not authority.
- One independently supervised 30-second monotonic lease protects owned
  background process sessions, searches and held resource continuation
  cursors. Online authenticated renewal extends it. No new work is admitted
  while transport is absent. Expiry, withdrawal and known local/whole-device
  revocation close admission and clean up owned resources; unconfirmed native
  cleanup fails closed. OS-forced termination timing is not guaranteed.
- Withdrawal of one exact family does not stop its sibling families'
  background resources. Ordinary explicitly authorized terminal commands
  still run as the current OS user/root; this is an ownership/automatic
  cancellation boundary, not a new operating-system sandbox. Per-device
  line-limit preferences are shared as before, while tool history and owned
  session/cursor state remain separate.
- An actual recoverable socket loss may retain already-returned background
  handles only in native process memory, within the existing lease. The
  new authenticated generation must prove the same device grant, original
  family/lease/nonce and current authorization; strict bounded resume batches
  rotate the nonce and preserve job high-water marks. An unknown Cloud
  registry/restart or expired/revoked family cannot revive old handles.
- Existing admitted synchronous work may have a committed, interrupted or
  unknown result. An invocation still executing when transport is lost is
  not reissued: its family admission is closed and exact owned resources
  cleaned, but already committed filesystem or command effects cannot be
  undone. A stale frame or sequence cannot execute the old command again.
  These semantics do not promise that arbitrary blocking OS I/O can always
  be interrupted immediately.
- Existing file-transfer authorization and signed-update checks are retained.
  Family renewal/withdrawal controls can be processed while native transfer
  hashing is active, without admitting concurrent native jobs. An active
  owned family or transfer makes a signed update Busy; an update is never
  silently queued for later. A transport-disconnected transfer still
  explicitly cleans its staging; interrupted/commit-uncertain data is not
  automatically replayed. True dual-endpoint resume requires a separate
  exact transfer-family binding, same pinned source and staged destination,
  verified digest/offset/current peer/grant, both endpoints' retained status
  and replay high-water marks, rather than merely preserving a partial file.

The existing aggregate active process/search/cursor budgets are not
multiplied by opening more families. The supervisor has no per-family
watchdog thread; new native contexts require measured host memory/descriptor
headroom (known cgroup memory bounds intersect the Linux host estimate).
This is a safety admission snapshot, not a reservation or a general
resource quota. Completion and cancellation verification remain native.

## Disposable proof

The ordinary Linux and Windows TLS fixtures exercise two independent family
cores, exact sibling-preserving revoke, shared line-limit configuration
without shared history, actual socket loss/reconnect with the exact owned
PID and cursor, rotated nonce, stale job sequence refusal, offline expiry
with a held exact OS process identity, and wrong nonce refusal. For a healthy
long hash, debug-only explicit fixture CA + exact test flag paces real source
OpenRead hashing while reporting actual processed bytes. Real renewal frames
must preserve the sibling background process beyond the initial lease.
This pacing branch is compiled out of release builds.
