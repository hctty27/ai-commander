# Native Windows stopped upgrade journal

This stage mirrors the existing Linux old/new journal state machine, without
inventing a rollback archive, rollback command, service or automatic start.
The upgrade artifact is the actual independently SHA-256 verified current
mapped executable from a separate stopped invocation. Installed destination
must be a private single-link stopped executable and the same private state
lock must be acquired. Source name/held-handle binding, owner-only executable
ACL and bounded streaming SHA verification use previously proven native
installer primitives.

An exclusive private no-execute upgrade receipt stores old Launch plus the
new independently verified checksum (same schema as Linux). It is fully
written and flushed before either replacement, and retained as the actual
held DELETE handle. Each replacement stages a freshly private temporary,
revalidates its identity and full bytes/checksum, and reopens the exact old
destination while its no-write/no-delete handle is still held. Close the old
target handles only immediately before basic native same-directory rename,
without force/POSIX flags or cross-volume copy. Check the new native file ID
and expected digest/content after publication. Same-user arbitrary concurrent
changes between check and rename remain outside the existing private lock
guarantee, as in the original implementation.

Only three ordered config/binary combinations are recoverable: old/old,
old/new, new/new. Different requested artifact, unexpected config/checksum,
edited authorization or malformed/unprivate receipt are refused. After final
config and executable verify, dispose only the exact held receipt and check
its absence. Existing state/credential/history/preferences/launch policy
must remain untouched except the verified new launch checksum. Same digest
no-op is idempotent. Active installed image refuses before journal creation;
OS sharing or live-state lock refusal fails closed. No additional old binary
archive is retained beyond the original Linux behavior: the prior file stays
unchanged until an independently verified atomic replacement succeeds.

The native fixture uses actual fresh standard local account, independently
hashed old copied CI executable and a second synthetic distinct PE overlay
artifact that actually executes. No release artifacts, real credentials,
server access or background service. It performs actual OS-induced
interruptions by holding no-delete-share binary or config handles, observes
retained journal and exact old/new combinations, closes those handles and
retries through the real upgrade command. The third post-both-replacements
case is materialized using the actual prior product-generated receipt bytes,
following the existing Linux regression methodology; out-of-order/modified
receipt and hardlinked receipt refusal are also tested. This is observed
interrupted operation recovery with closed handles, not power-loss or NTFS
directory-metadata crash durability. Installed remote and service remain
unsupported. No production release/deploy.

## Observed native evidence

Exact candidate `77346df0d925a709d8b8be2366cb721177f1ff45`, [Windows 2022 CI 51588181459](https://github.com/hctty27/ai-commander/actions/runs/51588181459): full actual locked Rust 1.91.1 agent build; existing state/history regressions 5+4, actual stopped installer regression 38/38 and actual standard-user upgrade 43/43. Two genuine native no-delete-share publication failures (Win32 5): after journal before binary replacement, and after binary before launch configuration replacement; each left the expected ordered state and recovered on same independently hashed artifact after blocker closed. The last both-replaced state was materialized using real previously generated receipt bytes and resumed only cleanup. Active image/live state lock, wrong digest, changed flags, out-of-order state, changed policy and hardlinked binary/receipt were refused. Independently checked private ACLs, exact old/new checksums, only launch checksum changed, synthetic credential/history/preferences/lock bytes retained, no stray temps, all synthetic account/profile/fixture cleanup verified. CI format patch recovered from SHA256-verified artifact and applied exactly to the core. No actual OS power-loss test, product release or remote server operation.
