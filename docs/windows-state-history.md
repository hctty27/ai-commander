# Native Windows history persistence

The Windows History owns an Arc<Store> and persists only through the actual
retained state directory handle chain. It does not reopen or trust the display
path. The original Unix file-based implementation remains unchanged, with
the agent calling a shared open_for_store entry. In-memory history still
works without a Store.

Windows uses the same private native handle checks, exact protected DACL,
single-link files, bounded reads (12 MiB), private CREATE_NEW temporary,
FlushFileBuffers, native same-directory checked replacement and handle-bound
error cleanup as credential/preferences. Existing readers or writer sharing
conflicts fail instead of bypassing them. State lock and ancestor handles remain
held even if the caller drops its Store Arc while History remains live.

JSONL format, bounded/redacted arguments and outputs, history tool exclusion,
last-1000 retention, filtering, result order, and usage statistic semantics are
unchanged. Synthetic lifecycle test checks persistence across reopen,
redaction, lock retention, invalid link/inherited ACL refusal, failed atomic
replacement retaining old bytes and no stray temporary, and oversized state
rejection. Linux uses the same actual history source without changes to its
existing Unix open/save rules.

The dedicated native harness uses the actual runtime source and repository's
locked dependency versions. It enables the already declared optional chrono
dependency in an ephemeral CI test checkout only; Cargo.lock and production
feature manifest are unchanged. This is not full-agent Windows support.
Windows metadata power-loss durability remains unproven.
