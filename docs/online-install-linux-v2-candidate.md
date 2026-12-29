# Future Linux installed multi-root authorization: review candidate

This is a **detached design and source candidate**, not a published installer.
`scripts/install-remote-linux-current-v2.candidate.sh` is not wired to any HTTP
route. The actual current installer and immutable preview.1 URLs are unchanged.

## Package and approval boundary

The candidate intentionally starts with `version=UNAPPROVED`,
`archive_sha=UNAPPROVED`, `agent_sha=UNAPPROVED`, `cas=0`, and
`native_scope=0`. It refuses before any package download, state mutation, or
authorization prompt. These are static operator-controlled assignments,
never environment variables, user arguments, GitHub latest lookups, or
unverified remote claims. Only after an actual newer release is published
and independently verified may the operator set the exact release tag,
outer archive SHA-256, inner executable SHA-256, `cas=1` and
`native_scope=2` together. Preview.1's actual tag or either exact archive
or executable hash cannot enable this candidate. Its existing installed
executable hash is retained in the trusted release history for repeat
upgrade identification. The new archive must have the reviewed exact
member allowlist; any new release packaging changes must themselves be
reviewed and verified, not bypassed.

The candidate still verifies the outer package digest, exact regular archive
members, inner SHA manifest and separately pinned executable digest before
executing anything. It positively checks the trusted executable's help
contains both native additional-root options and the locked upgrade CAS
option; this is only a sanity check, not a substitute for release provenance
or actual native behavior tests.

## Fresh-install local choices

The ordinary local account (never root) chooses:

1. Primary existing absolute directory, canonicalized and displayed, then
   `read-only` or `read-write`.
2. Optional additional existing absolute directories, one at a time. Each
   directory gets its own explicit `read-only` or `read-write` choice.
   An empty directory line finishes this step; a maximum of 31 additional
   roots (32 total) matches the native limit.
3. Optional individually reviewed exact shell commands, as before. There
   is no implicit wildcard command permission and shell commands remain
   constrained by the account's OS rights, not by a filesystem sandbox.
4. Review the primary directory and every canonical additional directory,
   each access mode, exact command list, device, relay and install path;
   type the same existing explicit install confirmation.

The primary and additional directories must be disjoint, existing canonical
directories; duplicate or nested selections, the filesystem root and any
overlap with the private installation/state prefix are refused. Control
characters are rejected even in symlink-resolved targets; a sentinel preserves
trailing newlines long enough to refuse them rather than misidentify a path.
The temporary ledger has one verified canonical path per line and no
ambiguous delimiter. All flags and paths are appended as distinct quoted
shell argv elements, without eval, interpolation of command text, or
splitting/re-parsing paths containing spaces and shell metacharacters.

The primary read/write mode remains the native `--root ABS` and optional
`--allow-write`. Each additional root maps exactly to
`--allow-root-read ABS` or `--allow-root-write ABS`. The reviewed native
product at 02178950206f7f2aa1270139ee02591520e054a8 independently
validates canonical disjoint roots, capability boundaries, private state
and persistence. No additional roots creates its existing version-1 launch
configuration; at least one additional root creates version 2. Runtime
native validation remains authoritative over the wrapper's preflight.
The explicit advanced `--install-only` staging mode remains v1 read-only and
does not pair or create a service.

After install confirmation, pairing, ordinary-account process supervision,
separate local boot-unit review/administrator authorization, exact unit
registration, readiness proof, and exact rollback follow the reviewed
current Linux installer. Boot registration neither grants extra file
permissions nor runs the agent as root. The service stays resume-only,
with `Restart=no`; no automatic crash restart is introduced.

## Existing installations

The existing-install branch still occurs before permission prompts and rejects
new root/name/relay options. Same-release verification does not mutate policy,
credential or service. A protected, bounded, strict canonical v2 launch
receipt with the exact approved executable digest can establish that the
approved executable already matches, even while the real device state lock
is held. The installer says that **no changes were made and live authorization
was not revalidated**. It does not ask the native service generator to take
the active v2 lock, claim the current runtime is healthy, or inspect credentials.
Unknown, noncanonical, malformed, unsafe owner/mode/link, unknown version or
pin-mismatched same-release receipts fail closed. The receipt and binary
metadata and exact bytes are rechecked after bounded parsing and digest
verification; any observed replacement/change is refused. Version-1 receipts
still use the strict native service verification after independent receipt
checking. Native upgrade/reinstall/service lock semantics are unchanged. A verified newer package may use the existing explicit
stopped CAS upgrade after local confirmation; upgrade retains the existing
launch policy (including v1 if installed with a single root). It must not
silently add roots, change access modes, re-pair, or adopt/start/stop a
previously installed service. Scope changes on installed devices require a
separate explicit native policy-change workflow; they are not part of this
candidate.

## Validation before activation

This candidate cannot be used with a real future package until a verified
v2-capable release has actually been approved. Source preparation alone is
not a production release, native-v2 certification, or a boot/reboot proof.

When a verified native v2 artifact exists, on a disposable runner:

- Run `sh -n scripts/install-remote-linux-current-v2.candidate.sh`. Execute
  the unapproved script under a fresh ordinary account with an intercepting
  curl that fails if called; assert refusal, no network request, no local
  install or authorization files. Malformed pins, old release tag, or old
  preview.1 hash must fail before download. The old actual executable must
  not pass capability validation even if used in a test-only synthetic
  package.
- In a **test-only copy**, substitute static approved fixture pins produced
  independently from the built v2 executable and a synthetic archive, not
  via an environment override. Package checksum and manifest controls must
  still refuse corrupt or inconsistent artifacts. The real release activation
  must instead use the actual published package and independently verified
  exact hashes.
- Execute the same direct-pipeline TTY workflow with fixture loopback relay and
  ordinary test account. Install no secondary root (v1) and two or more
  disjoint secondary roots with different modes (v2). Include spaces,
  bracket/glob characters, leading dashes in final components and shell
  metacharacters in directory names; verify exact canonical path argv and no
  executed string. Check absolute paths, nonexisting roots, symlink aliases,
  filesystem root, nested/duplicate roots, private state overlap, all mode
  selections, cancellation/EOF before commit, maximum 32 roots, and exact
  unchanged install/upgrade repeat behavior.
- Inspect private native launch config and perform actual wire calls: read each
  authorized root, write only the explicitly writable roots, refuse outside
  roots and private state, exercise existing cross-root policy and command
  gates. Restart/resume the same paired device and verify unchanged policy,
  credentials and identity. While the actual WSS-resumed device still holds
  its state lock, repeat the approved same-release installer and verify the
  exact credential, launch receipt, executable file identities/bytes and live
  process identity remain unchanged: no new pairing, shutdown, service action
  or scope change. Exercise malformed/invalid UTF-8/wrong hash/overlap receipts,
  wrong owner/group-readable mode, symbolic links, unknown journal and a
  deterministic same-byte receipt inode replacement during comparison; all
  must refuse without changing fixture files. Restore the synthetic fixture
  explicitly between negative controls. This is an observed receipt-race
  check, not an assertion of atomicity against arbitrary concurrent changes
  by the account owner. Verify v1 upgrade remains v1; v2 stays v2 across
  a guarded stopped upgrade and exact recovery.
- Repeat the existing isolated Linux boot lifecycle tests, then the manually
  gated actual Ubuntu systemd unit registration/enable/start/stop proof with
  the new pinned artifact. A real OS reboot and pre-login Linux/CentOS7
  boot proof remain distinct gates. Do not activate the current route or
  claim those gates until actual evidence exists.
