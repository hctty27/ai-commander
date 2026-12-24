# Original-compatible terminal policy: preview-only integration design

Reference: DesktopCommanderMCP v0.3.9 at
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`.

## Original and current user-visible policy

The original config manager supplies the 33 default blocked program names
listed in the companion oracle. Other commands pass enforcement if the
reader finds no known blocked executable and no validator failure.
Comparisons normalize executable names, and exceptions identify the exact
configured entry, not every alias or every command. Unknown runtime-selected
executables and script contents are **unseen** and original execution can
proceed with a warning; that is not the same as the implementation failing
to understand the syntax. Original config accepts a blockedCommands array
and ignores non-string entries in enforcement. PARSE/validator/config
errors are refused, except the specific original PowerShell missing/parser
error case. Local owner-reviewed execution re-evaluates the original exact
matched rules and does not persist a policy exception. The proprietary
hosted relay is not available as a source-level reference.

Current AI Commander deliberately uses device-local exact command approval
and separate exact one-time-review commands. There is no original-compatible
blocklist in shipped runtime; neither ordinary remote requests nor a review
can create new device-local authorization. The current release's existing
exact approvals, device directories, write permissions, OS account, OAuth,
and operation review remain unchanged.

## Experimental local diagnostic

Run the isolated test crate, not the installed device or server:

```sh
cargo run --locked --manifest-path tests/command_parser_probe/Cargo.toml -- policy-preview path/to/preview.json
```

Example synthetic JSON:
```json
{
  "mode": "upstream-blocklist-preview",
  "shell": "/bin/sh",
  "command": "printf '%s' 'sudo mkfs shutdown'"
}
```

Optional `blockedCommands` replaces the original default list for the
comparison; omitted means the exact 33 default names. Empty is different
from omitted. Optional `hypotheticalReviewedRules` is a **counterfactual
benchmark input**, not owner approval or provenance. Preview accepts only
these fields and never reads or writes the agent's launch configuration.

For a command, shell and exact policy tuple in the checked-in reference,
the preview recomputes the Rust candidate and returns the original observed
decision only when both agree. `status: verified_reference_only` is an
evidence label, not an authorization. A command outside that frozen corpus
is `not_verified`; where available, non-authorizing candidate diagnostics
describe syntax acceptance, unsupported/incomplete interpretation or an
unverified match. No unverified input emits an original allow. Every returned
preview object has `execution_authorized: false` and
`production_policy_changed: false`. It makes no network requests and never
runs command strings.

## Eventual runtime (not enabled or shipped)

If exhaustive reference coverage is achievable, introduce a separate
explicit device-local policy selection with old installed configurations
remaining exact mode by default. The additional mode must be opt-in:
do not silently migrate existing devices or add policies via MCP
set_config_value. Persist and preserve the versioned local selection across
installation/upgrade; define explicit local ownership for changes before
opening configuration mutation. Existing exact direct/review lists remain
intact on opted-in devices and retain their existing meaning. No runtime
path should change authentication, scope, OS identity, process lifecycle or
directory/write rules as a side effect of parser work.

The start-process decision must distinguish original allowed, blocked,
unseen and validator failure; an exact owner-review result is not an
additional tool's caller-provided field. Review provenance remains bound to
the actual reviewed call/device/args and consumes a single use. To reproduce
original configurable blocklist semantics, the eventual device must recheck
the exact matched configured rules against current policy immediately
before executing the reviewed call. No persistent or wildcard exception.

The limited Rust reader cannot safely make a general allow decision.
Its experimental fallback may miss grammar not represented in the current
corpus; the original wrapper reader has a substantially larger option
table and special modes. The following remain blockers: complete original
wrapper and nested-text option parsing; word and brace capability semantics
for each actual selected shell; function source/removal scopes; unseen
diagnostics with runtime-assembled text and script files; Windows CMD and
native PowerShell parser/reference; precise configuration authority if the
original hosted remote UI changes policy. An implementation that refuses
all unhandled inputs would add restrictions to the original, and one that
allows unimplemented inputs would remove restrictions. Keep preview only
until both are resolved and broader differential tests pass. In particular,
the 125/125 POSIX reference cases do not establish exhaustive equality.
