# One-time remote terminal review

**Current relay behavior:** the duplicate dashboard Pending reviews panel is removed. Ordinary ChatGPT confirmation remains the client's own mechanism, but is not a trusted device-local authorization signal. The compatibility tool review_device_call validates the original request, returns an explicit review_unavailable error, and does not create a pending review, return a review_id, or execute the call. The old protected review endpoints retain their existing owner authentication, expiry, one-use and generation rules for legacy in-memory reviews; requests are not persisted across restart. Existing review-only terminal entries stay denied until an actual trusted one-time review mechanism is available. No local permission is changed, and the ordinary direct preauthorized process and file call paths are unchanged.

The previous development relay had an authenticated dashboard review workflow. Its historical proof below describes that prior implementation, not the current relay or a claim of parity with the closed-source hosted service. A future in-chat review integration needs a trusted owner authorization channel tied to the exact immutable call and must recheck local device policy.

The frozen original implementation distinguishes ordinary process execution
from `startRemoteReviewedProcess`: the remote service marks a call
`review_once` only after the user presses Run once, and the device then
rechecks its command policy. See
[DesktopCommanderMCP v0.3.9 improved-process-tools.ts, lines 160–209](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4/src/tools/improved-process-tools.ts#L160-L209).
The original's hosted relay is not open source; the previous dashboard was a substitute
workflow on our independent relay, not a claim of identical hosted policy
or access to arbitrary commands.

Device-local policy is still selected when the agent starts. Existing
`--allow-command EXACT_COMMAND` entries keep their existing direct execution
semantics. To designate an exact command for owner review each time, use
`--review-command EXACT_COMMAND`, either with the foreground agent or with
the existing verified local installer. For example, on an isolated test
device:

    agent https://ai-commander.example /home/test-user/allowed qa-device \
      --state-dir /home/test-user/private-state --allow-remote-https \
      --allow-command "printf 'direct fixture\n'" \
      --review-command "printf 'review fixture\n'"

The example hostname and paths are placeholders. The underlying rules for
non-root execution, verified relay origin, device pairing, and explicitly
allowed commands are unchanged. The two lists are disjoint. The new option
is absent by default; installed version-1 configurations without
`review_commands` retain their original behavior, and verified upgrade
preserves the exact stored local policy.

Previously (before dashboard review removal):

1. Invoke the exact review-only `start_process` command. It returns an approval
   requirement and has no side effect.
2. Use the existing `review_device_call` tool with the original arguments,
   observed refusal, and concise summary. It prepares a request only.
3. The authenticated owner sees the exact command and device in the existing
   dashboard and chooses **Run once** or **Cancel**. Nothing grants new local
   permissions; commands that are not locally listed remain unavailable.
4. After the owner approves, call `get_tool_result` with the returned
   `review_id` as `call_id` to recover the recorded result. Do not repeat the
   command to check its outcome. Review-only commands do not become direct
   commands after approval. Cancelled or unapproved requests do not run.
   A terminal review is tied to its original online connection; if the device
   reconnects, prepare a fresh request. Pending reviews are not persisted.

The provenance flag exists only in the authenticated relay-to-device job
envelope, not MCP arguments. Older relays omit it (interpreted as a normal
call). An older agent cannot be configured with the new local CLI option.
This workflow changes neither the file authorization root nor the existing
process/session restrictions.

As with the original shell, an explicitly permitted command runs with the
dedicated OS account's own permissions; an interactive command can accept
further input within its session. The file-operation root is not an OS
sandbox for shell commands. Select commands and the operating-system account
accordingly; do not authorize broader command text merely to recover a
blocked workflow.

Historical integration fixture (before dashboard review removal): `python3 tests/terminal_permission_parity.py` against
local debug binaries. It exercises the real MCP requests, dashboard review
endpoint, installed device execution, one-time result journal, cancellation,
existing command gates, credential separation, reconnect and verified upgrade,
using only disposable fixture data. The old-kernel guest harness also tests
the real reviewed-call path.

Optional frozen-upstream reference: `node tests/upstream_terminal_review_reference.mjs /path/to/already-built/DesktopCommanderMCP`. It exercises the actual original normal and post-owner-approval device helpers in a disposable HOME, not the hosted service.

Actual frozen upstream reference passed 3/3 on 2026-12-24 after compiling the exact f293ae3f source and lockfile: normal blocked command refused, owner-reviewed call executed once, and normal call remained refused. Independently used both checksum-verified 55b2ce3 musl CI artifacts to run tests/terminal_permission_parity.py with disposable local authority and device data: 19/19 assertions passed. Exact CI run 51516099147 static and CentOS 7 jobs passed; isolated suite also passed with identical production source and normal CI configuration at experiment commit 1f58dfb7 (run 51517070496). No production device authorization changed.
