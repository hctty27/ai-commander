# Windows structured document native ACL parity

The reference is actual DesktopCommanderMCP v0.3.9, frozen commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`. The existing native ninth staging
commit `81f0e4cf8fbdb7dec6d791932e429211a4b9813e` was tested without
product-source changes in baseline commit `957514543c100ada7c4a207a5b9db77d1aa633fa`,
[CI 51652348937](https://github.com/hctty27/ai-commander/actions/runs/51652348937),
job 159661217135, actual disposable Windows standard account and mock loopback
TLS wire. Baseline evidence artifact 17794809892 GitHub archive SHA-256
`124f6932fca861cb172ec09f06188b5f784cbcea1a99754cfea6a4d5f2058256`;
170 PASS lines include real original outputs, baseline observations and cleanup.

## Observed defect

The original retained exact owner/group/DACL and file identity on all ten
authorized existing ordinary DOCX/XLSX rewrite/edit/append cases, and refused
both source-write-denied and readonly files of each format without mutation.
Native baseline's five protected owner+SYSTEM writes succeeded but lost the
exact source DACL; all five inherited writes happened to preserve it. Native
also successfully edited both source-write-denied files via directory
replacement and split both ordinary hardlink targets from their aliases.
Readonly refusals and unsupported ordinary XLSM edit were unchanged. New
DOCX/XLSX inherited ACL matched original. All twelve authorized existing/new
native results re-read through the frozen original matched; unrelated ZIP
members were retained for edit/append.

## Narrow correction

Reuse the existing Windows ordinary text publication capability unchanged:
same-owner, single-link regular NTFS file, normal/archive attributes, anchored
parent handles, native read/write permission and sharing constraints, exact
owner/group/descriptor control/ordered DACL comparison before any staged content,
verified source and stage identity, ordinary atomic handle-relative replacement.
For document append/edit, read the bounded input bytes only from that retained
source handle; no raw path re-open, formula execution, external relationships
or parser changes. Existing XLSX rewrite retains the held-handle size bound.
The previously tested new-file no-clobber hard-link publication route is
identical to ordinary text. There is no permission grant, force-rename,
new format, OS worker, or Unix behavior change. Unsupported source ACLs,
attributes and link cases remain explicit refusals. In-place file IDs cannot
be retained by atomic replacement; source identity is checked until final
publication and the new file's identity/DACL verified afterwards, not a CAS
or power-loss durability claim.

The Windows synthetic regression uses both protected and inherited sources,
actual original and native handlers, denied/readonly/hardlink and malformed
edit/refusal cases, new documents, ZIP and exact owner/group/DACL checks.
The baseline was not deployed. Ordinary XLSM read remains supported by existing
code, but this change does not enable XLSM write/edit or VBA manipulation
(the frozen original can rewrite an ordinary OOXML workbook using that suffix).
Windows isolated PDF/image/document metadata/Office search worker remains
disabled; no claim that mock WSS is the real relay.

Reproduce the native regression with
`tests/windows_structured_acl_candidate.ps1 -Agent target/debug/agent.exe`
on disposable Windows CI after compiling the pinned frozen original to
`frozen-upstream/dist`. Linux bounded native parser regressions remain the
existing DOCX whitespace and shared-formula MCP fixtures.

## Validated candidate evidence

Test-only exact candidate `85686dfbfd18ac753a2839bf340a972d8309079d`,
[CI 51653614648](https://github.com/hctty27/ai-commander/actions/runs/51653614648),
both jobs succeeded. Native Windows job 159665442901 recorded 255 PASS
lines, including 33 actual structured calls (12 authorized successes,
21 refusals), ten authorized existing atomic replacements with exact
owner/group/DACL/attributes and deliberately new file ID, two new documents
with original inherited ACL, twelve refusal fixtures with exact unchanged
bytes/owner/group/DACL/file ID/attributes, both hardlink aliases unchanged,
six exact untouched unrelated ZIP member sets, twelve semantic re-reads with
the actual frozen original, and full disposable owner/account/profile/
fixture/loopback cleanup. No filesystem path or account permissions beyond
the synthetic fixtures. Existing no-clobber primitive is unchanged from
the previously verified native ordinary text unit gate.

Linux job 159665442419: Rust 1.91.1 formatting and locked agent/server build,
48 real isolated relay/MCP DOCX whitespace and XLSX shared-formula PASS
assertions. No Linux runtime changes intended.

GitHub reported evidence archive SHA-256:
* Windows artifact 17795891527:
  `b1f3b63bc7d2eebc8933886d5b708d27031f08aebc63d757ff8386f719e21636`.
* Linux artifact 17796295172:
  `2080b379dc2868bd921abff7a81cf5836c4642108650c7b2a518e5e3788ebedd`.

This is an independent staging candidate only, not a release or deployment.
