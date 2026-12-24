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
