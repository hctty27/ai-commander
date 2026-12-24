# Native Windows stopped-artifact installer (staged)

This phase implements actual Windows x64 local install, same-policy reinstall
and stopped external-artifact uninstall. It does not start a device, download
artifacts, change server authorization, create a service or implement upgrade.
The existing Linux installer source and dispatch semantics are unchanged.
Windows installed `remote`, `upgrade` and `service` continue to refuse
explicitly; direct foreground run/logout remain available.

## Safety and lifecycle

- Run as a normal local account with the existing native elevation gate. Fixed
  local NTFS only, absolute prefix and dedicated authorized root, held ancestor
  directory handles and native volume/file-ID overlap checks. New prefix
  creation is exclusive; an existing prefix is never silently reused.
- Independently provided SHA-256 is required. Current mapped image native name
  is resolved on the verified local drive with relative no-reparse handles;
  cached current_exe provides only the candidate drive, never image identity.
  Require one regular link, compare mapped native name before/after acquisition
  to the actual held file native name; hold no-write/no-delete sharing through
  bounded (512 MiB) streaming SHA-256 and copy. This is not an authoritative
  kernel image-section file-ID API. Refuse unresolvable/changed paths.
- Separate exact protected owner-only executable DACL includes execute rights;
  ordinary launch/state/credential/history/lock DACL remains non-executable.
  Private exclusive temporary creation, flush complete bytes, reread verified
  executable checksum, verify held temp/native identity, native same-directory
  no-replace rename. Cleanup on error deletes only the held temp.
- Launch config follows original local authorization schema and validates exact
  relay/root/name/commands/checksum. Hold actual private state Store lock and
  verify same native state directory identity. Reinstall only after prior
  removal with identical verified artifact and local policy; launch config and
  all state retained. Pending upgrade journal refuses any lifecycle mutation.
- Windows uninstall requires explicit absolute prefix and separate stopped
  artifact; validate config, held state lock, no pending receipt, executable
  DACL/native type/single-link, SHA-256, then mark exact held DELETE handle.
  Running installed mapped image refuses; active mapped executable that OS
  cannot delete safely remains. Confirm binary path absence; keep launch
  config/state and remote authorization. Repeated absence is idempotent.
- FlushFileBuffers and native rename/disposition establish observed visibility,
  not NTFS power-loss directory metadata durability. Windows upgrade needs a
  separate actual ordered journal recovery port, and installed remote must
  retain mapped-name/verified installed handle across runtime.

The disposable Windows runner test uses the actual binary and a normal fresh
standard local account, synthetic source checksum, no actual relay/network,
no real credentials or existing machine paths. It verifies digest mismatch,
overlap, non-clobber, exact protected ACL and checksum, active image refusal,
live state lock/pending journal/hardlink/tamper refusal, stopped uninstall,
idempotence and same-policy reinstall. All owned state/account/profile/fixture
cleanup is checked. No production deployment or release.
