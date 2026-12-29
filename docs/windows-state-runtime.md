# Windows device credential state: native runtime gate

This phase isolates the original Unix implementation unchanged except for sharing
the public Credential type, and adds the actual Windows state implementation.
It is not a Windows full-agent release: history, process, tool authorization and
other native paths must be integrated and tested separately.

Windows state is restricted to an absolute fixed local NTFS drive path. It walks
each directory by native relative handles, refuses reparse points and ambiguous
components, and retains the full no-delete-share directory chain. Drive aliases
and UNC/redirected/non-NTFS paths fail closed. Local volume and 128-bit file ID
chains detect state/capability overlap (including case aliases). State itself,
lock, credential and preference files use the real process-token SID, private
protected owner-only DACL, exact object type, and single-link file invariant.
Existing opaque inherited ACLs are refused rather than widened.

Credential/preferences write uses private exclusive temporary creation,
FlushFileBuffers, native same-directory rename on verified handles, and
object-bound temporary cleanup. An absent destination is never overwritten if
it appears before the rename. Existing private destination ID is checked before
rename. No force/POSIX flags, no external resources. A live blocking handle
returns error rather than bypassing sharing. As on Unix, the private state and
exclusive lock exclude cooperating agents, not arbitrary concurrent actions
by the same owner. Windows successful rename/disposition proves visibility,
not power-loss or restart metadata durability.

Logout uses the same credential loaded by the real caller, tracks its native file
ID, validates the saved credential and relay on a held DELETE handle after
receipt confirmation, and deletes that object only. Same-byte replacements
with a new file ID are refused. The existing public Store methods are retained.
Windows history_file remains a compatibility path accessor; the history
runtime must be moved to the retained private state capability before full agent
Windows support is claimed.

The focused CI test builds actual src/agent_state.rs and src/device_config.rs
with the repository lock, independently of other not-yet-ported device modules.
It uses generated synthetic local files only, no service, private user files,
network credentials, or production state. Linux runs the same lifecycle tests.
