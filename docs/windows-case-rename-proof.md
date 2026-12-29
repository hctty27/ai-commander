# Windows ordinary case-only rename proof

The Windows `move_file` existing-destination branch supports the narrow case-only
rename of one ordinary, singly linked writable regular file in the same verified
case-insensitive NTFS directory (e.g. `Readme.txt` to `README.txt`). The held
directory and source identity are checked, and the native rename is **no replace**.
It does not create temporary names, weaken existing authorization, or add a
general overwrite path.

The frozen v0.3.9 reference
(`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`) and the candidate were compared on
a disposable Windows Server 2022 hosted runner using actual standard-account
identity, native file IDs, attributes/link count, ACL/owner, bytes, and
timestamps. [Scoped proof run 52061017267, job 160973809197](https://github.com/hctty27/ai-commander/actions/runs/52061017267/job/160973809197)
verified exact public success content and status and the changed on-disk name,
including ordinary relative and canonical absolute paths. It also verified the
existing authorization boundaries and refused ambiguous aliases, locked and
read-only source files, same spelling, and separately named hardlinks without
modifying the files.

Intentional preview differences remain: no clobber of a distinct existing file
and no case-only rename of multiply linked source files. The original's broader
overwrite/hardlink behavior is not enabled. Parent directories that report
case-sensitive or unknown settings are refused by the runtime. A distinct
case-sensitive directory/leaf fixture could not be created by the disposable
ordinary account (`fsutil` exited 1); this control is **not runtime-verified**,
and the proof did not elevate or change system settings to force it.

The permanent `windows-case-rename-proof.yml` gate uses the exact prior
primitive and original-first test harnesses. It is scoped to relevant changes
on main/PR and manual workflow dispatch; the generic CI does not duplicate the
ignored standard-account primitive. This proof does not establish equivalence
for all Windows move behavior or change Linux moves.
