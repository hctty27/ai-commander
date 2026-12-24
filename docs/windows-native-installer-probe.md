# Native Windows executable installer primitives (test-only)

The existing Linux installer verifies /proc/self/exe (actual executing inode),
private paths, same inode, single link, SHA-256, exclusive state lock and ordered
upgrade journal. A Windows pathname is not equivalent to /proc/self/exe. This
standalone probe establishes data about actual Windows loaded-image behavior
before selecting an installer implementation; it does not implement or claim
Windows installer, upgrade, remote, uninstall or service support.

The fixture copies only its own CI-built executable into a new protected local
NTFS synthetic prefix under RUNNER_TEMP and runs that owned synthetic copy. It
checks a distinct protected owner-only executable DACL with owner execute
permission, while state/launch/receipt retain their existing no-execute ACL.
It observes actual normal rename and basic native replacement of the running
synthetic image (never force flags), queries native module/mapped/process image
names before and after, and verifies the identities/bytes of renamed/substituted
files. Whether native attempts succeed or are refused, the outcome is recorded;
the pathname APIs are not assumed to be a stable executing-object handle.

After the child exits a separate stopped synthetic executable tests exclusive
publication refusal on existing destination, mismatched ID refusal,
no-delete-share refusal without alteration, and same-directory atomic replacement
retaining exact source file ID, complete flushed bytes and protected executable
DACL. An ordered receipt primitive verifies exact held non-executable file before
object-bound deletion, leaving other state untouched. This does not yet test
full crash/restart journal state machine or authenticate SHA-256 of the actual
running image, nor does it establish power-loss metadata durability.

All paths and bytes are synthetic; no real credentials, downloads, service
installation, running production executable, external network or persistent
device modification. No changes to Linux or production runtime. Native installer
design must account for actual running-image/path behavior and require stopped
lifecycle authorization rather than assuming generic file sharing proves it.
