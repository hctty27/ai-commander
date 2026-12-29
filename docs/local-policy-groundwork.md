# Local policy groundwork (not enabled)

The device runtime still uses its existing single-root, local exact-command
policy. This milestone adds only a serializable, versioned candidate model,
legacy policy conversion and a lexical selection layer. Neither installation
nor MCP changes, and no multi-root or host-wide access is advertised.

A later integration must:

- Obtain explicit local owner consent, retaining existing scope automatically
  for legacy installs. Write and read the policy only using the existing
  locked owner-only Store's atomic persistence path (with the state and install
  directories validated by the native Unix/Windows guards).
- Reject zero roots, a filesystem root, overlapping or ambiguous roots, and
  overlap with protected installation/state. The first selected root is the
  relative-path anchor; an absolute path selects the corresponding root.
- Attach held capabilities to selected roots before dispatch. A lexical
  selection is not a filesystem security boundary. Continue native no-follow
  and path/identity/ACL guards. Check every path argument, including nested
  document source/output/image basedir arguments and every read_multiple item.
- Keep cross-root mutations unavailable until explicit platform-specific
  no-clobber and identity/ACL tests establish safe behavior. Do not silently
  route a cross-root operation through the primary capability.
- Keep the current exact command policy and separate approval boundaries.
  There is no new command parser, host-wide file grant, operating-system
  elevation, credential migration, remote policy mutation, or new tool here.
  Shell cwd is not an OS sandbox.

Synthetic unit tests cover migration serialization, read/write/root
selection, explicit refusal of cross-root moves, empty/overlapping/protected
roots, malformed state bytes, and Unix canonical alias overlap.
Run `cargo test --locked --lib local_policy_` on Linux and Windows; then
integrate the policy in separate tested stages.
