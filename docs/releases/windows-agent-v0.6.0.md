# v0.6.0

- Advertise optional metadata-only device-memory verification on the existing authenticated native runtime. The check uses existing OS-account path protection and returns only object kind, size and modification metadata, never file contents or a command result.
- Older Cloud servers ignore the additive capability. Existing file operations, pairing, update signatures, and OS-account authorization are unchanged.
