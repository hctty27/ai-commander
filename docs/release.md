# Agent component releases

Linux and Windows public release versions are independent:
`agent/releases/linux.version` and `agent/releases/windows.version`. Update only
the intended platform; shared implementation and protocol changes still test
both affected Agent platforms. The Cargo crate versions are implementation
metadata and do not force the other public component version to change.

1. Commit the intended version on main after review.
2. Run the corresponding **Component releases** rehearsal.
3. Push only the exact matching stable tag `linux-agent-vX.Y.Z` or
   `windows-agent-vX.Y.Z`. The workflow verifies the source tree, package,
   protocol tree, mandatory native and cross-version tests, signed history,
   immutable package/channel and mirror before independent publication.
4. Cloud activation is a separate operator action, documented in
   [AI Commander Cloud](https://github.com/hctty27/ai-commander-cloud).

The last unified release v0.3.9 and existing historical Cloud images/tags
remain immutable. Older release workflows remain in their original Git tags;
do not rebuild or replace already published assets. Agent update origin,
publisher key, package names and public release URLs are unchanged.

Future R2 mirrors write only `agent/linux/vX.Y.Z/...` (Linux newer than
v0.3.10) or `agent/windows/vX.Y.Z/...` (Windows newer than v0.3.11), including
the existing platform installer names and `packages/` path. Historical R2
keys remain where originally published; the new writer refuses all writes
to those historical component versions. Each put is create-only, and the
downloaded object's bytes and SHA-256 metadata must match before success.
The Cloud Worker independently maps the unchanged public `/install/vX.Y.Z/...`
URLs to the appropriate stored objects.

Agent production builds need only the Agent workspace. Cross-component test
jobs check out an explicitly pinned public Cloud fixture, proving the real
authenticated relay/update contract without making the Cloud a build dependency
or changing user devices. See [CI scope](ci-component-scope.md).
