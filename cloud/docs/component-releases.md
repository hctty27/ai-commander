# Independent Cloud and Agent releases

AI Commander now supports three separate stable release streams in the same repository.

| Component | Version source | Tag | Published output |
| --- | --- | --- | --- |
| Cloud | `cloud/release.version` | `cloud-vX.Y.Z` | Server tarball, signed Cloud manifest, GHCR image `cloud-vX.Y.Z` |
| Linux Agent | `agent/releases/linux.version` | `linux-agent-vX.Y.Z` | Linux Agent tarball, signed single-platform manifest, installer channel |
| Windows Agent | `agent/releases/windows.version` | `windows-agent-vX.Y.Z` | Windows Agent zip, signed single-platform manifest, installer channel |

Increment **only the desired component version** on main. Run the corresponding
component release rehearsal, then push only its matching tag. The version printed
by the binary and its package metadata is the selected component version; the
Cargo/protocol package versions describe shared implementation dependencies and
do not force version bumps across streams. Every build validates actual crate
names and both local lockfiles, pins source trees including the shared protocol,
and verifies exact build artifacts before signing/publishing. Shared protocol
changes still exercise all impacted CI jobs, and component scope never removes
the real cross-version relay compatibility checks. Do not change permissions or
the existing wire contract when changing release versions.

The last combined release (`v0.3.9`) remains an immutable compatibility baseline.
The Cloud component image bundles this exact, signature-verified historical
channel; Cloud-only releases do not rebuild or republish either Agent. Each
component tag is stable and advances its own history, independent of the other
tags. GitHub's generic "latest" badge is deliberately not used as the component
update authority. GitHub Releases are canonical; R2 mirrors validated immutable
files only. The edge Worker gates each package/installer with the **matching**
current live `/install/linux-release.json`, `/install/windows-release.json`, or
`/install/cloud-release.json` endpoint. Deploy the revised Worker alongside the
first split Cloud version if using R2. Self-hosted Cloud may serve verified Agent
packages directly without R2.

## Activating a new Agent release without a Cloud release

Publishing does not update existing devices or change a running Cloud by itself.
After verifying its release, download only the chosen platform's
`component-channel.tar.gz` from its GitHub release. On the Cloud host, use the
trusted checkout of this release tooling to activate:

```sh
mkdir -p /path/to/cloud-data/release-components
python3 .github/scripts/component_release.py activate \
  --platform linux --version v0.3.10 \
  --bundle /path/to/linux/component-channel.tar.gz \
  --root /path/to/cloud-data/release-components
```

Use `--platform windows` and the Windows release for Windows. The Cloud
container needs read access to the directory, which defaults inside the container
to `/data/release-components` (override via `AIC_COMPONENT_RELEASE_ROOT`).
The command verifies the publisher key, signature, platform, version, archive,
every file and size bound; it creates immutable versioned files and atomically
sets only that platform's active pointer. It refuses to overwrite different
bytes or activate a lower version. Then restart **only the existing Cloud relay**
to reload its channels and recalculate authenticated update offers. No new Cloud
tag/image is needed. The other platform and all paired identities remain
unchanged. The current and earlier activated signed component installer paths
remain usable. A malformed active pointer or channel fails closed; it is not
silently promoted to an unverified package.

Current installation commands do not change. Configuration, pairing, and
approved local execution authority remain untouched by selecting a release.
Existing Agents through v0.3.9 keep using the original unified signed web
manifest; they cannot consume two different version envelopes from its one
fixed URL. Once an independent release is activated, the dashboard indicates
a **one-time local update** for legacy Agents: Linux `ai-commander update`,
Windows tray "Check for updates", or the existing one-line installation
script. Local update uses the platform-specific current installer metadata.
After that first component-version update, Agents fetch the exact signed
`/install/<version>/manifest/<platform>` and ordinary web-based updates work
again, independently for each OS. No false shared-version web offer is generated.
An installed release never lowers its durable anti-rollback sequence. The
30-day signed live-offer validity does not expire already signed immutable
installer bytes.

For subsequent Linux releases, include the exact previously published Linux
binary hashes in the native stopped-upgrade allowlist (as with unified versions).
Missing historical pins cause release validation to fail rather than generating
a wrapper the native installer would reject.

Cloud deployment and Agent activation are intentionally separate operator
actions. Updating the public Cloud tag does not alter Agent release pointers;
activating an Agent package does not replace the Cloud binary/image.
