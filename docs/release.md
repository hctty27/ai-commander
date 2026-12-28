# Release workflow

The Agent and Cloud publish from the same stable tag. A normal PR or main
push never publishes a package or changes production. A manual run or a PR that changes the release pipeline is a full non-publishing
dry run, including an isolated ephemeral signing key and a local Cloud Docker
image. Routine product-only PRs do not trigger this release workflow.

## Publish a stable version

1. Update `agent/Cargo.toml`, `agent/protocol/Cargo.toml`, `cloud/Cargo.toml`
   and their corresponding local-package entries in both lockfiles to the new
   version. Run the normal PR CI and merge to main. Check version consistency:
   `python3 .github/scripts/release.py validate --tag v0.3.1`.
2. Once the desired commit is on main, create the stable tag and push it:
   ```sh
   git tag v0.3.1
   git push origin v0.3.1
   ```
3. **Release AI Commander** validates that the tag matches all manifests and
   lockfiles and points to main history. It builds Linux x86_64 musl Agent,
   Windows x64 Agent/tray, and Linux x86_64 musl Cloud packages in parallel with
   the full compatibility workflow. It re-verifies the exact artifact
   bytes and source/run provenance before signing.
4. Configure the existing matching Ed25519 private key once as the repository
   secret `RELEASE_SIGNING_KEY_PEM` (never commit it). The workflow requires the
   pinned publisher key identity; an absent/mismatched key prevents publication.
   The signed `official-release.json`, release manifest and SHA256SUMS accompany
   the exact packages. Release sequences are derived monotonically from stable
   version components (21 bits per component); do not use larger arbitrary
   sequences when manually refreshing a signature.
5. A Cloud Docker image is built from the exact verified server binary, runs
   as UID/GID 65532 like the current deployment, and passes an isolated
   startup/byte-identity check. The tag is pushed to
   `ghcr.io/hctty27/ai-commander:v0.3.1`, and the OCI digest is recorded in the
   GitHub Release. The package must be accessible by the deployment host
   (configure GitHub Packages visibility or pull credentials once as required).
6. The release is first created as a draft with all assets, then made latest
   stable. Existing published versions are never overwritten. No manual
   build-run IDs are required.

The old v0.3.0 release workflow remains available in the historical Git tag;
its superseded main-branch definition has been removed. Immutable historical
installer snapshots remain in the repository. Starting with v0.3.2, the workflow
builds a separately signed `release-channel.tar.gz` from the final Agent
archives and exact installer pins, retaining signed earlier release identifiers
and immutable script snapshots. The image includes the matching channel. A
non-publishing dry run uses an ephemeral signing key which the actual Cloud
binary rejects; only the pinned publisher key activates the production channel.
The workflow does **not** mutate production. Deploying a verified new Cloud image
automatically selects its release for one-click installation, the localized
aliases, versioned installer metadata, and signed web updates. Web update offers
expire with the signed manifest and continue to require account authorization
and existing local consent. Immutable installer metadata does not expire.
An artifact-only release is not proof of a reboot or production deployment.

## Deploy Cloud separately

Use the released OCI digest from `release-manifest.json`, with the existing
Compose configuration, persistent database/TLS volumes, network and environment.
Remove the old local `build:` entry only when switching a deployment to the
registry image. Preserve its service arguments and credentials. Pull the pinned
image and recreate just the relay service during an approved maintenance window.
For a binary-only deployment, extract the official `release-channel.tar.gz`
at `/release-channel` with read-only, service-readable files. The binary
checks the signed index, release identity and archive hashes before serving
that channel. If no bundle is present, the legacy v0.3.0 routes are retained;
an invalid bundle fails closed rather than advertising a false latest version.

## CI structure

- **AI Commander CI**: one scoped workflow per PR or main push (not every
  development-branch push). Agent = Linux and Windows; Cloud = server; changes
  to the shared protocol check both, frontend/web/assets also require the
  deterministic frontend build. Documentation-only changes complete the scope
  check without compiling; ambiguous changes run all checks. A newer PR run
  cancels an obsolete one.
- **Full compatibility**: real/native and specialized lifecycle, permission,
  installer, dashboard and frozen upstream regression checks consolidated in one
  workflow. Runs for releases or explicit manual checks, not ordinary PRs.
  Release-pipeline PRs exercise it in non-publishing dry-run mode. The actual
  systemd service proof remains a manual opt-in.
- **Release AI Commander**: verified package/OCI build, signed manifest,
  publication on a stable tag only. The release workflow calls full compatibility.
- **Benchmark**, **Sign Official Release**, **Full Ubuntu VM systemd boot proof**,
  and **Frozen upstream PDF link reference** remain independent special-purpose
  workflows.

Old workflow names and run history on GitHub remain historical records.
