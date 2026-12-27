# Historical and mixed-workspace compatibility fixtures

The native Agent and Cloud have independent Cargo workspaces. All earlier parity
fixtures and original-reference data are retained here with their historical
relative paths. The machine-readable exact relocation list is
`workspace-relocation.json` in this directory.

For new native-only tests, build the Agent with:

```sh
cargo build --manifest-path agent/Cargo.toml --locked --bins --examples
cargo test --manifest-path agent/Cargo.toml --locked --lib
```

Run an individual historical fixture from its intended working directory and
check its documented inputs. Historical tests that use the old single-workspace
layout, old tool feature names, frozen original implementation, or original
release source are **not** evidence of the current split product until their
path/feature adapter is tested. The exact baseline can still be reproduced:

```sh
git worktree add --detach /tmp/aic-compat-d37f364 d37f364b7ad4fe30a290e870323538392f69668b
cd /tmp/aic-compat-d37f364
# Run only the chosen original compatibility fixture and its documented
# original test prerequisites; use a disposable local fixture environment.
```

For a mixed *current* regression, build Cloud independently and stage only
the matching compiled Cloud test server into an isolated Agent test target
when an existing test expects both binaries in one target/debug directory.
Do not make the Cloud depend on Agent runtime or use real device/account data.
The old root-level copied fixtures are retained until the canonical
cross-workspace CI adapter is independently proven; this file does not claim
that every historical fixture has already been run against the split.
