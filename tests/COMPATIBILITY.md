> Cross-component proofs use the explicit pinned test-only Cloud checkout recorded by `.github/actions/cloud-fixture`; Agent builds/local tests do not require it. The historical relocation mapping below is retained as audit data, not a current source-tree declaration.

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

For a mixed *current* regression, build Agent and Cloud independently and
stage exact compiled binaries into a disposable legacy-shaped test directory:

```sh
cargo build --manifest-path agent/Cargo.toml --locked --bin agent
cargo build --manifest-path "$AIC_CLOUD_FIXTURE_ROOT/cloud/Cargo.toml" --locked --bin server --bin auth_server
stage="$(mktemp -d)"
rmdir "$stage"
python3 agent/tests/stage_mixed_workspace.py --output "$stage" --bin agent --bin server --bin auth_server
python3 "$stage/tests/device_metadata_parity.py"
AIC_TENANT_RELAY_MATRIX=1 python3 "$stage/tests/tenant_account_http.py"
```

The adapter records the exact source commit, binary workspace, SHA256 and
length, copies only tracked fixture inputs, rejects divergent duplicate
fixtures, and never creates a combined Cargo workspace. For static-musl
workflows pass `--profile release --triple x86_64-unknown-linux-musl`; optional
examples are selected with `--bin examples/performance_driver` or
`--bin examples/legacy_smoke`. The frozen original checkout is accepted only
at the known exact reference commit via `--frozen-upstream`.
Do not make the Cloud depend on Agent runtime or use real device/account data.
The old root-level copied fixtures are retained until the canonical
cross-workspace CI adapter is independently proven; this file does not claim
that every historical fixture has already been run against the split.
