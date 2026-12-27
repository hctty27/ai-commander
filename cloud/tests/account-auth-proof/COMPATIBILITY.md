# Archived account-auth proof harness

The four historical proof files were moved byte-for-byte. They used the old
shared source tree, including `src/wire.rs`. The current Cloud tests live in
the independently compiled Cloud library and `tests/tenant_account_http.py`.

To reproduce the exact historical standalone proof, use an isolated checkout:

```sh
git worktree add --detach /tmp/aic-auth-proof-d37f364 d37f364b7ad4fe30a290e870323538392f69668b
cd /tmp/aic-auth-proof-d37f364
cargo test --manifest-path tests/account-auth-proof/Cargo.toml --locked
```

The relocated historical source is retained for provenance. It is not an
extra active Cargo workspace or dependency, and the current Cloud uses the
shared protocol crate rather than a second copy of the wire source.
