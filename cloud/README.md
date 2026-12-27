# AI Commander Cloud

Cloud contains the relay, account authentication, OAuth/OIDC, dashboard and immutable released installer snapshots. It does not link the device runtime. The separately maintained public wire and tool catalog is in `../agent/protocol`.

Build and test in this directory:

```sh
cargo build --locked --bins
cargo test --locked --lib
```

The native Agent builds independently under `../agent`. The Cloud's local installer release snapshots are byte-pinned published files, not mutable Agent candidates. The optional signed web-update control feature is not enabled.

Cloud-only account HTTP fixture: `python3 tests/tenant_account_http.py` (isolated synthetic TLS and mail). The optional full native integration fixture requires an independently built Agent executable staged into the test target, not a Cloud dependency.
