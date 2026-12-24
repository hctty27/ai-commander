# Native Windows foreground device integration gate

This test-only candidate combines actual Windows credential/preferences,
history, process backend, local-token elevation checks, native console stop
handling and the truthful Linux-only installer dispatch gate. It uses the
locked Rust 1.91.1 full device-runtime binary, not a library-only or fake agent.

The runner tries only an existing WSL availability query (no installation or
risky machine changes). The fallback **mock wire** fixture is local-only TLS,
not the real relay. It exercises the actual binary's private pairing verifier,
TLS/WSS trust, device identity, read/escape checks, history, remote shutdown,
reconnect without new pairing, mismatched/matching logout receipts and local
state. This does not establish production relay/server compatibility. Console
events are tested by the real native agent unit tests, not simulated in the
wire fixture.

A new random disposable standard local runner account uses normal Windows
logon, is not in Administrators, and never bypasses elevation policy. Passwords
and mock generated tokens are never emitted. Only the newly created fixture
directory is granted access; existing ancestors and user permissions are
unchanged. State itself must retain exact protected owner-only ACL. The
account, profile, owned processes and synthetic directories are cleaned in
finally paths. The test does not touch any real device/user server, release,
or production credentials.

Native Windows installer/upgrade/remote/service/uninstall are explicitly
unsupported in this foreground phase, not fake successes. Linux help/installer
unit tests remain intact. Windows full real-relay pairing and native installer
lifecycle still require separate evidence before claiming Windows completion.
