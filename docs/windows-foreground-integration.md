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

## Observed native evidence

- Exact isolated test branch commit `144249ec71b3a88f810912077bfcb75fb866586e`: [native Windows 2022 CI 51582447076](https://github.com/hctty27/ai-commander/actions/runs/51582447076), 32 foreground assertions passed. Genuine fresh local standard account through normal logon; one HTTPS mock pairing verifier, two WSS ready/read/outside-root rejection/history/shutdown rounds; protected owner-only state, credential and history ACL verified; persisted credential reconnect without re-pair; mismatched receipt retained credential, matching receipt removed it, repeat logout made no remote request. All synthetic account/profile/private state/mock files removed. Mock wire counts start1/poll1/ws2/read2/escape2/usage2/shutdown2/revoke2/errors0.
- Exact unchanged product source in [CI 51578719789](https://github.com/hctty27/ai-commander/actions/runs/51578719789): native Windows agent unit and isolated Ctrl+C/Ctrl+Break tests 8 passed (2 subprocess fixtures ignored in parent), Linux actual agent/installer unit tests 10 passed (2 subprocess fixtures ignored in parent), Linux help unchanged. Later CI corrected only test harness. The native foreground build used the format-only patch recovered from the SHA-256 verified final CI artifact; the core includes those exact formatted source blobs.
- No pre-existing usable WSL distribution confirmed. The loopback mock is not a real Linux relay. Actual production relay pairing, Windows native installer/upgrade/service and Windows isolated PDF/Office worker remain unverified or unsupported; system-wide Windows process listing is not implemented (owned sessions only). No release/deployment.
