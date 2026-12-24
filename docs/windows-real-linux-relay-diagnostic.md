# Isolated native Windows installed agent to actual Linux relay diagnostic

This test-only branch builds the real release-musl relay from the exact same
repository revision as the native Windows agent. The Linux guest is the
existing signed CentOS 7 kernel archive (GPG verified using the pinned key and
SHA-256), statically linked BusyBox and server, and the e1000 dependency
closure from that same verified RPM. No host mount, disk or real user data.

The Windows runner image has official MSYS2, not a listed preinstalled QEMU.
Use its trusted package signatures and exact QEMU package 11.2.0-1. No
signature checks are disabled. The QEMU project documents the MSYS2 build
distribution and restricted user-mode host forwarding:
- https://www.qemu.org/download/
- https://packages.msys2.org/packages/mingw-w64-ucrt-x86_64-qemu
- https://www.msys2.org/docs/updating/
- https://www.qemu.org/docs/master/system/invocation.html
- https://github.com/actions/runner-images/blob/main/images/windows/Windows2022-Readme.md

The guest has NIC 10.0.2.15 only, no configured default route, QEMU user
network restrict=on, loopback-only host forwarding and a guest-local TCP
byte relay to 127.0.0.1:8765. TLS is terminated by the actual isolated Linux
relay; verification remains end-to-end. The original server bind/security
guard remains unchanged. The Ubuntu prep job first proves actual boot,
TLS and anonymous denial; the Windows test additionally proves native agent
as a fresh standard account, owner approval, actual MCP read/escape/history,
reconnect same identity, scoped shutdown and durable self-revoke. The host
uses only local-preview test owner credentials, **not named production OAuth**.

Only the static public guest inputs and their manifest are transferred
between jobs. Synthetic CA/leaf and private owner token are generated locally
on the host executing QEMU, never in uploaded artifacts. No credential or
private guest archive is uploaded; the evidence contains only redacted
synthetic stage assertions. Guest process and local disposable account,
profile, fixture and state are removed. If the signed package cannot be
installed, the kernel/driver or network fails, or native lifecycle assertions
fail, the workflow fails rather than substituting a mock relay. No production
endpoint, actual user device, service registration, document worker, or
native service mode is involved.
