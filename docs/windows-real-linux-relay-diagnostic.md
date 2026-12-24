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

## Diagnostic retry

Initial run 51594567740 built the exact static server and verified the signed
RPM and e1000 module successfully, but timed out waiting for guest TLS
readiness. Windows was skipped. The retry emits bounded redacted serial
observations and reuses the immutable archive from previously green exact
integration commit 8c9b5e0a726acc62a21bb00cb6b4077ee8b930f5, workflow
51591492728, artifact 17770875640, ZIP SHA-256
075c9147d0caf7f21ca0caa2bdd78f937f74ae8267099d7f411d2a56ba0ca2bd,
with inner server SHA-256 verified; this branch changes only tests/docs.
No change in TLS, network restriction or product source.

The bounded retry run 51596171673 verified the immutable ZIP and server
checksums, signed RPM, actual 3.10 kernel, e1000 module and assigned guest
NIC, and the real Linux HTTPS/WSS relay listening on 127.0.0.1:8765. Guest
readiness failed because the signed Ubuntu BusyBox lacks the tcpsvd applet.
A test-only static C forwarder replaces only that fixture transport, with a
fixed guest 10.0.2.15:18765 -> 127.0.0.1:8765 endpoint, 16 child limit, 240
second alarm and 32 MiB per direction. It runs without root, no arbitrary
destination, no TLS termination, no logging. Code and binary SHA are part
of the isolated test and manifest; no product changes. Strict TLS and QEMU
restricted loopback host forwarding remain unchanged.

Run 51596943214 passed the actual isolated Linux guest TLS gate, including
anonymous denial and untrusted certificate rejection. The native Windows
agent built, but package setup stopped before QEMU execution when an overly
strict inspection demanded explicit per-repository policy. The observed
global pacman policy was PackageRequired, PackageTrustedOnly,
DatabaseRequired and DatabaseTrustedOnly; absent repo-level SigLevel
inherits this default under pacman.conf(5):
https://man.archlinux.org/man/pacman.conf.5.en . The next test checks this
strict global policy and all configured repository overrides, accepting only
the four required/trusted flags (or absence/inheritance). No trust policy
is changed. Reuse the immutable passed public Linux guest bundle, workflow
51596943214 artifact 17772548933, ZIP SHA256
faa1a37504f784f2ac1faf16899cee46c8efc45b50829779045038bf12ac754e.
Source and every contained SHA are verified before launch. This skips
unrelated Linux build and boot repetition; Windows package and actual
standard-user lifecycle still must pass.

Run 51598103657 verified the immutable public bundle and strict global
signature policy inherited by all repositories, updated signed MSYS2, installed
exact QEMU 11.2.0-1 and checked 294 files with zero missing. Launching the
console executable under the unrelated PowerShell environment returned 1
without a version string; no VM was started. One diagnostic retry resolves
the official UCRT64 environment from MSYS2, verifies package file ownership,
captures subprocess exit code/stdout/stderr with the exact verified executable
and working directory, and builds Rust only after version gate. Failure stops
before any native guest lifecycle. No trust policy or product changes.

## Exact PE import evidence

The final UCRT64 launch check in run 51599194801 returned real native exit
`0xc0000135` (STATUS_DLL_NOT_FOUND). Offline read-only inspection of official
QEMU 11.2.0-1 package archive SHA-256
caee131308d9d18c943088ba883c34a86aadd06414e96c1ffc27c1c0dc4af885
and exact console PE SHA-256
35b741d707d4b2ab7a1d8323491d2980fec3eef36addb693f7000f6edc50463c
(which matches the independently signed installation) establishes a direct
import of libncursesw6.dll not declared in the exact .PKGINFO. The actual
runner's QEMU installation package transaction did not include UCRT64 ncurses.
Official UCRT64 ncurses 6.6-5 package explicitly provides this library:
https://packages.msys2.org/packages/mingw-w64-ucrt-x86_64-ncurses . Its
archive SHA-256
1b06207bdd4fb14f9d227775d29527ffc06bb75d7457a4796e00c6480677c432
and extracted DLL SHA-256
e7d6942ebb3f2ca60050ee6bcaf361b2ef2516de308589ee2c49d81df9b83a47
were independently verified offline and never executed. Its PE imports
only normal Windows system/CRT APIs and already supplied libwinpthread.
The targeted test first verifies the exact DLL is absent and the loader
status is reproduced, then installs only the missing signed pinned official
ncurses package with unchanged strict trust policy, checks package archive
and file hashes, ownership, and exact QEMU version. No arbitrary DLL download
or path changes. Native gate and actual guest lifecycle remain mandatory.
