# Windows OS-user one-click lifecycle candidate (not activation)

The current public v0.1.0 Windows route and its immutable artifacts remain
unchanged. This candidate is future-only; its exact approved-package row is
null. It cannot install, pair, start or elevate with no approved package.

The default one-click lifecycle is intended to install and automatically
start a persistent same-SID task. It deliberately refuses before any action:
native real foreground readiness and graceful owner-bound session stop,
a stopped v3 boot definition, and reconnect support must be verified first.
Do not serve this candidate as the production alias or silently fall back.

The separate explicit `-ForegroundOnly` route is a developer proof scaffold,
also gated on a future independently approved exact package with real active
foreground capability. It uses the actual ordinary local Windows account,
known profile/prefix and machine name, one local INSTALL confirmation for
current-account access, no directory or command prompts. It verifies exact
native v3 image/receipt/SID, pairs, performs the verified dormant handshake,
then calls the future active `remote --run-os-user --prefix` CLI. The exact
native authenticated ready marker is required; failure retains installation
and pairing. It never registers a task or elevates. Existing same-artifact v3
receipt can be observed without mutation or re-pair; old scoped or unknown
installations refuse migration and retain exact existing state. The existing
stable scoped upgrade flow is separate.

Future automatic startup must use a native trusted one-shot readiness
probe/owned graceful stop, then exact stopped v3 task XML tied to local SID,
canonical prefix and verified binary hash. The elevated bootstrap must
independently fetch an exact approved helper/archive into protected admin
staging and validate bounded native XML with exact digest/SID/action before
any task registration. The task should run under the selected ordinary SID,
LeastPrivilege, password BootTrigger where necessary, never SYSTEM or admin,
no automatic user-rights grant, no execution-policy bypass. Existing exact
task collision refuses overwrite; failed start only rolls back the exact
new stopped task, not a running or mismatched task. Actual OS UAC and account
password remain normal system authorization. Do not claim unattended reboot
without separate disposable VM proof. Native legacy service --boot for v1/v2
does not authorize v3; no guessed flags or handcrafted XML are enabled here.

The gate fixture uses only synthetic non-release row values, actual standard
Windows account, and explicit mocked refusal paths; it performs no download,
pairing, foreground live session or task. Actual native dormant pairing
proof and active foreground runtime proof are separate prerequisites.
