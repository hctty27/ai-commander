# Future Windows installed multi-root authorization: review candidate

`scripts/install-remote-windows-persistent-v2.ps1` is a **future-only source
candidate**, not a published or live installer. It is not wired to the
current HTTP aliases or immutable preview.1 routes. No future release tag
or package has been approved or made available by this candidate.

## Package and local consent boundary

The retained preview.1 catalog entry and exact archive/executable pins refer
only to the already published preview.1; its flags are `Boot=false`,
`MultiRoot=false`, `Cas=false` and the helper pin is empty. It cannot enable
multi-root authorization or persistent setup. The explicit legacy
`-ForegroundOnly` and `-InstallOnly` modes may still use that known single-root
artifact. Default persistent setup and every explicit additional root are
refused until the future capability is approved, before download, installation
or elevation. Current/versioned scripts and routing remain unchanged.

To activate a future release, independently verify the actual published tag,
source, outer archive bytes/length, exact member allowlist, inner manifest,
native executable bytes/length and exact boot-helper digest, then explicitly
approve the immutable catalog row and target pins in this candidate. Set
`MultiRoot`, `Cas` and `Boot` only for the exact artifact whose respective
native behavior, guarded upgrade and persistent helper have been verified.
Do not infer capabilities from SemVer or a GitHub latest endpoint. Unattended
reboot requires separate actual evidence; product packaging must describe it
truthfully. The synthetic proof below does not authorize release activation.

The installer runs as the existing ordinary non-administrator account, not
SYSTEM. It never creates a user or grants a Windows account new rights.
Choose an existing primary absolute fixed NTFS directory; read-only is the
default. For each of up to 31 optional additional directories, independently
choose READ or WRITE. These choices can be entered interactively or supplied
explicitly through the additional-read/additional-write arrays. Interactive
order is retained; explicit arrays are listed read grants followed by write
grants. Duplicate, nested, nonexistent, unsafe/reparse, or installation
prefix-overlapping locations must be rejected; the native capability/identity
check is authoritative. No directory is inferred from the account home, drive
root, or another grant. The primary and all additional grants, exact shell
command selections, device name, relay and prefix are displayed before local
INSTALL confirmation. The selected file-tool directory set is not an OS
sandbox for terminal commands; exact approved commands use the account's OS
rights. Secondary roots support the verified limited secondary file-tool
scope, not all primary operations.

The native install flags are the primary `--root` and optional
`--allow-write`, with one `--allow-root-read` or `--allow-root-write` for each
additional root. With no extra roots the stored launch schema remains v1;
with one or more it is v2. The exact native saved versions, ordered canonical
roots, writable flags, command lists, relay and artifact pin are checked
against local selection before pairing. Invalid/changed receipts fail closed.
The installer still rechecks independently pinned archive and image bytes
and inner package members; no runtime authority is delegated to test pins.

## Existing installations and boot path

Rerunning against an existing prefix rejects new scope-selection arguments.
It reads the bounded launch receipt and actual installed executable digest,
matches the approved catalog and v1/v2 capability, and makes no same-version
changes. A verified newer package prompts for explicit stopped upgrade using
native CAS (`--from-sha256`) against the observed digest. A matching interrupted
journal can be recovered only with its exact independently approved target.
Pairing, all previously selected roots, access modes, name and exact command
lists must remain the same; the candidate does not silently migrate v1 to
v2, re-pair, or register/start/stop a previously installed task. Existing
active native state locks are not bypassed. Any observed hash/receipt/lock
uncertainty is refused. The active same-version observation in the isolated
proof was exactly “already up to date. Nothing changed”; this establishes only
that the verified installed artifact matched and the wrapper did not modify
it. It does not revalidate live authorization or the health of a production
device.

For an independently approved boot-capable package, default fresh setup
requires separate explicit BOOT selection, actual foreground pairing under
the ordinary user, stopping that pairing console, and explicit PAIRED
acknowledgement. The native stopped paired `service --boot` prints an exact
password-based BootTrigger, LeastPrivilege, resume-only task. Separate ADMIN
consent and real UAC approval are needed before the fixed trusted bootstrap
can independently download the pinned helper into an administrator-owned
protected Program Files stage. Only that independently verified helper may run
elevated. The reviewed helper accepts the exact enabled ordinary-account
credential locally and exact task confirmation; it never runs the agent as
SYSTEM, grants batch logon rights, or force-stops an existing task. It checks
the existing image/hash, task definition and DACL, and can register and
demand-start the exact task. There is no implicit background task adoption or
automatic repair. Cancellation/failure retains verified ordinary installation
and pairing; use the separate verified manual stopped process, not forced
termination or reinstall. The elevated bootstrap and helper remain separate
from local grant selection; neither needs to read or broaden the user policy.

## Actual isolated Windows evidence

The exact future installer and fixtures were exercised in
[Windows proof 52064719207 / job 160985572944](https://github.com/hctty27/ai-commander/actions/runs/52064719207/job/160985572944)
on Windows Server 2022 using an actual disposable standard account and Windows
PowerShell 5, with the compiled native v2 agent. The native-v2 product itself
had separately passed [native Windows and Linux proof 52060373339](https://github.com/hctty27/ai-commander/actions/runs/52060373339).

The final one-click proof measured:

- independently hashed synthetic archive and helper checks; wrong archive
  and wrong helper pins refused before native installation/elevation; the
  immutable preview pin could not enable new scope; overlap and cancellation
  did not install anything;
- actual loopback HTTPS with a distinct generated fixture CA, normal
  certificate **and hostname** verification, wrong-CA rejection before
  HTTP, and exact per-request CA file pins; one valid probe, four initial
  archive downloads, one later archive download and no unexpected requests;
- actual foreground paired installation, exact ordered v2 native launch
  receipt (one writable primary, one writable secondary and one read-only
  secondary), exact direct/review command receipt, protected ordinary-owner
  launch and credential ACLs, preserved owner/group/DACL and expected bytes on
  authorized secondary append, and read-only single-root legacy v1 receipt;
- actual local WSS initial 31 and resume 7 scope checks; allowed reads,
  secondary ordinary append/create, primary writes, refused outside/private
  credentials, read-only writes, secondary unsupported operations, remote
  policy widening and disallowed commands; one pairing start/poll, two
  WSS connections, two graceful shutdowns, two revocation receipts and
  zero mock errors;
- stopped same-version no mutation, explicit repeat widening refusal, newer
  upgrade cancellation, native stopped CAS upgrade retaining exact launch
  bytes apart from digest and exact pairing credential, downgrade refusal,
  valid resume without re-pair; while the actual resumed device held its
  state lock, native service validation refused without interruption and the
  same-version wrapper returned the quoted no-change response with exact
  artifact/receipt/credential and live process unchanged;
- printed actual native boot definition for the ordinary account, password
  LogonType, LeastPrivilege, resume-only; **no task registered**; exact
  matching/wrong revocation controls and all synthetic account, profile and
  fixture cleanup passed.

The checked-in mock generates synthetic package pins from the actual compiled
native binary (and a distinct synthetic later artifact). Its static
`BUILD-INFO.txt` source label identifies the original reviewed native source
baseline for this local fixture; it is not evidence of a release package or a
claim that future compiled test binaries have that commit identity. The real
release procedure must independently verify actual publication provenance.

The synthetic HTTPS package transport in this test is a **test-only adapter**,
not the product's native PowerShell Invoke-WebRequest TLS path. It uses the
same actual parent-hosted Python executable as the mock with isolated
standard-library TLS, exact fixture CA, loopback host/port/path allowlist,
no proxy, redirects or TLS-verification bypass, bounded transfers, and no OS
trust modifications. The fixture checks the synthetic CA is absent from the
effective ordinary-user root store before/after. The production script's
built-in downloader is unchanged. The prior preview.1 ordinary-account
one-click proof independently exercised that downloader with the actual
published package; the final v2 package/download through native IWR remains a
separate verification before deployment.

The earlier separate Windows native password-task demand-start experiment
successfully ran the exact ordinary account task, preserved the paired
credential and removed the task, but the hosted runner's synthetic Windows
profile/hive retention kept its overall cleanup gate from passing. Further
hosted scheduler/profile retries were stopped. A separate disposable
rebootable VM is required to verify the complete new persistent workflow,
real interactive UAC, pre-login OS reboot, and strict cleanup; neither this
one-click proof nor the previous demand-start proves actual boot after
reboot. Do not activate the future route or report a completed reboot gate
until that evidence and actual approved release package exist.

The permanent Windows compatibility workflow is filtered to relevant main
changes, pull requests and manual runs. It builds the current native artifact
and runs the same isolated test; it creates no release, deployment, live
device, account privilege grant, or task registration.
