# AI Commander

A clean, independent Rust implementation of the Desktop Commander experience. Target: strict feature parity with the original open-source device and public remote tooling. No new product features and no claims of vendor affiliation. The original hosted relay is closed source, so this project implements equivalent behavior independently using public interfaces and MIT references.

**Current milestone is a local, limited protocol and tool preview, not a replacement release.** See [feature parity inventory](docs/upstream-parity.md) and frozen reference schemas in [docs/upstream](docs/upstream/).

The preview binds to loopback only and defaults to read-only. Test file writes require explicit `--allow-write`; basic process calls require an exact locally preauthorized `--allow-command` value, and cannot manage arbitrary system processes. These are preview subsets, not full original permission/review semantics. Devices are paired with expiring one-time codes plus PKCE. Separate bearer scopes protect the test owner, the devices and the MCP tools. A test owner authorizes a device, and the agent uses only its own device credential. The server does not forward owner credentials to agents. A paired agent reconnects after transient relay loss with capped exponential backoff, keeps the same device identity, and discards old owned terminal/search sessions. Explicit shutdown and revocation stop rather than re-pair; unexpected TLS/identity/policy failure is terminal. Device revocation closes the authorized transport; audit records exclude credentials, file contents and arguments. SQLite persists device token hashes, revocations and metadata-only audit; the separate agent state directory persists its bound device credential and bounded read/write line-limit preferences in 0600 files, with an exclusive lock. The state directory must be outside the authorized filesystem root. Remote configuration is limited to these two preferences and cannot expand device permissions. Without a state directory the test-only preferences are session-local. Test-only owner authorization and a loopback-only server remain. Explicitly opted-in agent named HTTPS origins are supported with full certificate/hostname verification and no downgrade. A separate named HTTPS combined-server candidate uses verified OIDC and no legacy owner bearer, but remains fixed-loopback-only; it is not yet a publicly hosted service. Explicit DCR/CIMD policies and a distinct local TLS reverse-proxy port are supported in named mode; actual external client acceptance remains pending. Local OIDC/OAuth issuance, rotation, TLS and old Linux kernel checks now have tested isolated paths. Actual production identity-provider and external client-account acceptance remain pending; unmodified official Python MCP SDK 1.29.0 passed the complete synthetic named HTTPS OAuth/client flow. Protected-resource metadata and audience validation are covered by isolated integration.

All 34 original remote tool names now have an executable preview implementation. This is surface coverage, **not complete feature parity**: see the exact outstanding behaviors in the parity inventory. The remote call journal retains bounded results separately from metadata-only audit; interrupted mutating calls are not automatically replayed. The device-management dashboard has no separate review panel. review_device_call reports unavailable without creating a request or executing anything. Ordinary client confirmation and device-local permissions remain separate; trusted one-time in-chat review is not yet implemented.

## Windows device install (local preview)

See the [Windows device installation guide](docs/windows-device-install.md) for native installation, pairing and optional explicitly registered least-privilege boot task. Foreground and scheduler demand-start operation are distinct from actual reboot verification.

## Linux device install (local preview)

Private CI builds independent static Linux agent and server artifacts with SHA-256 manifests. The local Rust installer, installed foreground remote launch, optional generated systemd user unit, stop, confirmed logout, verified stopped-device upgrade and safe uninstall are documented in [the device install guide](docs/device-install.md). It does not require installing Node.js or Rust on the target and does not deploy or start a public relay.

## Build & isolated end-to-end test

Rust toolchain 1.91.1 or newer.

```sh
cargo build --locked
python3 tests/smoke.py
python3 tests/oauth_resource.py
python3 tests/oauth_issuer.py
python3 tests/oidc_login.py
python3 tests/oauth_registration.py
python3 tests/cimd.py
python3 tests/tls_transport.py
python3 tests/reconnect.py
python3 tests/install.py
python3 tests/logout.py
# Optional cross-build upgrade check takes verified prior and current artifact paths and checksums:
# python3 tests/upgrade_baseline.py OLD_AGENT OLD_SHA256 NEW_AGENT NEW_SHA256 SERVER
# Optional official SDK interoperability test (required in CI):
python3 -m pip install -r tests/requirements-sdk.txt
AIC_RUN_SDK_OAUTH=1 python3 tests/oidc_login.py
```

The smoke test creates a synthetic local fixture, uses fresh random credentials, starts separate server and agent processes, exercises real authenticated Streamable HTTP MCP using the official rmcp SDK (file reads and writes, search sessions, owned process sessions), tests request denial and revocation, restarts both processes to verify stable device identity and durable revocation, then terminates them. Never use production files or credentials. No server outside localhost is contacted by this test.

## Release gate

Complete every original tool in the parity inventory, including rich file handling and UI, auth and process permissions; differential tests against the frozen upstream for behavior; real ChatGPT/Claude/Codex connection, actual target old Linux kernel test (not merely a container), permissions and review, rollback/restore and independent security review. No public deployment until those gates pass.

Latest local validation: 873 standard integration assertions (421 MCP/dashboard, 31 OAuth resource, 65 independent OAuth issuer, 150 OIDC/official SDK, 32 multi-client registration, 24 CIMD, 39 TLS/WSS, 24 reconnect, 55 installation/upgrade, 32 logout), seven actual cross-build upgrade checks, and 34 Rust unit tests. Static musl builds have passed actual signed CentOS 7 3.10 kernel guest tests (55 without optional CJK fonts, 56 with), including installation, same-identity reconnect, upgrade and logout. The embedded local dashboard supports pairing verification, online/offline device status, disconnect/revoke, endpoint instructions and exact-call review. The isolated test mode still uses a generated test owner credential. Combined mode (see OAuth design) requires OIDC and shares the authenticated browser session between the management page and OAuth consent: test bearer access is disabled for management, and mutating requests require same-origin CSRF. This is not a production login or a visually certified original UI. Production security and complete behavioral parity remain release gates.

The OAuth protected-resource preview is configurable for RFC 7662 introspection: see [OAuth design](docs/oauth-design.md). The separate local-only Oxide Auth issuer issues and rotates resource-bound tokens after explicit owner consent. It now serves a browser consent page and optionally persists hashed grants in private SQLite; OIDC login is integrated for configured Google or an explicit local mock, and tested against the mock with signed RSA ID tokens; actual Google account credentials and public deployment remain untested. In OAuth mode the local owner credential cannot access MCP; OAuth access tokens cannot administer the dashboard; device credentials are separate. Both an isolated mock issuer and the actual new Rust issuer have been exercised with real MCP calls.

Opt-in local RFC7591 dynamic client registration supports distinct public clients and exact allowed callbacks, with code, refresh, revocation and replay checks scoped to each registered client, durable client metadata and legacy grant migration. It is a compatibility path. Opt-in CIMD now uses strict document allowlisting, bounded no-redirect retrieval, pinned checked HTTPS DNS addresses, exact client identity and callbacks, and isolated loopback tests. Actual public HTTPS metadata and external client-account interoperability remain unverified.

Local TLS/WSS transport is available with explicit PEM certificate/key and optional CA bundle; actual HTTPS/WSS round trips, bad CA/hostname failure, saved credential reconnect and HTTPS OAuth introspection tested. See OAuth design. It does not expose the service to the internet.

Native asynchronous file and content search supports original-style filename globs, regex/literal content matching, case sensitivity, pipe-separated include/exclude filters, authorized local ignore files, merged context, result caps, paging and stop control. It does not require a ripgrep executable; the differential suite compares real frozen upstream ripgrep handler results against the Rust agent on a synthetic allowed directory. Bounds and remaining format/ignore differences are documented in [the parity inventory](docs/upstream-parity.md).

Explicit Office searches support native XLSX/XLSM multi-sheet row-wise and DOCX body/header/footer literal matching through the bounded document worker, with original-style sheet and part locations. This is opt-in through the root file or positive filePattern; unsupported binary workbooks or corrupt/oversized packages are reported explicitly. No Node.js, Office process, macro execution or network access is required for these searches.

Native terminal sessions provide original-style output, real PID/status, incremental UTF-8 and open-line cursor handling, positive/negative paging, no-wait input, bounded waits and explicit output eviction, with owned-group termination and retained completed results. Commands still require local exact approval and use only the permitted root; Node virtual execution and full cross-platform prompt cleanup are not emulated.

Native Markdown PDF generation and PDF read/edit run in a resource-limited worker. ASCII generation has no external runtime dependency; Chinese/Unicode generation uses optional local OFL Noto Sans CJK regular/bold font files and embeds actual subsets. Safe YAML/JSON front matter and per-operation PDF layout options, scale, page-range selection and background control are supported, with external output paths and launch options inert. Local PNG/JPEG Markdown images are embedded as actual image objects, using the caller's authorized `options.basedir` (or the allowed root); relative and authorized absolute file paths are supported, not network/data URLs. See [PDF font setup and limitations](docs/pdf-fonts.md).

Device lifecycle includes explicit server-confirmed `remote --logout`; stopping or uninstalling alone leaves authorization unchanged. See [device installation](docs/device-install.md).
