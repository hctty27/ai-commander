# Production OAuth and dashboard acceptance plan

Reference: [MCP authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) and the upstream public setup workflow. The independent Rust platform must not send the user's owner token or MCP bearer token to any device or third-party service. Current test-only loopback owner bearer is not production authentication.

## Required implementation

- Use a maintained Rust OAuth authorization implementation (candidate: oxide-auth with Axum integration; evaluate PKCE, resource-indicator and exact redirect checks before adoption). Separate browser identity, MCP access credentials and agent device credential. No token passthrough.
- OAuth 2.1 authorization-code flow with PKCE S256, exact registered HTTPS callback URIs, state and CSRF checks, explicit user consent; resource/audience must identify only our MCP endpoint. Short-lived access tokens, verifiable scopes, refresh rotation and revocation; hash stored credentials. No public registration bypass and no default password.
- Standard protected-resource metadata and authorization-server discovery; pre-registered clients or compliant client metadata/discovery, plus supported dynamic registration if required for client interoperability. Reject unregistered redirects, incorrect issuer, expired/reused codes and wrong resource/audience; fail closed.
- Browser dashboard parity: sign-in/account, add device with displayed verification code, list devices and verify status, revoke/stop selected device, connect existing AI clients via MCP URL, usage and review flow. Review cards display exact tool/arguments and have Run/Cancel; one-time approval does not silently weaken device-local permissions. No unrelated functionality.
- Devices connect outbound with TLS, independently scoped credential and revocation. Persist pairing with secure file modes. Private audit and call-result store with retention and access scoped to owner. Prevent result delivery after revocation; do not retry mutating requests with uncertain outcome.
- During development dashboard and MCP remain loopback or isolated authenticated test environment; no production deployments or official service changes.

## Acceptance gates

1. Negative tests: unregistered redirect, invalid state/CSRF, wrong PKCE verifier, expired/replayed code, wrong token audience, wrong role, revoked devices, token leakage, concurrent replay, forbidden path/process and blocked review.
2. Positive tests: real authorization + refresh, auth discovery, device code verification, real read-only call with a compliant remote MCP client, explicit review/cancel and one-time run, device revocation, restart and encrypted transport; test account logout.
3. Separate actual ChatGPT/Claude/Codex connector test using a user-approved test address and authentic OAuth flow, no real secrets/files. Report exact tested clients and versions.
4. Actual old Linux kernel test on isolated VM/device. A musl artifact and CI container are not proof of kernel 3.10 compatibility.
5. Only deploy after user approves target environment/domain and the tested permissions/security model. Current Huawei server runs password storage/monitoring; do not use it for first experimental deployment.
