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

## Protected-resource implementation milestone

Server-side resource protection is now separately configurable; an authorization server must supply **RFC 7662 token introspection** with active, issuer, owner subject, exact resource audience, scope, expiry, and bearer token type. This is not a complete authorization server and does not provide Google/email login, code issuing or refresh rotation. The single-owner relay explicitly binds accepted identities to one configured subject. Separate credentials remain in the local test dashboard; these and registered device credentials cannot be used at the OAuth MCP endpoint or forwarded to the introspection service. OAuth mode does not accept the preview owner bearer at MCP. Introspection is performed on every MCP request (including existing sessions) with no redirects, proxy inheritance, token caching or credential logging. Fail closed on unavailable/malformed/oversized responses. Only the configured issuer origin may host the introspection endpoint.

Configuration, only for protected-resource integration:

| Variable | Meaning |
|---|---|
| AIC_OAUTH_RESOURCE | Canonical absolute HTTPS MCP URL ending in /mcp |
| AIC_OAUTH_ISSUER | Trusted authorization server issuer |
| AIC_OAUTH_INTROSPECTION_URL | HTTPS introspection endpoint on issuer origin |
| AIC_OAUTH_CLIENT_ID | Registered confidential resource client, URL-safe ASCII |
| AIC_OAUTH_CLIENT_SECRET | Secret from secure environment, URL-safe ASCII, at least 32 characters |
| AIC_OAUTH_OWNER_SUBJECT | Exact authorized owner subject |
| AIC_OAUTH_MOCK_LOOPBACK | Test fixture only; when set to 1, all three URLs must be literal loopback HTTP |

Resource metadata: `/.well-known/oauth-protected-resource/mcp`; RFC 6750 challenges reference the exact metadata URL. Scope: `mcp:access`. The metadata route is disabled if OAuth is unconfigured. No authorization-server discovery is fabricated; it comes from the real issuer. The browser dashboard and relay still require local test auth; the service binds only to loopback. Do not publish the dashboard through a tunnel. Before production, complete the independent authorization server, owner login/consent, PKCE, registered redirects, refresh rotation and client interoperability; scope revocation and active-connection invalidation require explicit validation.

## Independent authorization server preview

The `auth_server` binary runs its own Oxide Auth 0.6.1 authorization-code and refresh state machines, with the 0.6.0 Axum adaptor. PKCE S256 is required by the library and by strict request validation; no plain PKCE or implicit flow. All redirects, public client ID, resource, scope and expected owner are preconfigured exactly. This is an independent **local-only** issuer, not an official vendor login, not a production service. It keeps token and code hashes and bounded state in RAM, so restarts invalidate all grants. It implements explicit local owner consent (one-time ID with original exact request; unauthenticated caller cannot approve, deny returns only to the registered redirect). This is currently a JSON test consent endpoint, not the final interactive login UX. Issued access tokens last up to five minutes. Refresh families have a 24-hour absolute lifetime, rotate on use, and old refresh reuse revokes the family. Revocation removes the family; resource introspection never accepts refresh tokens.

Test commands: `cargo build --locked`, `python3 tests/oauth_issuer.py` (allocates three local ports, synthetic credentials and actual agent, then stops all processes). Configuration requires the explicit `AIC_AUTH_SERVER_LOCAL_PREVIEW=1` and literal loopback HTTP URLs; startup refuses non-local binding. Required variables: `AIC_AUTH_ISSUER`, `AIC_AUTH_RESOURCE`, `AIC_AUTH_CLIENT_ID`, `AIC_AUTH_REDIRECT`, `AIC_AUTH_OWNER_SUBJECT`, `AIC_AUTH_TEST_OWNER_TOKEN`, `AIC_AUTH_INTROSPECTION_ID`, `AIC_AUTH_INTROSPECTION_SECRET`. The only trusted resource introspection caller must provide Basic client authentication; this credential differs from the local owner approval credential. Browser login, real multi-client registration (including CIMD/DCR as appropriate), persistent hashed grant storage, TLS, logout and browser consent UI are still release gates. No production exposure.

## Browser consent and optional durable grant state

The local issuer now negotiates HTML for a browser on `GET /authorize`. The embedded page displays the exact registered application, resource, scope and callback, with explicit Authorize/Deny actions. The form has a masked **local test credential** field, same-origin POST requirement, one-time expiring consent ID and no script or external assets. Exact issuer Host, no-store/no-referrer, CSP and frame protection apply. The previous authenticated JSON decision endpoint remains available in the isolated test harness. This is still not Google/email sign-in: no production password capture or real browser identity provider is enabled.

Set `AIC_AUTH_DB` to a SQLite file in a dedicated 0700 directory. The file must be a 0600 private regular file and is exclusively locked so a second issuer cannot rotate the same grants. The database binds to the exact issuer/resource/client/redirect/owner identity and stores only token SHA-256 digests, token kind, family IDs and expiry. The bounded grant snapshot is saved in a single synchronous SQLite transaction before success is returned for issuing, refreshing, replay-family invalidation and revocation. Storage errors return 503 and deny all tokens in the running issuer; an unsuccessful transaction is not acknowledged, and the operator must verify storage before restarting. Successful rotations and revocations remain durable after restart. Consent IDs and unredeemed authorization codes stay ephemeral and are invalidated on restart; browser sessions/real identity-provider login still require implementation. Without `AIC_AUTH_DB`, the earlier isolated in-memory mode remains available.
