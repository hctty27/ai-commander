# Self-hosted authenticated identity and help

The existing authenticated MCP gate is unchanged. For named deployments,
the configured Google OIDC relying party verifies the ID-token signature,
nonce, exact owner subject, audience, issue time and optional access-token
hash. The OAuth protected resource independently validates the bearer by
active status, configured issuer, exact audience/owner subject, expiry,
type and required mcp:access scope. Browser/session credentials and device
credentials remain excluded from MCP and access tokens remain excluded
from owner management or approval.

`who_am_i` now describes the already-verified owner role and actual
authentication mode rather than returning a test-owner string in every mode.
Google OIDC production, signed mock OIDC fixture, standalone OAuth resource,
loopback OAuth mock and test bearer are distinguished. The existing OIDC
configuration requests only the minimal identity scope and does not keep
verified personal display/email information in the relay's account state.
Those fields are explicitly null rather than inventing a name or disclosing
the opaque subject. No new profile/email scopes, tokens, sessions, identity
claims or storage are added.

Usage is a read-only count of existing retained call records and paired
(non-revoked) devices; completed, failed, interrupted, pending and executing
counts come from the existing journal. Records may be pruned; this is not
monthly or all-time usage and does not include revoked devices. If relay
state is unhealthy, the snapshot is unavailable. The independent
self-hosted relay does not have a vendor monthly usage percentage or
billing quota metric; local capacity limits still apply. No fake vendor
numbers, account IDs or private authentication material are shown.

The five existing local support article IDs and case/outcome behavior stay
unchanged. Their texts and linked documentation now accurately describe
named HTTPS/Google OIDC dashboard pairing, test-mode separation, actual
CentOS 7 3.10 kernel validation, local exact command and review options,
and safe reconnect/result workflows. They do not contact upstream support
or claim vendor compatibility.

Validation: `python3 tests/identity_help.py` exercises actual isolated
MCP authentication, pair/read/failed-call/revoke metrics and all article
links, with synthetic files and test credentials. The existing
`tests/oidc_login.py` also checks signed mock OIDC → OAuth → named HTTPS
MCP identity/read/restart outcome and negative authentication. Actual
production Google credentials are intentionally not used in these tests.
