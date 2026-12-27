# Linux read-only device metadata parity

The real hosted Desktop Commander list response uses numbered text with
status, ID, Last seen and App version. Its actual get_config response contains
version, client and usage information and system information. This self-hosted
implementation keeps the existing JSON array in MCP text and unchanged REST
dashboard shape. It adds MCP-only `last_connection_event_at_unix_seconds` and
`last_connection_event` based on the most recent retained connection audit
event for each non-revoked device. These may be null; they are **not** heartbeat
or last-seen times and may differ from the current online/offline status after
a restart. `app_version` remains null since no device version is recorded in
the existing wire protocol. The selection ID and owner dashboard guidance are
in the tool description.

The device itself reports the actual Rust package version compiled into that
binary as configuration `version`, not Desktop Commander's release or relay
version. Existing preferences continue to be the only remotely editable
fields. The original clientId, client history, vendor monthly usage, Node and
Python environment, onboarding flags and hosted feature flags cannot be
truthfully provided from current validated device state; no fabricated data
or additional telemetry is added. The original connected schema promised
clientHistory, but it was absent in the observed response.

No changes to authentication, ownership, command policy, allowed roots, write
access, device transport, or audit retention. The test uses synthetic local
device and relay only; it checks actual owner authentication, pairing,
configuration, offline audit timestamp, persistence across restart, revocation,
REST compatibility, and rejection of configuration policy and version writes.
