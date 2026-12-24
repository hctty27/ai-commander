# Troubleshoot an offline device

Use list_devices to identify the intended device by ID. Check the local installed agent process and exact relay origin. A stopped agent appears offline; running the same installed agent remote with its original private state restores the same identity if it has not been revoked. Transient transport failures retry with capped backoff. Certificate, hostname, identity or policy failure must be corrected without disabling TLS verification or falling back to plaintext. Do not clear credentials just to re-pair; an explicit stopped-device logout removes its credential only after server-confirmed revocation. If a call timed out, check get_tool_result using its exact ID rather than repeating a mutating operation.

See the [Linux device installation guide](../device-install.md) for local installation, origin, state and permission details.
