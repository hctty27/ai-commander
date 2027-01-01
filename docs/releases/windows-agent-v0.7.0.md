# v0.7.0

- With a compatible Cloud, negotiate an additive standby handoff capability. Prepare an authenticated second WSS connection before releasing an idle draining connection. The standby connection cannot execute native requests; the normal fenced route claim is still required.
- Retain active and unread native terminal output, search and streaming resources until safe to hand off. The legacy single-connection idle handoff remains available with older Cloud versions.
- The standalone local runtime, existing pairing, signed updates, OS-user execution permissions and metadata-only device-memory verification remain compatible.
- Deploy a compatible Cloud first; mixed-version peers continue using the existing handoff protocol until both sides negotiate standby. No promise of zero interruption during hard network/host failure.
