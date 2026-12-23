# Troubleshoot an offline device

Use `list_devices` to identify the intended device by ID. Check its local agent process and relay address. A stopped agent appears offline. Re-running the agent with its same state directory normally restores its existing pairing, unless revoked. Do not clear credentials unnecessarily. If a call timed out, inspect `get_tool_result` rather than repeating a potentially side-effecting operation.
