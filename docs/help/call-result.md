# Deferred remote calls

If a remote tool returns a `call_id`, retrieve the state or final result using `get_tool_result`. `list_remote_tool_calls` lists calls that continued in the background. Pending and executing are not a terminal outcome. Interrupted means the execution may have had effects before its result was lost; verify actual state before deciding whether to perform a new operation. Never automatically rerun an interrupted mutating call. Result records are retained separately from metadata-only audit.
