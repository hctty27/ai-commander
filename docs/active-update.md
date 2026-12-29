# Active task protection for official signed webpage updates

An Agent that has already been explicitly authorized to accept official signed
updates advertises the additive `x-aic-official-update-busy:
official_update_busy_v1` capability. Only an exact negotiated echo enables
the additional `busy` outcome; older relays receive existing `rejected`.

Before downloading an update, the current authenticated remote generation
checks its owned live processes, unfinished searches, outstanding resource
stream cursors, and staged/active file transfers. Ordinary synchronous tool
calls finish before the runtime reads the next update frame. A busy device
does not terminate these tasks or queue an update for later; the owner can
wait for them and manually retry. A valid idle prepare holds the update
channel against new operations; old and new job IDs cannot execute during
the prepared window. At commit the runtime rechecks the same activity and
local authorization, abandoning prepared bytes rather than calling the
installer handoff if no longer idle. Existing signature, exact intent,
artifact hash, freshness, pair and local consent checks are preserved.

This is not a system-wide process detector. Independently launched local MCP
instances, manual platform installer/systemd controls, tray exit, forced OS
shutdown and existing unpair/revoke paths have separate lifecycle semantics.
A short network disconnect still terminates remote generation-owned work:
retention and per-OAuth-family cancellation require an independently
authenticated lifecycle protocol. No claim of transparent reconnect/resume
or protection from an external stop is made by this change.
