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

This is not a system-wide process detector. Independently launched local
MCP instances and forced OS shutdown are outside the remote admission gate.

## Local controls

- Windows tray ordinary Exit uses a unique bounded request over its private
  connected native child control channel. The native admission loop returns
  Busy while an owned process/search/resource/transfer or prepared update
  remains active, or accepts idle stop atomically before another tool can
  start. An expired request never causes a later exit. Wait, then manually
  retry Exit; explicitly labeled Force Exit remains an intentional separate
  action. A forced OS shutdown, owner unpair/revoke or existing explicit
  native stop remains a shutdown, not a grace-period resume.
- The future Linux installer uses an exact installed same-UID helper, exact
  live PID/start identity and protected local Unix control, plus the existing
  stopped native prefix lock and CAS. Busy, expired, unavailable/old helper
  or unverified response refuses upgrade without a signal fallback. The
  user can wait and retry or explicitly stop an old unsupported service,
  then rerun the script. The same validated originally-active unit is
  restarted on successful upgrade as before; an already-stopped unit stays
  stopped. Real native installed WSS behavior has been exercised in
  disposable UID 0 and ordinary UID fixtures; generated installer control
  and restart branches are verified without altering a production systemd
  service. No universal actual service/reboot timing claim.
- A manual Windows installer cannot yet independently prove idle through
  the existing named stop path. The future script explicitly warns that
  continuing may interrupt active tasks, recommends tray Exit first (new
  tray refuses while busy) and uses the same single explicit local choice.
  It must not be described as an idle-only confirmation or unattended stop.

The separately negotiated [runtime family lease](runtime-family-leases.md)
can preserve already-returned authorized background ownership through a
short recoverable network disconnect. Legacy peers retain their original
cleanup, and disconnected file transfers/currently executing uncertain
work are not automatically replayed or reconstructed.
