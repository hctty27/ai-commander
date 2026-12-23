# Local permission and review

The isolated preview defaults to read-only. File mutations require a local `--allow-write` option, while test process commands must exactly match a local `--allow-command`. `review_device_call` prepares the exact original blocked call without running it. An owner-authenticated Run consumes the approval once and still respects device-local policy. Cancel never executes anything. Production blocklist, approval UI, and configuration semantics are pending parity tests.
