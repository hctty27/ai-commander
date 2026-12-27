# AI Commander v0.1.0

First formal release of the independent Rust AI Commander implementation.

- Linux x86_64 static musl agent and server, plus Windows x64 native agent package. Includes the reviewed Windows task helper.
- Locally authorized device pairing, persistent selected workspace permissions, guarded stopped upgrades, bilingual responsive dashboard, and version reporting.
- Package-level Linux, Windows and legacy CentOS 7 execution proofs passed on the tested package run. The original independent manifest check failed only because Windows checkout text had CRLF line endings; a separate exact-byte manifest and native authenticated release-header acceptance verified the unchanged tested package archives. Selected multi-root operations remain bounded; unsupported operations are refused rather than silently widening permissions.
- Actual Linux systemd registration/start/stop and Windows task demand-start are distinct from an actual operating-system reboot. Unattended Windows reboot, combined interactive UAC one-click task registration, and actual Linux reboot/legacy systemd boot were not verified. No automatic upgrade or scope widening is claimed.
- This is an independent project, not the official Desktop Commander hosted product. Open-source behavioral alignment remains iterative; full parity or universal performance superiority is not claimed.

Existing preview installation paths and downloads are unchanged. Follow the installation documentation and approve local device access explicitly.
