# Windows foreground device gate

The existing installer in src/bin/agent/install.rs is contractually Linux
x86_64 only (its help and nonroot gate say so). The Windows foreground
port must not compile or invoke that Linux installer and must not report that
install, upgrade, remote, service or uninstall succeeded. Those subcommands
return a clear unsupported error on Windows. Existing Linux dispatch, help and
installer semantics are retained exactly.

Windows x64 direct foreground run and explicit logout are the initial device
entry points; private persistent state must use a separate absolute local NTFS
state directory, outside the authorized file root. Normal local-account and
native shutdown handling are separately implemented and verified. This gate
alone is not evidence of successful Windows agent execution or full device
parity. Native Windows installer/upgrade/service support remains a separate
genuine port; no Linux file ownership, nofollow, identity, digest verification,
upgrade journal, or lock rules are silently bypassed to make it compile.

The full native build after combining shutdown/elevation should verify direct
help and explicit rejection of each five Linux-only commands, then actual
foreground agent against a real isolated relay (pair, read, credential
persistence, reconnect, logout). Linux installer regression tests continue
unchanged.
