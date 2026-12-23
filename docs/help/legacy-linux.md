# Legacy Linux compatibility

The x86-64 Linux musl build removes the Node.js/glibc runtime requirement. The release artifact includes a SHA256SUMS file in the private repository's CI artifacts. Use the intended successful build and independently verify the checksum before executing it.

The local non-root installer, installed foreground `remote` launch, explicit stop, persistent device state and uninstall are described in [the Linux device install guide](../device-install.md). The preview still requires a loopback relay and a separate authorized file root. A functioning user-level systemd manager is optional; when unavailable, run the installed device in the foreground.

Static linkage is not proof of compatibility: actual signed CentOS 7 Linux 3.10 x86_64 guest tests are used to verify behavior. Do not install on a production server until the final remote and client acceptance gates have been met.
