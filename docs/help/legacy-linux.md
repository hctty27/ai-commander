# Legacy Linux compatibility

The x86-64 Linux musl build removes the Node.js/glibc runtime requirement and does not require installing Rust on the target. Static linkage is not proof of CentOS 7 or Linux 3.10 support. Before any production installation, test the actual target kernel and architecture in an isolated environment, using synthetic fixtures, and verify the resulting connection, permissions, commands and revocation.
