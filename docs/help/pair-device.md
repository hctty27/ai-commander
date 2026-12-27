# Pair a device with AI Commander

For a self-hosted named HTTPS relay, verify the Linux x86-64 musl agent checksum first, install as a dedicated non-root account, specify the relay's exact canonical HTTPS origin and explicitly opt in with --allow-remote-https. Keep the private state outside the authorized file root. Run the installed agent remote command, then sign in to the independent relay's Google OIDC owner dashboard and verify the exact device name and pairing code before approving. Pairing codes expire after five minutes. A valid stored credential resumes the same device after restart; revoked credentials never re-pair automatically. Literal loopback HTTP and a test owner bearer are separate isolated fixture modes, not named production login. This does not connect to the vendor's hosted service.

See the [Linux device installation guide](../device-install.md) for local installation, origin, state and permission details.

## Hosted preview one-click installation

At `https://ai-commander.hcsi.cc/`, sign in and choose **Pair a device**, then choose Linux x86_64 or Windows x64. Copy the version-pinned command and run it on the device using an ordinary non-administrator account (not root). It downloads the versioned bootstrap over HTTPS with normal certificate verification; the bootstrap separately verifies the released package checksum before installation. The short copy command does not pin the bootstrap hash itself. Inspect the command and installer before running. The preview allows read-only access to the dedicated `aic-allowed` directory; it does not install a background service. Keep the terminal running to stay connected. Closing it takes the device offline; automatic startup is a separate setup.

Enter the code printed on the device in the dashboard, verify the device name, and approve it. Do not share the private state or authorize a device you do not recognize.
