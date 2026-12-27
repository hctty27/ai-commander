# AI Commander v0.1.0-preview.1

**预览版 / PRE-RELEASE — Windows 无人登录时真实重启尚未验证 / unattended Windows reboot has NOT been verified.**

源代码 / source: `8cb9acc6be7aabbec2d2e071ab0af112ac02741c`  
四项跨平台 CI / four successful CI jobs: https://github.com/hctty27/ai-commander/actions/runs/52029701320

Linux x86_64 musl 的 agent/server 是该次 CI 已校验的静态构建，CentOS 7 内核测试通过。Windows x64 的设备端使用相同提交重新编译，并执行实际普通用户前台、安装、配对及停止安装生命周期回归。Windows 定时任务注册和按需启动曾单独验证；不能据此认为系统重启后无人登录即可自动上线。Linux 开机测试曾在隔离 Ubuntu VM 中实际重启验证，不能保证所有系统。
Linux x86_64 musl agent/server are the exact validated static CI builds, including a CentOS 7 kernel test. Windows x64 is built from the same commit and must pass native standard-account foreground/installed lifecycle checks. Scheduled-task demand start was separately exercised, but real unattended reboot remains unverified. Earlier Linux boot tests used an isolated Ubuntu VM, not all target hosts.

包含 / includes: Linux agent + local install wrapper, Linux server binary, Windows agent + optional local boot-task helper, installation guides, MIT license, build information and SHA-256 manifests. No secrets, production configuration, automatic update or automatic deployment. Not the original hosted vendor, and not a claim of full feature parity or universal performance superiority. Windows isolated document workers and some complex file/terminal operations remain limited.

## 校验及安装 / Verify and install

First verify the archive against the externally published SHA256SUMS on the GitHub release page (checksums detect changing bytes; they are not independent code signatures). After extraction, verify package SHA256SUMS. Use a dedicated unprivileged local account; do not run agent as root/administrator. Read the enclosed device guide. Installation does not pair or start automatically. On Windows, foreground use is recommended; the optional helper requires deliberate local administrator registration and an existing dedicated standard account, and automatic boot is experimental. Do not change host policy or expose the test relay to the internet.

Linux example (replace example.invalid with your own exact verified, supported HTTPS origin, never include credentials):
```sh
sha256sum -c SHA256SUMS
mkdir -p "$HOME/.local/share" "$HOME/aic-allowed"
./agent install --prefix "$HOME/.local/share/ai-commander-preview" --sha256 '<verified agent hash>' --relay https://example.invalid --allow-remote-https --root "$HOME/aic-allowed" --name linux-preview
"$HOME/.local/share/ai-commander-preview/agent" remote
```

Windows: follow windows-device-install.md, verifying agent.exe SHA-256, use normal PowerShell, pair only after checking device name and pairing code. The optional windows-boot-task.ps1 is an explicit local administrator tool, not a silent installer. No startup registration by default.

Linux server is standalone for independent self-hosted service evaluation. Read server README and docs from the exact source commit, use an isolated loopback test and existing secure deployment procedure. Never launch with production credentials from these packages. No migration, upgrade or production change is included.

停止、撤销和卸载是不同操作；升级前先停止旧设备并校验新包。Do not delete credentials or overwrite existing data; revoke explicitly, and only upgrade a stopped installation with verified artifacts. No automatic upgrade.
