#!/usr/bin/env bash
# Test-only disposable full OS VM. No host service installation or guest network forwarding.
set -euo pipefail
test "$#" -eq 2
binary_dir=$(realpath "$1")
evidence=$(realpath -m "$2")
mkdir -p "$evidence"
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/aic-systemd-full-vm.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
url=https://cloud-images.ubuntu.com/releases/jammy/release-20261106
image=ubuntu-22.04-server-cloudimg-amd64.img
# Verify Canonical signed manifest with Ubuntu distribution-packaged keyring.
for f in SHA256SUMS SHA256SUMS.gpg "$image"; do
  curl --fail --silent --show-error --location --retry 3 --connect-timeout 20 --max-time 600 "$url/$f" -o "$f"
done
gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg SHA256SUMS.gpg SHA256SUMS
awk -v name="$image" '$2 == "*"name || $2 == name {print}' SHA256SUMS > selected.sha256
test "$(wc -l < selected.sha256)" -eq 1
sha256sum -c selected.sha256
cp selected.sha256 "$evidence/image-sha256.txt"
qemu-img info --output=json "$image" | python3 -c 'import json,sys;x=json.load(sys.stdin);assert x["format"]=="qcow2" and not x.get("backing-filename")'
qemu-img create -f qcow2 -F qcow2 -b "$work/$image" guest.qcow2 12G

mkdir payload
install -m 0755 "$binary_dir/agent" payload/agent
install -m 0755 "$binary_dir/server" payload/server
install -m 0644 "$repo/tests/systemd_boot_guest.py" payload/systemd_boot_guest.py
(cd payload; sha256sum agent > AGENT-SHA256; sha256sum server > SERVER-SHA256)
cp payload/AGENT-SHA256 payload/SERVER-SHA256 "$evidence/"
size=$(( $(du -sk payload | awk '{print $1}') + 131072 ))
truncate -s "${size}K" payload.ext4
mkfs.ext4 -q -F -L AICFIXTURE -d payload payload.ext4
cat > user-data <<'YAML'
#cloud-config
users: []
disable_root: true
ssh_pwauth: false
package_update: false
package_upgrade: false
runcmd:
  - |
    exec >/dev/ttyS0 2>&1
    set -eu
    mkdir /mnt/aic-fixture
    mount -o ro LABEL=AICFIXTURE /mnt/aic-fixture
    mkdir /opt/aic-boot-fixture
    install -m 0755 /mnt/aic-fixture/agent /mnt/aic-fixture/server /opt/aic-boot-fixture/
    install -m 0644 /mnt/aic-fixture/systemd_boot_guest.py /mnt/aic-fixture/AGENT-SHA256 /mnt/aic-fixture/SERVER-SHA256 /opt/aic-boot-fixture/
    (cd /opt/aic-boot-fixture; sha256sum -c AGENT-SHA256; sha256sum -c SERVER-SHA256)
    umount /mnt/aic-fixture
    /usr/bin/python3 /opt/aic-boot-fixture/systemd_boot_guest.py setup
YAML
printf 'instance-id: aic-boot-proof-1\nlocal-hostname: aic-boot-proof\n' > meta-data
cloud-localds seed.iso user-data meta-data
accel=(-accel tcg -cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  accel=(-accel kvm -cpu host)
fi
# No incoming port forwarding, no outside guest route; only guest loopback is used.
# QEMU persists the overlay through the two actual guest reboots.
set +e
timeout --signal=TERM --kill-after=20s 18m qemu-system-x86_64 \
  "${accel[@]}" -m 2048 -smp 2 -display none -monitor none \
  -serial "file:$evidence/console.log" -serial "file:$evidence/proof-serial.log" -nic user,restrict=on,model=virtio-net-pci \
  -drive file=guest.qcow2,if=virtio,format=qcow2 \
  -drive file=seed.iso,if=virtio,format=raw,readonly=on \
  -drive file=payload.ext4,if=virtio,format=raw,readonly=on
rc=$?
set -e
# Keep only synthetic console proof, not the VM disk, tokens or credential.
tr -d '\r' < "$evidence/proof-serial.log" | grep -E 'AIC-BOOT (PASS|FIRST ACTIVATION|REBOOT ACTIVATION|FULL VM SUCCESS|FAILURE|OBSERVER ENTERED|DIAGNOSTIC)' > "$evidence/result.txt" || true
cat "$evidence/result.txt"
test "$rc" -eq 0
! grep -q 'AIC-BOOT FAILURE' "$evidence/result.txt"
test "$(grep -c 'AIC-BOOT FIRST ACTIVATION COMPLETE' "$evidence/result.txt")" -eq 1
test "$(grep -c 'AIC-BOOT REBOOT ACTIVATION AND REVOCATION COMPLETE' "$evidence/result.txt")" -eq 1
test "$(grep -c 'AIC-BOOT FULL VM SUCCESS' "$evidence/result.txt")" -eq 1
test "$(grep -c 'AIC-BOOT OBSERVER ENTERED' "$evidence/result.txt")" -eq 2
test "$(grep -c 'AIC-BOOT PASS genuine reboot changed kernel boot ID' "$evidence/result.txt")" -eq 2
test "$(grep -c 'AIC-BOOT PASS no dedicated account login session' "$evidence/result.txt")" -eq 3
test "$(grep -c 'AIC-BOOT PASS actual agent uid/gid nonroot, no privilege gain' "$evidence/result.txt")" -eq 2
test "$(grep -c 'AIC-BOOT PASS real authenticated MCP read' "$evidence/result.txt")" -eq 2
test "$(grep -c 'AIC-BOOT PASS disabled boot does not run product' "$evidence/result.txt")" -eq 1
