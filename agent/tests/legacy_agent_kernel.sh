#!/usr/bin/env bash
# Boot the signed CentOS 7 kernel in a disposable VM, without NIC, disk, or host mounts.
set -euo pipefail
if [[ $# != 3 ]]; then
  echo "usage: bash tests/legacy_agent_kernel.sh VERIFIED_KERNEL STATIC_BUSYBOX STATIC_BINARY_DIRECTORY" >&2
  exit 2
fi
kernel=$1
busybox=$2
bins=$3
qemu=${AIC_TEST_QEMU:-qemu-system-x86_64}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for f in "$busybox" "$bins/agent"; do
  test -f "$f"
  readelf -l "$f" > "$work/readelf.txt"
  if grep -q INTERP "$work/readelf.txt"; then
    echo "Dynamic executable rejected: $f" >&2
    exit 1
  fi
done
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
python3 "$root/tests/legacy_agent_initramfs.py" "$busybox" "$bins" "$work/initramfs.gz"
args=(-machine pc,accel=tcg -cpu max -smp 2 -m 1024 -kernel "$kernel"
  -initrd "$work/initramfs.gz" -append 'console=ttyS0 rdinit=/init panic=1 quiet'
  -display none -monitor none -serial stdio -nic none -no-reboot)
if [[ -n ${AIC_TEST_QEMU_FIRMWARE:-} ]]; then
  args+=(-L "$AIC_TEST_QEMU_FIRMWARE")
fi
timeout 240 "$qemu" "${args[@]}" 2>&1 | tee "$work/serial.log"
grep -Fq 'Legacy guest kernel: 3.10.0-1160.el7.x86_64' "$work/serial.log"
grep -Fq 'PASS isolated legacy native Agent stdio --confirm-local-os-user-access' "$work/serial.log"
grep -Fq 'PASS isolated legacy native Agent stdio --confirm-local-linux-root-access' "$work/serial.log"
grep -Fq 'AIC_LEGACY_AGENT_VM_PASS' "$work/serial.log"
! grep -Fq 'AIC_LEGACY_AGENT_VM_FAIL' "$work/serial.log"
