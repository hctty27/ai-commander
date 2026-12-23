#!/usr/bin/env bash
# Pin CentOS 7 archive content and verify the official cryptographic package signature.
set -euo pipefail
mkdir -p "${1:?output directory required}"
out=$(realpath "$1")
mkdir -p "$out/gnupg" "$out/extracted"
chmod 700 "$out/gnupg"
rpmfile="$out/kernel.rpm"
key="$out/centos.key"
curl --fail --show-error --silent --location --proto '=https' --max-time 120 \
  https://vault.centos.org/centos/7.9.2009/updates/x86_64/Packages/kernel-3.10.0-1160.el7.x86_64.rpm -o "$rpmfile"
curl --fail --show-error --silent --location --proto '=https' --max-time 30 \
  https://www.centos.org/keys/RPM-GPG-KEY-CentOS-7 -o "$key"
echo "4a74ed8e2ec25ff2f90a460ace450f1f5f9d8ec2388840ac54190eadc8a43575  $rpmfile" | sha256sum -c
fingerprint=$(GNUPGHOME="$out/gnupg" gpg --batch --with-colons --show-keys "$key" | awk -F: '$1=="fpr"{print $10; exit}')
test "$fingerprint" = 6341AB2753D78A78A7C27BB124C6A8A7F4A80EB5
# Modern RPM/Sequoia may reject the archived key's old self-signature.
# Verify the RPM's detached RSA/SHA256 signature (RPMSIGTAG_PGP = 1002,
# covering the main header AND compressed payload) directly with isolated GPG,
# not by disabling a system cryptographic policy or trusting a bare digest.
python3 - "$rpmfile" "$out" <<'PYTHON'
import pathlib, struct, sys
b = pathlib.Path(sys.argv[1]).read_bytes()
out = pathlib.Path(sys.argv[2])
assert b[:4] == bytes.fromhex("edabeedb")
assert b[96:104] == bytes.fromhex("8eade80100000000")
n, size = struct.unpack_from(">II", b, 104)
assert 0 < n <= 100 and size <= 1_000_000
start = 112 + n * 16
main = (start + size + 7) & ~7
assert b[main:main+8] == bytes.fromhex("8eade80100000000")
sig = []
for i in range(n):
    tag, kind, off, length = struct.unpack_from(">IIII", b, 112 + 16 * i)
    if tag == 1002:
        assert kind == 7 and 0 < length < 10000 and off + length <= size
        sig.append(b[start+off:start+off+length])
assert len(sig) == 1
(out / "signature.pgp").write_bytes(sig[0])
(out / "signed.bin").write_bytes(b[main:])
PYTHON
GNUPGHOME="$out/gnupg" gpg --batch --yes --dearmor --output "$out/keyring.gpg" "$key"
GNUPGHOME="$out/gnupg" gpg --batch --no-default-keyring --keyring "$out/keyring.gpg" --status-fd 1 \
  --verify "$out/signature.pgp" "$out/signed.bin" | tee "$out/signature.log"
awk '$2=="VALIDSIG" && $3=="6341AB2753D78A78A7C27BB124C6A8A7F4A80EB5" && $9==1 && $10==8 && $12==$3 {ok=1} END{exit !ok}' "$out/signature.log"
(cd "$out/extracted"; rpm2cpio "$rpmfile" | cpio --quiet -id './boot/vmlinuz-3.10.0-1160.el7.x86_64')
cp "$out/extracted/boot/vmlinuz-3.10.0-1160.el7.x86_64" "$out/vmlinuz"
test -s "$out/vmlinuz"
