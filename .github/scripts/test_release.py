#!/usr/bin/env python3
"""Synthetic package/provenance regression; no production key or publication."""
import hashlib
import io
import tarfile
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from release import ROOT, RELEASE_ORIGIN, numbers, sequence


def cmd(*args, env=None, cwd=None, fail=False):
    result = subprocess.run(args, env=env, cwd=cwd, text=True, capture_output=True)
    assert (result.returncode != 0) == fail, (args, result.stdout, result.stderr)
    return result.stdout.strip()


def py(path, *args, **kw):
    return cmd(sys.executable, str(ROOT / path), *map(str, args), **kw)


def write(root, path, text):
    p = root / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def elf(tag):
    data = bytearray(256)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", data, 18, 0x3e)
    data[128:128+len(tag)] = tag.encode()
    return data


def pe(tag, subsystem):
    data = bytearray(512)
    data[:2] = b"MZ"
    off = 64
    struct.pack_into("<I", data, 0x3c, off)
    data[off:off+4] = b"PE\0\0"
    struct.pack_into("<H", data, off+4, 0x8664)
    struct.pack_into("<H", data, off+24, 0x20b)
    struct.pack_into("<H", data, off+24+68, subsystem)
    data[256:256+len(tag)] = tag.encode()
    return data



def test_linux_receipt_order(installer, temp):
    """Run the actual generated, independent installer preflight on receipt fixtures."""
    script = installer.decode()
    start = script.index("    bytes=$(LC_ALL=C awk '")
    end = script.index("    [ \"$bytes\" = \"$(stat", start)
    verifier = "fail() { exit 1; }\n" + script[start:end] + '\n[ "$bytes" = "$(stat -c %s "$receipt")" ]\n'
    digest = "a" * 64
    old_digest = "f3a635995410c4e1701c9764a8f921d485f6eef19e72da557909e7017ee49b52"
    for uid, schema, profile in (("0", "4", "linux-root"), ("1001", "3", "os-user")):
        grant = {"access_mode": profile, "consent_version": 1, "consent_subject": "uid:" + uid,
                 "cwd": "/home/Unicode-目录", "relay_origin": RELEASE_ORIGIN}
        receipt = {"version": int(schema), "relay": RELEASE_ORIGIN + "/", "root": grant["cwd"],
                   "name": "fixture-host", "sha256": digest, "allow_write": False,
                   "allow_remote_https": True, "commands": [], "os_user_grant": grant}
        path = temp / "receipt-order-fixture.json"
        env = dict(os.environ, receipt=str(path), uid=uid, installed_sha=digest, relay=RELEASE_ORIGIN,
                   access_mode=profile, receipt_version=schema, journal_present="0", agent_sha=digest)
        def invoke(raw, fail=False, **overrides):
            path.write_bytes(raw.encode("utf-8"))
            before = path.read_bytes()
            cmd("sh", "-c", verifier, env=dict(env, **overrides), fail=fail)
            assert path.read_bytes() == before
        serialize = lambda obj, **kw: json.dumps(obj, indent=2, ensure_ascii=False, **kw)
        original = serialize(receipt)
        sorted_receipt = serialize(receipt, sort_keys=True)
        invoke(original)
        invoke(sorted_receipt)
        reordered = dict(reversed(list(receipt.items())))
        reordered["os_user_grant"] = dict(reversed(list(grant.items())))
        invoke(serialize(reordered))
        for k, v in (("version", 99), ("sha256", old_digest), ("allow_write", True),
                     ("allow_remote_https", False), ("commands", ["bad"]), ("extra", True)):
            invoke(serialize(dict(receipt, **{k: v}), sort_keys=True), fail=True)
        for k, v in (("consent_subject", "uid:999"), ("cwd", "/other"), ("access_mode", "unknown")):
            invoke(serialize(dict(receipt, os_user_grant=dict(grant, **{k: v})), sort_keys=True), fail=True)
        invoke(original.replace('  "version": ', '  "version": 3,\n  "version": '), fail=True)
        invoke(sorted_receipt.replace('  "allow_remote_https": true,', '  "allow_remote_https": true'), fail=True)
        invoke(sorted_receipt.replace('  "commands": [],', '  "commands": [],,'), fail=True)
        invoke(sorted_receipt + "\n", fail=True)
        # Journal recovery accepts only exact known historic hash, and only
        # with the running image equal to the intended target.
        recovery = serialize(dict(receipt, sha256=old_digest), sort_keys=True)
        invoke(recovery, journal_present="1")
        invoke(recovery, fail=True, journal_present="1", agent_sha="b" * 64)
        invoke(serialize(dict(receipt, sha256="c" * 64), sort_keys=True), fail=True, journal_present="1")
    print("PASS Linux receipt preflight: root/ordinary, original/sorted/reordered and invalid fixtures")


def test_owner_sharing_installers(temp):
    from build_release_channel import digest, LINUX_LEGACY, WINDOWS_LEGACY, pin, render_linux, render_windows
    artifact = {name: pin(name.encode()) for name in ("archive", "agent", "tray")}
    artifact["boot_helper"] = pin(b"boot")
    previous = render_linux("v0.3.11", artifact, LINUX_LEGACY)
    previous_windows = render_windows("v0.3.11", artifact, "a" * 40, WINDOWS_LEGACY)
    if RELEASE_ORIGIN == "https://ai-commander.hcsi.cc":
        assert digest(previous) == "fe37ef6519e8e6d964cf1ee9c085d9ccdcb05c2a989673e3b848ba9d6aad1213"
        assert [digest(x) for x in previous_windows] == ["3c6539986b23d33efabf2098808ec48a72059b92e09a27aad365ab0c29eabfa5", "a59ad8e4ef2ee482ffc9ce147b4f55b03015d92881c4fbfda3086610e6a79027"]
    assert all(b"--confirm-owner-managed-sharing" not in item for item in (previous, *previous_windows))
    future = render_linux("v0.3.12", artifact, LINUX_LEGACY).decode()
    windows, repair = (x.decode() for x in render_windows("v0.3.12", artifact, "a" * 40, WINDOWS_LEGACY))
    assert future.endswith(")\n")
    subprocess.run(["/bin/sh", "-n"], input=future, text=True, check=True)
    assert future.count("--confirm-owner-managed-sharing") == 1
    assert "confirm_local_operation() {\n    ownership_sharing_notice" in future
    assert 'if [ "$upgrade_needed" = 1 ]; then\n                existing_stopped' in future
    assert future.index('remote --repair-os-user-pair --prefix "$prefix"') < future.index('enable_owner_sharing_after_confirmation "$installed"\n            probe_log=')
    assert future.index('remote --verify-os-user --prefix "$prefix"') < future.index('enable_owner_sharing_after_confirmation "$prefix/agent"')
    # Exercise the actual rendered shell helper against a synthetic executable
    # with spaces in its path. Neither output stream from native leaks; a
    # rejected enrollment is a nonfatal warning, not a personal-mode failure.
    mock = temp / "fixture native agent"
    mock.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$FIXTURE_ARGS"\nprintf "PRIVATE-SENTINEL\\n"; printf "PRIVATE-SENTINEL\\n" >&2\nexit "$FIXTURE_RC"\n')
    mock.chmod(0o700)
    args = temp / "fixture native args"
    helper = future[future.index("enable_owner_sharing_after_confirmation() {"):future.index("confirm_local_operation() {")]
    runner = helper + '\nenable_owner_sharing_after_confirmation "$FIXTURE_BINARY"\nprintf "installer-continues\\n"\n'
    for code, expected in ((0, "Verified local owner-managed"), (1, "New owner-managed sharing could not be verified")):
        result = subprocess.run(["/bin/sh", "-ec", runner], text=True, capture_output=True, env=dict(os.environ, FIXTURE_BINARY=str(mock), FIXTURE_ARGS=str(args), FIXTURE_RC=str(code), chinese="0", prefix="/tmp/fixture account"))
        assert result.returncode == 0 and expected in result.stdout+result.stderr and "installer-continues" in result.stdout
        assert "PRIVATE-SENTINEL" not in result.stdout+result.stderr
        assert args.read_text().splitlines() == ["remote", "--enable-owner-sharing", "--confirm-owner-managed-sharing", "--prefix", "/tmp/fixture account"]
    for script in (windows, repair):
        assert script.count("--confirm-owner-managed-sharing") == 1
        assert script.count("ConfirmLocalOperation $operation") == 1
        assert "$approveSharing=($operation -cin @('INSTALL','UPGRADE','RECOVER') -or $pairConsent)" in script
        disclosure = script.index("if($approveSharing){ShowOwnerSharingNotice}")
        approval = script.index("ConfirmLocalOperation $operation")
        enrollment = script.index("   EnableOwnerSharingAfterConfirmation")
        assert disclosure < approval < enrollment
        assert script.index("$pairStatus=ReadPairingStatus", approval) < enrollment
        assert script.index(" $probe=@(& $installed remote --probe-os-user-ready", enrollment) > enrollment
        assert "locally or by the account owner" in script and "90 days" in script
    print("PASS future signed installer consent/enrollment, old renderer bytes, one local confirmation, native refusal nonfatal and private")


def main():
    from build_release_channel import LINUX_LEGACY, pin, render_linux
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        artifact={"archive":pin(b"fixture archive"),"agent":pin(b"fixture agent")}
        installer=render_linux("v0.3.11",artifact,LINUX_LEGACY)
        # This is the exact old v0.3.8/v0.3.10 native parser shape gate.
        assert installer.startswith(b"#!/bin/sh\n") and installer.endswith(b")\n") and b"\0" not in installer
        assert installer.decode("utf-8").endswith(")\n")
        shell=root/"linux.sh";shell.write_bytes(installer)
        cmd("sh","-n",shell)
        test_linux_receipt_order(installer,root)
        test_owner_sharing_installers(root)


if __name__ == "__main__":
    main()
