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

from release import ROOT, PINNED_KEY, RELEASE_ORIGIN, numbers, sequence, validate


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


def fixture(tag):
    version = tag[1:]
    with tempfile.TemporaryDirectory() as t:
        root = Path(t) / "source"
        root.mkdir()
        for path, name in (("agent/Cargo.toml","ai-commander"), ("agent/protocol/Cargo.toml","ai-commander-protocol"), ("cloud/Cargo.toml","ai-commander-cloud")):
            write(root, path, f'[package]\nname="{name}"\nversion="{version}"\n')
        for component, name in (("agent","ai-commander"),("cloud","ai-commander-cloud")):
            write(root, f"{component}/Cargo.lock", "".join(f'[[package]]\nname="{n}"\nversion="{version}"\n' for n in (name,"ai-commander-protocol")))
        for path in ("agent/scripts/install-linux.sh","agent/docs/device-install.md","agent/LICENSE","agent/scripts/windows-boot-task.ps1","agent/scripts/windows-os-user-boot-task.ps1","agent/docs/windows-device-install.md","cloud/README.md","cloud/docs/oauth-design.md","cloud/docs/database.md","cloud/docs/component-releases.md","cloud/LICENSE"):
            write(root,path,"synthetic fixture: "+path+"\n")
        cmd("git","init","-q",cwd=root)
        cmd("git","add",".",cwd=root)
        cmd("git","-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","fixture",cwd=root)
        validate(root, tag)
        # On Windows, Git's default CRLF conversion can make the package
        # differ from a Linux re-verification. Use canonical blob bytes.
        def archive_script(*options):
            raw = subprocess.check_output(["git", *options, "archive", "HEAD:agent"], cwd=root)
            with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
                return archive.extractfile("scripts/windows-boot-task.ps1").read()
        exact = (root/"agent/scripts/windows-boot-task.ps1").read_bytes()
        assert archive_script("-c","core.autocrlf=false","-c","core.eol=lf")==exact
        assert archive_script("-c","core.autocrlf=true")!=exact
        other = "v8.9.0" if tag != "v8.9.0" else "v8.9.1"
        py(".github/scripts/release.py","--root",root,"validate","--tag",other,fail=True)
        dist = Path(t)/"dist"
        bins = Path(t)/"bin"
        bins.mkdir()
        (bins/"agent").write_bytes(elf(tag))
        (bins/"server").write_bytes(elf(tag))
        (bins/"agent.exe").write_bytes(pe(tag,3))
        (bins/"agent-tray.exe").write_bytes(pe(tag,2))
        source = cmd("git","rev-parse","HEAD",cwd=root)
        env = dict(os.environ, SOURCE=source, GITHUB_RUN_ID="123", AIC_PACKAGE_BUILD_RUN="123")
        for component, platform, record in (("agent","linux","linux-agent"),("agent","windows","windows-agent"),("cloud",None,"linux-server")):
            script = f"{component}/scripts/package_{component}.py"
            env["SOURCE_TREE"] = cmd("git","rev-parse",f"HEAD:{component}",cwd=root)
            options = ["--root",root/component,"--out",dist]
            if platform is not None:
                options += ["--platform",platform]
            py(script,"pack",*options,"--bin-dir",bins,env=env)
            py(script,"verify",*options,"--version",tag,"--record",dist/f"{record}.record.json",env=env)
            py(script,"verify",*options,"--version",other,env=env,fail=True)
        key=Path(t)/"ephemeral.pem"
        key_id = None
        cmd("openssl","genpkey","-algorithm","ED25519","-out",str(key))
        record = subprocess.check_output(["openssl","pkey","-in",str(key),"-pubout","-outform","DER"])
        key_id=hashlib.sha256(record[-32:]).hexdigest()
        linux=dist/f"ai-commander-{tag}-linux-x86_64-agent.tar.gz"
        windows=dist/f"ai-commander-{tag}-windows-x64-agent.zip"
        sign_args=["sign","--key",key,"--version",tag,"--sequence",sequence(tag),"--linux-archive",linux,"--windows-archive",windows,"--output",dist/"official-release.json"]
        py("agent/scripts/sign_release.py",*sign_args,"--expected-key-id",PINNED_KEY,fail=True)
        py("agent/scripts/sign_release.py",*sign_args,"--expected-key-id",key_id)
        args=["--root",root,"manifest","--tag",tag,"--run-id","123","--dist",dist,"--key-id",key_id]
        py(".github/scripts/release.py",*args)
        py(".github/scripts/release.py",*args,"--published",fail=True)
        data=json.loads((dist/"release-manifest.json").read_text())
        assert data["version"]==tag and not data["published"] and not data["installer_channel_activated"] and len(data["packages"])==3
        cmd("sha256sum","-c","SHA256SUMS",cwd=dist)
        if numbers(tag) > numbers("v0.3.0"):
            from build_release_channel import CHANNEL_DOMAIN, PUBLISHER, verify_signature
            history = Path(t) / "history"
            history.mkdir()
            channel_args = ["--dist",dist,"--history",history,"--version",tag,"--key",key,"--source",source]
            py(".github/scripts/build_release_channel.py",*channel_args)
            with tarfile.open(dist/"release-channel.tar.gz", "r:gz") as tf:
                raw = tf.extractfile("index.json").read()
                signature = tf.extractfile("index.sig").read()
                verify_signature(raw, signature, record[-32:], CHANNEL_DOMAIN)
                try:
                    verify_signature(raw, signature, PUBLISHER, CHANNEL_DOMAIN)
                except subprocess.CalledProcessError:
                    pass
                else:
                    raise AssertionError("synthetic publisher trusted")
                for name, pin in json.loads(raw)["files"].items():
                    content = tf.extractfile(name).read()
                    assert len(content) == pin["size"] and hashlib.sha256(content).hexdigest() == pin["sha256"]
                installer = tf.extractfile(f"versions/{tag}/linux.sh").read()
                shell = dist / "generated-linux.sh"
                shell.write_bytes(installer)
                cmd("sh", "-n", shell)
                if numbers(tag) >= numbers("v0.3.6"):
                    test_linux_receipt_order(installer, dist)
                assert f"version={tag}".encode() in installer
                assert b"5df29d17b13633af1fce6412f0d661dfda7482d2673e3489f6fa2d2632fe7bcb" in installer
                windows_script=tf.extractfile(f"versions/{tag}/windows.ps1").read()
                assert b"Version='v0.3.0'" in windows_script
                assert f"Version='{tag}'".encode() in windows_script
                if numbers(tag) >= numbers("v0.3.3"):
                    assert f"{RELEASE_ORIGIN}/install/$version/packages/".encode() in installer
                    assert f"{RELEASE_ORIGIN}/install/{tag}/packages/".encode() in windows_script
                    assert f"{RELEASE_ORIGIN}/install/'+$approved.Version+'/packages/".encode() in windows_script
                    assert f"$plan.Url -cne '{RELEASE_ORIGIN}/install/{tag}/packages/ai-commander-{tag}-windows-x64-agent.zip'".encode() in windows_script
                    assert b"github.com/hctty27/ai-commander/releases/download" not in windows_script
                    assert f"relay={RELEASE_ORIGIN}".encode() in installer
                    assert f"Relay='{RELEASE_ORIGIN}'".encode() in windows_script
                else:
                    assert b"https://github.com/hctty27/ai-commander/releases/download/$version/" in installer
                    assert f"https://github.com/hctty27/ai-commander/releases/download/{tag}/".encode() in windows_script
            py(".github/scripts/release.py",*args)
            assert json.loads((dist/"release-manifest.json").read_text())["installer_channel_bundled"]
            cmd("sha256sum","-c","SHA256SUMS",cwd=dist)
            from mirror_release_r2 import verified_files
            mirrored = verified_files(dist, tag, public=record[-32:], published=False)
            assert len(mirrored) == 9 and mirrored["linux.sh"] == installer
            # A release dry-run with an ephemeral key can never be mirrored.
            py(".github/scripts/mirror_release_r2.py","--dist",dist,"--version",tag,"--verify-only",fail=True)
            manifest_path = dist/"release-manifest.json"
            raw_manifest = manifest_path.read_bytes()
            manifest_path.write_bytes(raw_manifest + b" ")
            try:
                verified_files(dist, tag, public=record[-32:], published=False)
            except ValueError:
                pass
            else:
                raise AssertionError("tampered mirror manifest accepted")
            manifest_path.write_bytes(raw_manifest)
        with linux.open("ab") as handle:
            handle.write(b"tampered")
        py(".github/scripts/release.py",*args,fail=True)
        if numbers(tag) > numbers("v0.3.0"):
            py(".github/scripts/build_release_channel.py",*channel_args,fail=True)
        print(f"PASS {tag}: three packages, provenance, signed pins, mismatches rejected")


if __name__ == "__main__":
    for bad in ("v0.0.0","0.3.1","v00.3.1","v0.3.1-preview","v0.3.1/evil"):
        try:
            numbers(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(bad)
    assert sequence("v0.3.1") > sequence("v0.3.0")
    assert sequence("v1.0.0") > sequence("v0.9.999")
    fixture("v0.3.0")
    fixture("v0.3.1")
    fixture("v1.2.3")
