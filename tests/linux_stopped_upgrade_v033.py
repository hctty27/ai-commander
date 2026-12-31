#!/usr/bin/env python3
"""Disposable native stopped-upgrade proof using exact published v0.3.3/v0.4.3/v0.5.0/v0.5.1 bytes.
Run as root on the Linux CI runner. No production pairing, service or socket.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tarfile
import tempfile
import base64
import uuid

OLD_IMAGES = {
    "v0.3.3": ("v0.3.3",
                 "761981ddd44cda8ecb85c5eeea0736ee5bf1a15ad690b9a2d41b9581d3a351c2",
                 "79b26c698aab13e86963aa6c7c5e31e148018808c66253951455db4f26fa2fc7"),
    "v0.4.3": ("linux-agent-v0.4.3",
                 "642220a10ad4553a0ea67704909525092ef9b262d318bc3ff1a25b62a86c7477",
                 "a8cd1dbd31c67cc03c2f38c399d5ef52ca669ac347e40d6322b2e7716133a6d8"),
    "v0.5.0": ("linux-agent-v0.5.0",
                 "9a412a7ab47f2c2d4533b9f4b89eda163dda3f54c7856425fc49cb7d14c7240c",
                 "84a0c98cec734997ad62140cf9a99422875945ce4f4150c82103bd18582615c3"),
    "v0.5.1": ("linux-agent-v0.5.1",
                 "0876ae608d1af50608ede2e5afbe2b77bcb42f7e5bed6165299e47949f37f078",
                 "1c2222270373ee2b7ba6d113853e151c4dae539e1e3a2304e901744d7dde5e6a"),
}
ordinary_only = "--ordinary-only" in sys.argv[2:]
args=[arg for arg in sys.argv[2:] if arg != "--ordinary-only"]
assert len(args)<=1
version = args[0] if args else "v0.3.3"
tag, OLD_ARCHIVE, OLD_AGENT = OLD_IMAGES[version]
URL = f"https://github.com/hctty27/ai-commander/releases/download/{tag}/ai-commander-{version}-linux-x86_64-agent.tar.gz"
assert (os.geteuid()!=0) if ordinary_only else (os.geteuid()==0)
candidate = Path(sys.argv[1]).resolve()

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def install_fixture(lab, old, uid, gid, profile, schema):
    lab.chmod(0o755)
    exe = lab / "candidate"
    shutil.copyfile(candidate, exe)
    exe.chmod(0o755)
    new = digest(exe)
    assert new != OLD_AGENT
    cwd, prefix = lab / "cwd", lab / "install"
    for directory in (cwd, prefix):
        directory.mkdir(mode=0o700)
        os.chown(directory, uid, gid)
    image = prefix / "agent"
    image.write_bytes(old)
    os.chown(image, uid, gid)
    image.chmod(0o700)
    receipt = prefix / "launch.json"
    original = {"version": schema, "relay": "https://ai-commander.hcsi.cc/",
                "root": str(cwd), "name": "synthetic-upgrade", "sha256": OLD_AGENT,
                "allow_write": False, "allow_remote_https": True, "commands": [],
                "os_user_grant": {"access_mode": profile, "consent_version": 1,
                "consent_subject": f"uid:{uid}", "cwd": str(cwd),
                "relay_origin": "https://ai-commander.hcsi.cc"}}
    # The web updater serializes through serde_json Value (sorted fields).
    receipt.write_text(json.dumps(original, indent=2, sort_keys=True))
    os.chown(receipt, uid, gid)
    receipt.chmod(0o600)
    before = receipt.read_bytes()
    pair = prefix / "os-user-pair.json"
    pair_identity = None
    if version in ("v0.5.0", "v0.5.1"):
        # Exact v1 pairing schema of current signed releases. This is a
        # synthetic local receipt only; no real account/device/secret.
        paired = {
            "version": 1, "local_receipt": original["os_user_grant"],
            "device_id": str(uuid.uuid4()),
            "device_token": base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("="),
            "access_grant": {
                "mode": "full_linux_root_v1" if profile == "linux-root" else "full_current_account_v1",
                "grant_id": str(uuid.uuid4()), "epoch": 1, "client_id_digest": "a"*64,
            },
        }
        pair.write_text(json.dumps(paired, indent=2))
        os.chown(pair, uid, gid)
        pair.chmod(0o600)
        st=pair.stat()
        pair_identity=(pair.read_bytes(),st.st_ino,st.st_dev,st.st_mtime_ns,st.st_uid,st.st_mode)

    def pair_unchanged():
        if pair_identity is not None:
            st=pair.stat()
            assert (pair.read_bytes(),st.st_ino,st.st_dev,st.st_mtime_ns,st.st_uid,st.st_mode)==pair_identity

    def drop():
        if os.geteuid() == 0:
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
        else:
            assert os.geteuid()==uid and os.getegid()==gid

    def upgrade(from_sha):
        return subprocess.run([str(exe), "upgrade", "--prefix", str(prefix),
                               "--sha256", new, "--from-sha256", from_sha,
                               "--preserve-os-user"], preexec_fn=drop, text=True,
                              capture_output=True, timeout=90)

    bad = upgrade("b"*64)
    assert bad.returncode != 0 and digest(image) == OLD_AGENT and receipt.read_bytes() == before
    pair_unchanged()
    assert not (prefix / ".upgrade.json").exists()
    good = upgrade(OLD_AGENT)
    assert good.returncode == 0, (good.stdout, good.stderr)
    assert digest(image) == new
    assert json.loads(receipt.read_bytes()) == dict(original, sha256=new)
    assert not (prefix / ".upgrade.json").exists()
    expected={"agent", "launch.json"}
    if pair_identity is not None:
        expected.add("os-user-pair.json")
        pair_unchanged()
    assert set(p.name for p in prefix.iterdir()) == expected
    assert image.stat().st_uid == uid and image.stat().st_mode & 0o777 == 0o700
    assert receipt.stat().st_uid == uid and receipt.stat().st_mode & 0o777 == 0o600
    print(f"PASS {profile}: exact {version} stopped CAS -> candidate, receipt values preserved; bad source rejected", flush=True)

with tempfile.TemporaryDirectory(prefix="aic-historical-source-") as td:
    archive = Path(td) / "agent.tar.gz"
    subprocess.run(["curl", "-fLSs", "--proto", "=https", "--proto-redir", "=https",
                    "--max-time", "120", "-o", str(archive), URL], check=True)
    assert digest(archive) == OLD_ARCHIVE
    if version in ("v0.5.0","v0.5.1"):
        # Check the immutable publisher signature independently of digest pins.
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github" / "scripts"))
        from build_release_channel import parse_release, pin
        from release import PUBLISHER
        signed = Path(td) / "official-release.json"
        subprocess.run(["curl", "-fLSs", "--proto", "=https", "--proto-redir", "=https",
                        "--max-time", "120", "-o", str(signed), URL.rsplit("/", 1)[0] + "/official-release.json"], check=True)
        artifact = parse_release(signed.read_bytes(), PUBLISHER, version, ("linux",))["linux"]
        assert artifact["archive"] == pin(archive.read_bytes())
        assert artifact["agent"]["sha256"] == OLD_AGENT
        print(f"PASS publisher-signed Linux {version} archive and Agent pins", flush=True)
    with tarfile.open(archive, "r:gz") as tf:
        old = tf.extractfile("agent").read()
    assert hashlib.sha256(old).hexdigest() == OLD_AGENT
    if version in ("v0.5.0","v0.5.1"):
        assert artifact["agent"] == pin(old)
    if ordinary_only:
        # Explicit option for an isolated non-root development environment.
        # Default CI still requires and executes both root and ordinary UID.
        with tempfile.TemporaryDirectory(prefix="aic-user-historical-") as user_lab:
            install_fixture(Path(user_lab), old, os.geteuid(), os.getegid(), "os-user", 3)
    else:
        with tempfile.TemporaryDirectory(prefix="aic-root-historical-", dir="/root") as root_lab:
            install_fixture(Path(root_lab), old, 0, 0, "linux-root", 4)
        account = pwd.getpwnam("nobody")
        with tempfile.TemporaryDirectory(prefix="aic-user-historical-") as user_lab:
            install_fixture(Path(user_lab), old, account.pw_uid, account.pw_gid, "os-user", 3)
