#!/usr/bin/env python3
"""Disposable native stopped-upgrade proof using exact published v0.3.3/v0.4.3/v0.5.0 bytes.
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
}
version = sys.argv[2] if len(sys.argv) == 3 else "v0.3.3"
tag, OLD_ARCHIVE, OLD_AGENT = OLD_IMAGES[version]
URL = f"https://github.com/hctty27/ai-commander/releases/download/{tag}/ai-commander-{version}-linux-x86_64-agent.tar.gz"
assert os.geteuid() == 0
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

    def drop():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)

    def upgrade(from_sha):
        return subprocess.run([str(exe), "upgrade", "--prefix", str(prefix),
                               "--sha256", new, "--from-sha256", from_sha,
                               "--preserve-os-user"], preexec_fn=drop, text=True,
                              capture_output=True, timeout=90)

    bad = upgrade("a"*64)
    assert bad.returncode != 0 and digest(image) == OLD_AGENT and receipt.read_bytes() == before
    assert not (prefix / ".upgrade.json").exists()
    good = upgrade(OLD_AGENT)
    assert good.returncode == 0, (good.stdout, good.stderr)
    assert digest(image) == new
    assert json.loads(receipt.read_bytes()) == dict(original, sha256=new)
    assert not (prefix / ".upgrade.json").exists()
    assert set(p.name for p in prefix.iterdir()) == {"agent", "launch.json"}
    assert image.stat().st_uid == uid and image.stat().st_mode & 0o777 == 0o700
    assert receipt.stat().st_uid == uid and receipt.stat().st_mode & 0o777 == 0o600
    print(f"PASS {profile}: exact {version} stopped CAS -> candidate, receipt values preserved; bad source rejected", flush=True)

with tempfile.TemporaryDirectory(prefix="aic-historical-source-") as td:
    archive = Path(td) / "agent.tar.gz"
    subprocess.run(["curl", "-fLSs", "--proto", "=https", "--proto-redir", "=https",
                    "--max-time", "120", "-o", str(archive), URL], check=True)
    assert digest(archive) == OLD_ARCHIVE
    if version == "v0.5.0":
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
        print("PASS publisher-signed Linux v0.5.0 archive and Agent pins", flush=True)
    with tarfile.open(archive, "r:gz") as tf:
        old = tf.extractfile("agent").read()
    assert hashlib.sha256(old).hexdigest() == OLD_AGENT
    if version == "v0.5.0":
        assert artifact["agent"] == pin(old)
    with tempfile.TemporaryDirectory(prefix="aic-root-historical-", dir="/root") as root_lab:
        install_fixture(Path(root_lab), old, 0, 0, "linux-root", 4)
    account = pwd.getpwnam("nobody")
    with tempfile.TemporaryDirectory(prefix="aic-user-historical-") as user_lab:
        install_fixture(Path(user_lab), old, account.pw_uid, account.pw_gid, "os-user", 3)
