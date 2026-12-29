"""Local proof for strict baseline selection and actual signed ZIP/member validation."""
import base64
import json
from pathlib import Path
import subprocess
import tempfile
import time
import zipfile
import io
import tarfile

from prepare import select_baseline, verify_baseline, verify_linux_baseline
from build_release_channel import MANIFEST_DOMAIN, digest, openssl, pin, sign
from release import sequence


def reject(fn):
    try:
        fn()
    except (AssertionError, ValueError, OSError, subprocess.CalledProcessError):
        return
    raise AssertionError("accepted invalid Windows benchmark baseline")


def row(tag, draft=False, pre=False):
    return {"tagName": tag, "isDraft": draft, "isPrerelease": pre}


def main():
    releases = [row("windows-agent-v0.3.9"), row("windows-agent-v0.3.10"),
                row("windows-agent-v0.3.11"), row("windows-agent-v0.3.12", draft=True),
                row("windows-agent-v0.3.13", pre=True), row("windows-agent-v1.0.0"),
                row("cloud-v0.3.14"), row("windows-agent-v0.03.14")]
    assert select_baseline(releases, "v0.3.11") == "v0.3.10"
    assert select_baseline(releases, "v0.3.14") == "v0.3.11"
    reject(lambda: select_baseline(releases, "v0.3.9"))
    reject(lambda: select_baseline(releases, "v0.3.12-pre"))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        key = root / "key"
        openssl("genpkey", "-algorithm", "ED25519", "-out", key)
        public = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]
        version = "v0.3.10"
        members = {"agent.exe": b"fixture-Agent", "agent-tray.exe": b"fixture-Tray",
                   "windows-os-user-boot-task.ps1": b"fixture-Boot"}
        archive = root / f"ai-commander-{version}-windows-x64-agent.zip"
        with zipfile.ZipFile(archive, "w") as z:
            for name, raw in members.items():
                z.writestr(name, raw)
        artifact = {"platform": "windows", "arch": "x86_64", "archive": pin(archive.read_bytes()),
                    "agent": pin(members["agent.exe"]), "tray": pin(members["agent-tray.exe"]),
                    "boot_helper": pin(members["windows-os-user-boot-task.ps1"])}
        def write_signed():
            t = int(time.time())
            payload = json.dumps({"manifest_version": 1, "publisher_key_id": digest(public),
                                  "version": version, "sequence": sequence(version),
                                  "published_at": t-10, "expires_at": t+100,
                                  "artifacts": [artifact]}, separators=(",", ":")).encode()
            encode = lambda v: base64.urlsafe_b64encode(v).rstrip(b"=").decode()
            (root / "official-release.json").write_text(json.dumps({
                "payload": encode(payload), "signature": encode(sign(payload, key, MANIFEST_DOMAIN))
            }))
        write_signed()
        reject(lambda: verify_baseline(root, version, bytes(32)))
        assert verify_baseline(root, version, public) == artifact["agent"]["sha256"]
        assert (root / "agent.exe").read_bytes() == members["agent.exe"]
        (root / "agent.exe").unlink()
        old = archive.read_bytes()
        archive.write_bytes(old + b"tampered")
        reject(lambda: verify_baseline(root, version, public))
        archive.write_bytes(old)
        artifact["tray"] = pin(b"wrong")
        write_signed()
        reject(lambda: verify_baseline(root, version, public))
        assert not (root / "agent.exe").exists(), "invalid baseline materialized executable"
        linux = root / "linux"
        linux.mkdir()
        archive = linux / f"ai-commander-{version}-linux-x86_64-agent.tar.gz"
        raw = b"fixture-Linux-Agent"
        with tarfile.open(archive, "w:gz") as tar:
            item = tarfile.TarInfo("agent")
            item.size = len(raw)
            tar.addfile(item, io.BytesIO(raw))
        artifact = {"platform": "linux", "arch": "x86_64", "archive": pin(archive.read_bytes()), "agent": pin(raw)}
        root = linux
        write_signed()
        assert select_baseline([row("linux-agent-v0.3.10"), row("windows-agent-v0.3.11")], "v0.3.12", "linux") == "v0.3.10"
        reject(lambda: verify_linux_baseline(linux, version, bytes(32)))
        assert verify_linux_baseline(linux, version, public) == artifact["agent"]["sha256"]
        assert (linux / "agent").read_bytes() == raw
        (linux / "agent").unlink()
        artifact["agent"] = pin(b"wrong")
        write_signed()
        reject(lambda: verify_linux_baseline(linux, version, public))
        assert not (linux / "agent").exists()
    print("PASS strict prior Linux and Windows release selection, publisher signature, archives and exact executable pins")


if __name__ == "__main__":
    main()
