#!/usr/bin/env python3
"""Select a stable prior Windows release and verify its signed artifacts before benchmarking."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from build_release_channel import parse_release, pin, require
from release import PUBLISHER, numbers


def select_baseline(rows, candidate, platform="windows"):
    target = numbers(candidate)
    prefix = platform + "-agent-"
    eligible = []
    for row in rows:
        tag = row["tagName"]
        if row["isDraft"] or row["isPrerelease"] or not tag.startswith(prefix):
            continue
        version = tag.removeprefix(prefix)
        try:
            parsed = numbers(version)
        except ValueError:
            continue
        if parsed < target:
            eligible.append((parsed, version))
    require(bool(eligible), "no strictly earlier published stable Windows component release")
    return max(eligible)[1]


def verify_baseline(directory, version, public=PUBLISHER):
    name = f"ai-commander-{version}-windows-x64-agent.zip"
    signed = directory / "official-release.json"
    require(0 < signed.stat().st_size <= 32768, "invalid baseline signed manifest size")
    artifact = parse_release(signed.read_bytes(), public, version, ("windows",))["windows"]
    archive = directory / name
    require(archive.stat().st_size == artifact["archive"]["size"], "baseline archive size mismatch")
    require(pin(archive.read_bytes()) == artifact["archive"], "baseline archive signature pin mismatch")
    # No extraction of arbitrary archive paths; only the signed executable is
    # materialized. Also check the actual tray and boot helper pins.
    agent_bytes = None
    with zipfile.ZipFile(archive) as zipped:
        expected = {"agent.exe": "agent", "agent-tray.exe": "tray",
                    "windows-os-user-boot-task.ps1": "boot_helper"}
        for leaf, field in expected.items():
            matches = [item for item in zipped.infolist() if item.filename == leaf]
            require(len(matches) == 1 and matches[0].file_size == artifact[field]["size"], "baseline member size or identity mismatch")
            raw = zipped.read(matches[0])
            require(pin(raw) == artifact[field], "baseline member signature pin mismatch")
            if field == "agent":
                agent_bytes = raw
    require(agent_bytes is not None, "missing signed baseline Agent")
    with (directory / "agent.exe").open("xb") as out:
        out.write(agent_bytes)
    return artifact["agent"]["sha256"]


def verify_linux_baseline(directory, version, public=PUBLISHER):
    signed = directory / "official-release.json"
    require(0 < signed.stat().st_size <= 32768, "invalid Linux signed manifest size")
    artifact = parse_release(signed.read_bytes(), public, version, ("linux",))["linux"]
    archive = directory / f"ai-commander-{version}-linux-x86_64-agent.tar.gz"
    require(archive.stat().st_size == artifact["archive"]["size"], "Linux baseline archive size mismatch")
    require(pin(archive.read_bytes()) == artifact["archive"], "Linux baseline archive signature pin mismatch")
    with tarfile.open(archive, "r:gz") as tar:
        matches = [item for item in tar.getmembers() if item.name == "agent"]
        require(len(matches) == 1 and matches[0].isreg() and
                matches[0].size == artifact["agent"]["size"], "Linux baseline member identity mismatch")
        raw = tar.extractfile(matches[0]).read()
        require(pin(raw) == artifact["agent"], "Linux baseline member signature pin mismatch")
    with (directory / "agent").open("xb") as out:
        out.write(raw)
    (directory / "agent").chmod(0o700)
    return artifact["agent"]["sha256"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--platform", choices=("linux","windows"), default="windows")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    numbers(args.version)
    repo = os.environ["GITHUB_REPOSITORY"]
    rows = json.loads(subprocess.check_output([
        "gh", "release", "list", "-R", repo, "--limit", "200",
        "--json", "tagName,isDraft,isPrerelease"
    ]))
    version = select_baseline(rows, args.version, args.platform)
    args.output.mkdir()
    archive = (f"ai-commander-{version}-linux-x86_64-agent.tar.gz" if args.platform == "linux"
               else f"ai-commander-{version}-windows-x64-agent.zip")
    subprocess.run(["gh", "release", "download", args.platform + "-agent-" + version, "-R", repo,
                    "-D", str(args.output), "-p", "official-release.json", "-p", archive], check=True)
    digest = (verify_linux_baseline if args.platform == "linux" else verify_baseline)(args.output, version)
    (args.output / "verified.json").write_text(json.dumps({
        "version": version, "candidate": args.version, "agent_sha256": digest
    }), encoding="utf8")
    print(f"PASS publisher-signed {args.platform} {version} archive and native member pins")


if __name__ == "__main__":
    main()
