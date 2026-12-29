#!/usr/bin/env python3
"""Select a stable prior Windows release and verify its signed artifacts before benchmarking."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from build_release_channel import parse_release, pin, require
from release import PUBLISHER, numbers


def select_baseline(rows, candidate):
    target = numbers(candidate)
    prefix = "windows-agent-"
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    numbers(args.version)
    repo = os.environ["GITHUB_REPOSITORY"]
    rows = json.loads(subprocess.check_output([
        "gh", "release", "list", "-R", repo, "--limit", "200",
        "--json", "tagName,isDraft,isPrerelease"
    ]))
    version = select_baseline(rows, args.version)
    args.output.mkdir()
    archive = f"ai-commander-{version}-windows-x64-agent.zip"
    subprocess.run(["gh", "release", "download", "windows-agent-" + version, "-R", repo,
                    "-D", str(args.output), "-p", "official-release.json", "-p", archive], check=True)
    digest = verify_baseline(args.output, version)
    (args.output / "verified.json").write_text(json.dumps({
        "version": version, "candidate": args.version, "agent_sha256": digest
    }), encoding="utf8")
    print(f"PASS publisher-signed Windows {version} archive, native Agent, tray and boot helper pins")


if __name__ == "__main__":
    main()
