#!/usr/bin/env python3
"""Version and provenance checks for a tag-driven release; never publishes."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PUBLIC_KEY_HEX = "0a1c5a79a734eb7561e4a7a33bea45919e2aa92dcd82f1eb2d381712f3dc3ea1"
PUBLIC_KEY_HEX = os.environ.get("AIC_RELEASE_PUBLIC_KEY_HEX") or DEFAULT_PUBLIC_KEY_HEX
if not re.fullmatch(r"[0-9a-f]{64}", PUBLIC_KEY_HEX):
    raise ValueError("AIC_RELEASE_PUBLIC_KEY_HEX must be 32 bytes of lowercase hex")
PUBLISHER = bytes.fromhex(PUBLIC_KEY_HEX)
PINNED_KEY = hashlib.sha256(PUBLISHER).hexdigest()
RELEASE_ORIGIN = os.environ.get("AIC_RELEASE_ORIGIN") or "https://ai-commander.hcsi.cc"
if not re.fullmatch(r"https://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[1-9][0-9]{0,4})?", RELEASE_ORIGIN):
    raise ValueError("AIC_RELEASE_ORIGIN must be a canonical HTTPS origin")
TAG_RE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
MAX_COMPONENT = (1 << 21) - 1
MANIFESTS = {
    "agent/Cargo.toml": "ai-commander",
    "agent/protocol/Cargo.toml": "ai-commander-protocol",
    "cloud/Cargo.toml": "ai-commander-cloud",
}
LOCKS = {
    "agent/Cargo.lock": {"ai-commander", "ai-commander-protocol"},
    "cloud/Cargo.lock": {"ai-commander-cloud", "ai-commander-protocol"},
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def numbers(tag):
    m = TAG_RE.fullmatch(tag)
    check(m is not None, "expected stable vMAJOR.MINOR.PATCH")
    parts = tuple(map(int, m.groups()))
    check(any(parts) and all(n <= MAX_COMPONENT for n in parts), "invalid release version range")
    return parts


def sequence(tag):
    major, minor, patch = numbers(tag)
    return (major << 42) | (minor << 21) | patch


def version_at(root):
    return "v" + tomllib.loads((root / "agent/Cargo.toml").read_text())["package"]["version"]


def validate(root, tag):
    numbers(tag)
    version = tag[1:]
    for rel, name in MANIFESTS.items():
        pkg = tomllib.loads((root / rel).read_text())["package"]
        check((pkg["name"], pkg["version"]) == (name, version), f"{rel} does not match {tag}")
    for rel, names in LOCKS.items():
        local = {
            (pkg["name"], pkg["version"])
            for pkg in tomllib.loads((root / rel).read_text())["package"]
            if "source" not in pkg
        }
        check(local == {(name, version) for name in names}, f"{rel} does not match {tag}")


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def records(root, dist, tag, run_id):
    specs = (
        ("linux-agent.record.json", f"ai-commander-{tag}-linux-x86_64-agent.tar.gz", "agent", "linux-x86_64-musl"),
        ("windows-agent.record.json", f"ai-commander-{tag}-windows-x64-agent.zip", "agent", "windows-x64"),
        ("linux-server.record.json", f"ai-commander-{tag}-linux-x86_64-server.tar.gz", "cloud", "linux-x86_64-musl"),
    )
    commit = git(root, "rev-parse", "HEAD")
    result = []
    for record_name, name, workspace, platform in specs:
        rec = json.loads((dist / record_name).read_text())
        actual = (dist / name)
        check(rec["name"] == name and rec["version"] == tag and rec["platform"] == platform, "package identity mismatch")
        check(rec["source_commit"] == commit and rec["source_tree"] == git(root, "rev-parse", f"HEAD:{workspace}"), "source provenance mismatch")
        check(rec["validated_ci_run"] == int(run_id), "artifact from different run")
        check(actual.is_file() and not actual.is_symlink() and actual.stat().st_size == rec["size"] and sha(actual) == rec["sha256"], "archive integrity mismatch")
        result.append(rec)
    return result


def manifest(root, dist, tag, run_id, published, key_id):
    validate(root, tag)
    recs = records(root, dist, tag, run_id)
    official = json.loads((dist / "official-release.json").read_text())
    raw = official["payload"]
    payload = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    check(payload["version"] == tag and payload["sequence"] == sequence(tag), "signed release metadata mismatch")
    check(payload["publisher_key_id"] == key_id, "unexpected signing key")
    check(not published or key_id == PINNED_KEY, "production publisher key mismatch")
    by_platform = {r["platform"]: r for r in payload["artifacts"]}
    check(len(payload["artifacts"]) == 2 and set(by_platform) == {"linux", "windows"}, "requires two signed Agent packages")
    for rec, platform, members in (
        (recs[0], "linux", {"agent": "agent"}),
        (recs[1], "windows", {"agent": "agent.exe", "tray": "agent-tray.exe", "boot_helper": "windows-os-user-boot-task.ps1"}),
    ):
        signed = by_platform[platform]
        check(signed["archive"] == {"size": rec["size"], "sha256": rec["sha256"]}, "signed archive pin mismatch")
        for key, member in members.items():
            check(signed[key] == {"size": rec["member_sizes"][member], "sha256": rec["members"][member]}, "signed member pin mismatch")
    data = {
        "version": tag,
        "source_commit": git(root, "rev-parse", "HEAD"),
        "agent_source_commit": recs[0]["source_commit"],
        "agent_source_tree": recs[0]["source_tree"],
        "cloud_source_commit": recs[2]["source_commit"],
        "cloud_source_tree": recs[2]["source_tree"],
        "agent_build_ci_run": int(run_id),
        "cloud_build_ci_run": int(run_id),
        "integration_ci_run": int(run_id),
        "build_platforms": ["linux-x86_64-musl", "windows-x64"],
        "publisher_public_key_id": key_id,
        "sequence": sequence(tag),
        "published": published,
        "installer_channel_activated": False,
        "installer_channel_bundled": (dist / "release-channel.tar.gz").is_file(),
        "linux_actual_reboot_verified": False,
        "windows_actual_explorer_signin_verified": False,
        "windows_unattended_reboot_verified": False,
        "packages": [{k: rec[k] for k in ("name","size","sha256","members","member_sizes")} for rec in recs],
    }
    path = dist / "release-manifest.json"
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    names = sorted([rec["name"] for rec in recs] + ["official-release.json", path.name]
                   + (["release-channel.tar.gz"] if data["installer_channel_bundled"] else []))
    (dist / "SHA256SUMS").write_text("".join(f"{sha(dist / name)}  {name}\n" for name in names), encoding="ascii")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=ROOT)
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate")
    v.add_argument("--tag")
    v.add_argument("--github-output", type=Path)
    m = sub.add_parser("manifest")
    m.add_argument("--tag", required=True)
    m.add_argument("--dist", required=True, type=Path)
    m.add_argument("--run-id", required=True)
    m.add_argument("--key-id", required=True)
    m.add_argument("--published", action="store_true")
    args = p.parse_args()
    if args.cmd == "validate":
        tag = args.tag or version_at(args.root)
        validate(args.root, tag)
        print(f"{tag} sequence={sequence(tag)}")
        if args.github_output:
            with args.github_output.open("a") as out:
                out.write(f"version={tag}\nsequence={sequence(tag)}\n")
    else:
        manifest(args.root, args.dist, args.tag, args.run_id, args.published, args.key_id)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError) as e:
        sys.exit(str(e))
