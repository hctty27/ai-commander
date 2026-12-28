#!/usr/bin/env python3
"""Verify a formal release, then create immutable private R2 object keys."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tarfile

from build_release_channel import CHANNEL_DOMAIN, MAX_SCRIPT, MAX_TOTAL, PUBLISHER, digest, parse_release, pin, require, verify_signature
from release import numbers, sequence

BUCKET = os.environ.get("AIC_R2_BUCKET") or "ai-commander"
require(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", BUCKET), "invalid R2 bucket name")
SCRIPTS = ("linux.sh", "windows.ps1", "windows-repair.ps1")
SUFFIX = ("linux-x86_64-agent.tar.gz", "windows-x64-agent.zip", "linux-x86_64-server.tar.gz")


def verified_files(dist, version, public=PUBLISHER, published=True):
    numbers(version)
    names = [f"ai-commander-{version}-{suffix}" for suffix in SUFFIX]
    expected = set(names + ["release-channel.tar.gz", "official-release.json", "release-manifest.json"])
    sums = {}
    for line in (dist / "SHA256SUMS").read_text().splitlines():
        m = re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9.+_-]+)", line)
        require(m and m[2] in expected and m[2] not in sums, "unexpected checksum entry")
        sums[m[2]] = m[1]
    require(set(sums) == expected, "incomplete checksums")
    for name, sha in sums.items():
        data = (dist / name).read_bytes()
        require(len(data) <= MAX_TOTAL and digest(data) == sha, "checksum mismatch: " + name)
    envelope = (dist / "official-release.json").read_bytes()
    pins = parse_release(envelope, public, version)
    manifest = json.loads((dist / "release-manifest.json").read_text())
    require(manifest["published"] is published and manifest["version"] == version and
            manifest["sequence"] == sequence(version) and manifest["publisher_public_key_id"] == digest(public)
            and manifest["installer_channel_bundled"], "unexpected publication metadata")
    require(not published or re.fullmatch(r"ghcr\.io/[^\s@]+@sha256:[a-f0-9]{64}", manifest.get("cloud_image", "")), "missing release Cloud digest")
    packages = {p["name"]: p for p in manifest["packages"]}
    require(len(manifest["packages"]) == 3 and set(packages) == set(names), "unexpected package set")
    result = {}
    for i, name in enumerate(names):
        data = (dist / name).read_bytes()
        require(pin(data) == {k: packages[name][k] for k in ("sha256", "size")}, "package pin mismatch")
        if i < 2:
            require(pin(data) == pins[("linux", "windows")[i]]["archive"], "signed archive mismatch")
        result["packages/" + name] = data
    with tarfile.open(dist / "release-channel.tar.gz", "r:gz") as tf:
        seen = set()
        for info in tf:
            require(info.isfile() and info.name not in seen and 0 < info.size <= MAX_TOTAL, "invalid channel member")
            seen.add(info.name)
        def read(name, maximum):
            info = tf.getmember(name)
            require(info.size <= maximum, "channel member bound exceeded")
            return tf.extractfile(info).read()
        raw = read("index.json", 512*1024)
        verify_signature(raw, read("index.sig", 64), public, CHANNEL_DOMAIN)
        index = json.loads(raw)
        require(index["format"] == 1 and index["version"] == version and set(index["files"]) | {"index.json", "index.sig"} == seen, "invalid release channel index")
        require(sum(p["size"] for p in index["files"].values()) <= MAX_TOTAL, "channel total bound exceeded")
        for key, sha in index["files"].items():
            require(pin(read(key, MAX_TOTAL)) == sha, "signed channel pin mismatch: " + key)
        require(read("official-release.json", 32768) == envelope, "channel release identity mismatch")
        for name in names[:2]:
            require(read("packages/" + name, MAX_TOTAL) == result["packages/" + name], "channel archive differs")
        for name in SCRIPTS:
            result[name] = read(f"versions/{version}/{name}", MAX_SCRIPT)
    for name in ("official-release.json", "release-manifest.json", "SHA256SUMS"):
        result[name] = (dist / name).read_bytes()
    return result


def aws(endpoint, *args):
    return subprocess.run(["aws", "--endpoint-url", endpoint, "s3api", *args], capture_output=True, text=True)


def upload(endpoint, version, files):
    # Caller must provide bucket-scoped credentials in environment. Do not print
    # subprocess stderr or key values. Conditional PUT is atomically create-only.
    with tempfile.TemporaryDirectory() as tmp:
        original, check = Path(tmp)/"original", Path(tmp)/"check"
        for name, data in sorted(files.items()):
            key = version + "/" + name
            original.write_bytes(data)
            mime = ("application/octet-stream" if name.startswith("packages/") else
                    "application/json" if name.endswith(".json") else "text/plain; charset=utf-8")
            put = aws(endpoint, "put-object", "--bucket", BUCKET, "--key", key, "--body", str(original),
                      "--if-none-match", "*", "--content-type", mime, "--metadata", "sha256="+digest(data))
            if put.returncode != 0:
                require("PreconditionFailed" in put.stderr or "ObjectLockedByBucketPolicy" in put.stderr,
                        "R2 create-only upload failed: " + key)
            get = aws(endpoint, "get-object", "--bucket", BUCKET, "--key", key, str(check))
            require(get.returncode == 0 and check.read_bytes() == data, "R2 object differs; refusing overwrite: "+key)
            require(json.loads(get.stdout).get("Metadata", {}).get("sha256") == digest(data), "R2 SHA metadata differs: "+key)
            print("Verified immutable R2 object: "+key)
            check.unlink()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dist", type=Path, required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--verify-only", action="store_true")
    a = p.parse_args()
    files = verified_files(a.dist, a.version)
    if not a.verify_only:
        endpoint = os.environ["AIC_R2_ENDPOINT"]
        require(re.fullmatch(r"https://[0-9a-f]{32}\.r2\.cloudflarestorage\.com", endpoint), "invalid R2 endpoint")
        upload(endpoint, a.version, files)
    print("Verified release mirror:", a.version, len(files), "objects")
