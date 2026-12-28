#!/usr/bin/env python3
"""Probe the actual built Cloud HTTP endpoints before publishing an image."""
import argparse
import hashlib
import json
from pathlib import Path
import urllib.error
import urllib.request

p = argparse.ArgumentParser()
p.add_argument("--origin", required=True)
p.add_argument("--bundle", type=Path, required=True)
p.add_argument("--mode", required=True, choices=("published", "dry-run"))
a = p.parse_args()
index = json.loads((a.bundle / "index.json").read_text())
version = index["version"]


def fetch(path, code=200, mime=None):
    req = urllib.request.Request(a.origin + path)
    try:
        response = urllib.request.urlopen(req, timeout=30)
    except urllib.error.HTTPError as e:
        response = e
    with response:
        assert response.status == code, (path, response.status, code)
        assert response.geturl() == req.full_url, "unexpected redirect"
        if mime:
            assert response.headers.get("content-type") == mime, path
            assert response.headers.get("cache-control") == "no-store", path
            assert response.headers.get("x-content-type-options") == "nosniff", path
        return response.read()


# Historical installer remains exact even on a nonproduction image.
assert b"version=v0.3.0" in fetch("/install/v0.3.0/linux.sh", mime="text/plain; charset=utf-8")
if a.mode == "dry-run":
    fetch("/install/linux-release.json", 503)
    fetch("/install/windows-release.json", 503)
    fetch("/install/official-release.json", 503)
    print("PASS: ephemeral dry-run key rejected and historical installer retained")
else:
    for platform, filename in (("linux", "linux.sh"), ("windows", "windows.ps1")):
        metadata = json.loads(fetch(f"/install/{platform}-release.json", mime="application/json"))
        body = fetch(f"/install/{version}/{filename}", mime="text/plain; charset=utf-8")
        assert metadata == {"version": version, "installer_sha256": hashlib.sha256(body).hexdigest()}
        assert body == (a.bundle / f"versions/{version}/{filename}").read_bytes()
        assert body == fetch(f"/install/{filename}", mime="text/plain; charset=utf-8")
        for locale in ("zh", "en"):
            localized = fetch(f"/install/{locale}/{filename}", mime="text/plain; charset=utf-8")
            expected = (f"#!/bin/sh\nAIC_INSTALL_LOCALE={locale}\n".encode() + body if platform == "linux"
                        else body[:-1] + f" -Locale {locale}\n".encode())
            assert localized == expected
    assert fetch("/install/official-release.json", mime="application/json") == (a.bundle / "official-release.json").read_bytes()
    for artifact in (a.bundle / "packages").iterdir():
        assert fetch(f"/install/{version}/packages/{artifact.name}", mime="application/octet-stream") == artifact.read_bytes()
    for name in index["files"]:
        if name.startswith("versions/"):
            assert fetch("/install/" + name.removeprefix("versions/"), mime="text/plain; charset=utf-8") == (a.bundle/name).read_bytes()
    fetch("/install/v999.999.999/linux.sh", 404)
    fetch(f"/install/{version}/packages/unknown", 404)
    print("PASS: exact metadata, aliases, immutable versions, manifest and archives are one signed release")
