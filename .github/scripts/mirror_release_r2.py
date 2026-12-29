#!/usr/bin/env python3
"""Verify a formal release, then create immutable private R2 object keys."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from build_release_channel import digest, require

BUCKET = os.environ.get("AIC_R2_BUCKET") or "ai-commander"
require(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", BUCKET), "invalid R2 bucket name")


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
