#!/usr/bin/env python3
"""Agent release version, pinned publisher and source provenance helpers."""
import hashlib
import os
from pathlib import Path
import re
import subprocess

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
}
LOCKS = {
    "agent/Cargo.lock": {"ai-commander", "ai-commander-protocol"},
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


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
