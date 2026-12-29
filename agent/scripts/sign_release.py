#!/usr/bin/env python3
"""Generate an Ed25519 release signing key or sign official-release.json.

Format matches agent/protocol/src/official_update.rs exactly:
  - Signing domain: b"AI-COMMANDER/official-release-manifest/v1\\0"
  - Envelope JSON: {"payload": "<base64url-nopad>", "signature": "<base64url-nopad>"}
  - Validated locally with openssl immediately after signing.

Uses only the Python standard library and the openssl CLI.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

SIGNING_DOMAIN = b"AI-COMMANDER/official-release-manifest/v1\0"
MAX_VALID_DAYS = 90
VERSION_RE = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")


def openssl(*args: str) -> bytes:
    return subprocess.check_output(["openssl", *args], stderr=subprocess.PIPE)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def file_pin(data: bytes) -> dict:
    return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def public_key_raw(private_key_path: Path) -> bytes:
    der = openssl("pkey", "-in", str(private_key_path), "-pubout", "-outform", "DER")
    if len(der) < 32:
        raise SystemExit("unexpected Ed25519 public key DER length")
    return der[-32:]


def linux_artifact(archive_path: Path) -> dict:
    archive_bytes = archive_path.read_bytes()
    agent_bytes = None
    with tarfile.open(archive_path, mode="r:gz") as tf:
        for member in tf.getmembers():
            if member.isfile() and member.name == "agent":
                stream = tf.extractfile(member)
                if stream is None:
                    raise SystemExit("failed to read 'agent' from Linux archive")
                agent_bytes = stream.read()
                break
    if agent_bytes is None:
        raise SystemExit(f"'agent' not found in Linux archive: {archive_path}")
    return {
        "platform": "linux",
        "arch": "x86_64",
        "archive": file_pin(archive_bytes),
        "agent": file_pin(agent_bytes),
        "tray": None,
        "boot_helper": None,
    }


def windows_artifact(archive_path: Path) -> dict:
    archive_bytes = archive_path.read_bytes()
    with zipfile.ZipFile(archive_path, mode="r") as zf:
        names = set(zf.namelist())
        required = ("agent.exe", "agent-tray.exe", "windows-os-user-boot-task.ps1")
        missing = [name for name in required if name not in names]
        if missing:
            raise SystemExit(f"missing entries in Windows archive: {', '.join(missing)}")
        agent_bytes = zf.read("agent.exe")
        tray_bytes = zf.read("agent-tray.exe")
        boot_helper_bytes = zf.read("windows-os-user-boot-task.ps1")
    return {
        "platform": "windows",
        "arch": "x86_64",
        "archive": file_pin(archive_bytes),
        "agent": file_pin(agent_bytes),
        "tray": file_pin(tray_bytes),
        "boot_helper": file_pin(boot_helper_bytes),
    }


def cmd_keygen(args: argparse.Namespace) -> None:
    out = Path(args.out)
    if out.exists():
        raise SystemExit(f"refusing to overwrite existing key file: {out}")
    openssl("genpkey", "-algorithm", "ED25519", "-out", str(out))
    os.chmod(out, 0o600)
    pub = public_key_raw(out)
    key_id = hashlib.sha256(pub).hexdigest()
    rust_array = "[" + ", ".join(str(b) for b in pub) + "]"
    print(f"Private key saved (mode 0600): {out}")
    print(f"Publisher key ID (SHA-256):    {key_id}")
    print(f"Public key ([u8; 32]):         {rust_array}")
    print()
    print("Next steps:")
    print("  1. Store the private key PEM as GitHub secret RELEASE_SIGNING_KEY_PEM")
    print("     (keep an offline backup and do NOT commit the PEM file).")
    print("  2. Paste the public key array into agent/src/web_update.rs (POLICY)")
    print("     and ai-commander-cloud cloud/src/web_update.rs (RELEASE).")


def cmd_sign(args: argparse.Namespace) -> None:
    if not VERSION_RE.match(args.version):
        raise SystemExit(f"invalid stable version (expected vX.Y.Z): {args.version}")
    if args.sequence < 1:
        raise SystemExit("sequence must be >= 1")
    if not (1 <= args.valid_days <= MAX_VALID_DAYS):
        raise SystemExit(f"valid-days must be between 1 and {MAX_VALID_DAYS}")
    if not args.linux_archive and not args.windows_archive:
        raise SystemExit("provide at least one of --linux-archive or --windows-archive")

    key_path = Path(args.key)
    if not key_path.is_file():
        raise SystemExit(f"signing key not found: {key_path}")
    pub = public_key_raw(key_path)
    if args.expected_key_id and hashlib.sha256(pub).hexdigest() != args.expected_key_id:
        raise SystemExit("signing key does not match the pinned publisher public key")

    artifacts = []
    if args.linux_archive:
        artifacts.append(linux_artifact(Path(args.linux_archive)))
    if args.windows_archive:
        artifacts.append(windows_artifact(Path(args.windows_archive)))

    now = int(time.time())
    payload = json.dumps(
        {
            "manifest_version": 1,
            "publisher_key_id": hashlib.sha256(pub).hexdigest(),
            "version": args.version,
            "sequence": args.sequence,
            "published_at": now - 10,
            "expires_at": now + args.valid_days * 86400,
            "artifacts": artifacts,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        message_path = tmp_dir / "message"
        sig_path = tmp_dir / "signature"
        pub_path = tmp_dir / "public.pem"
        message_path.write_bytes(SIGNING_DOMAIN + payload)
        sig = openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(key_path), "-in", str(message_path))
        if len(sig) != 64:
            raise SystemExit(f"unexpected Ed25519 signature length: {len(sig)}")
        sig_path.write_bytes(sig)
        pub_pem = openssl("pkey", "-in", str(key_path), "-pubout")
        pub_path.write_bytes(pub_pem)
        # Immediately verify the generated signature against the derived public key.
        openssl(
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-inkey",
            str(pub_path),
            "-in",
            str(message_path),
            "-sigfile",
            str(sig_path),
        )

    envelope = {"payload": b64url(payload), "signature": b64url(sig)}
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    print(f"Signed and verified {out} for {args.version} (sequence {args.sequence}, {len(artifacts)} platform(s)).")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("keygen", help="Generate a new Ed25519 signing key pair")
    p_gen.add_argument("--out", required=True, help="Output path for private key PEM (0600)")
    p_gen.set_defaults(func=cmd_keygen)

    p_sign = sub.add_parser("sign", help="Sign official-release.json from release archives")
    p_sign.add_argument("--key", required=True, help="Path to Ed25519 private key PEM")
    p_sign.add_argument("--expected-key-id", help="Required SHA-256 identity of the pinned publisher public key")
    p_sign.add_argument("--version", required=True, help="Stable release version (e.g. v0.3.1)")
    p_sign.add_argument("--sequence", required=True, type=int, help="Monotonically increasing release sequence")
    p_sign.add_argument("--valid-days", type=int, default=30, help="Manifest validity in days (1..=90)")
    p_sign.add_argument("--linux-archive", help="Path to ai-commander-<ver>-linux-x86_64-agent.tar.gz")
    p_sign.add_argument("--windows-archive", help="Path to ai-commander-<ver>-windows-x64-agent.zip")
    p_sign.add_argument("--output", required=True, help="Output path for official-release.json")
    p_sign.set_defaults(func=cmd_sign)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
