#!/usr/bin/env python3
"""Stage a disposable legacy-shaped *test* directory from separate workspaces.

No Cargo build, release download, live endpoint, or source mutation is performed.
Current binaries must already have been built independently with --locked.
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM_COMMIT = "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
# Every staged name has exactly one canonical build workspace.
BINARIES = {
    "agent": "agent",
    "agent-tray": "agent",
    "server": "cloud",
    "auth_server": "cloud",
    "examples/performance_driver": "agent",
    "examples/file_view_reference": "agent",
    "examples/process_reference": "agent",
    "examples/search_reference": "agent",
    "examples/legacy_smoke": "cloud",
}
# Device documentation is Agent-owned even if Cloud retains its old released
# snapshot for reference. Any other divergent overlap fails rather than
# silently selecting a different test, release script or fixture.
AGENT_DOCS = {"docs/device-install.md", "docs/windows-device-install.md"}


def git(*args, cwd=ROOT):
    return subprocess.check_output(["git", "-C", str(cwd), *args])


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def regular(source, base):
    assert source.is_absolute() and source.is_relative_to(base)
    # No symbolic/reparse alias or device file is staged as fixture input.
    assert source.resolve(strict=True) == source, f"aliased source: {source}"
    assert stat.S_ISREG(source.stat().st_mode), f"not regular: {source}"


def copy(source, target, base):
    regular(source, base)
    target.parent.mkdir(parents=True, exist_ok=True)
    assert not target.exists()
    shutil.copy2(source, target, follow_symlinks=False)
    assert digest(source) == digest(target)


def blob_id(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def copy_tracked(source, target, checkout, oid, mode):
    # Git for Windows may materialize CRLF for tracked text while the
    # independent peer intentionally uses LF. Copy canonical committed bytes,
    # not the checkout's automatic EOL conversion. Actual tracked edits are
    # separately refused below, and canonical blob identity is verified.
    regular(source, checkout)
    raw = source.read_bytes()
    if blob_id(raw) != oid:
        canonical = git("cat-file", "blob", oid, cwd=checkout)
        assert b"\0" not in raw and b"\0" not in canonical and (
            (b"\r\n" not in canonical and raw == canonical.replace(b"\n", b"\r\n")) or
            (b"\r\n" not in raw and canonical == raw.replace(b"\n", b"\r\n"))
        ), f"unexpected working-tree bytes (not an exact LF/CRLF conversion): {source}"
        raw = canonical
    assert blob_id(raw) == oid, f"canonical Git blob mismatch: {source}"
    target.parent.mkdir(parents=True, exist_ok=True)
    assert not target.exists()
    target.write_bytes(raw)
    if os.name != "nt":
        target.chmod(0o755 if mode == "100755" else 0o644)
    assert target.read_bytes() == raw


def stage(output, profile, triple, requested, upstream):
    root = ROOT.resolve(strict=True)
    assert output.is_absolute() and not output.exists()
    assert not output.is_relative_to(root), "stage outside the source checkout"
    assert output.parent.resolve(strict=True) == output.parent, "canonical stage parent required"
    assert len(set(requested)) == len(requested), "duplicate binary request"
    output.mkdir(mode=0o700)
    # The old fixtures sometimes read the package version, but this is not
    # a buildable combined Cargo workspace. Never run cargo in this stage.
    assert not git("diff", "--name-only", "HEAD", "--", "Cargo.toml").strip()
    copy_tracked(root / "Cargo.toml", output / "Cargo.toml", root,
                 git("rev-parse", "HEAD:Cargo.toml").decode().strip(), "100644")
    peer = None
    peer_commit = None
    if os.environ.get("AIC_CLOUD_FIXTURE_ROOT"):
        peer = Path(os.environ["AIC_CLOUD_FIXTURE_ROOT"]).resolve(strict=True)
        peer_commit = os.environ["AIC_CLOUD_FIXTURE_COMMIT"]
        assert peer != root and re.fullmatch(r"[a-f0-9]{40}", peer_commit)
        assert git("rev-parse", "HEAD", cwd=peer).decode().strip() == peer_commit
        assert not output.is_relative_to(peer)
    assert peer or all(BINARIES[name] != "cloud" for name in requested), "cross-component fixture requires pinned peer"
    # Root layout for both repos. The frozen, already-published pre-flatten
    # Cloud commit remains a supported explicit compatibility fixture.
    old_peer = "453ef13168dfd985a48bbbfa1cc0703972f2c7fe"
    cloud_base = PurePosixPath("cloud") if peer_commit == old_peer else PurePosixPath(".")
    groups = [(root, PurePosixPath("."), ["tests", "docs", "scripts", "assets"])]
    if peer:
        groups.append((peer, cloud_base, ["tests", "docs", "scripts", "assets", "web", "frontend"]))
    # These top-level Agent project docs were never part of the previous
    # mixed runtime fixture. Preserve Cloud's own help and project docs.
    project_docs = {"docs/release.md", "docs/ci-component-scope.md", "docs/v0.3.0.md",
                    "docs/技术评估与版本路线图.md"}
    sources = {}
    for checkout, layout, directories in groups:
        prefixes = [(layout / d).as_posix() for d in directories]
        assert not git("diff", "--name-only", "HEAD", "--", *prefixes, cwd=checkout).strip(), "tracked fixture source changed"
        tracked = git("ls-tree", "-r", "-z", "HEAD", "--", *prefixes, cwd=checkout).decode("utf-8").split("\0")
        for entry in sorted(filter(None, tracked)):
            metadata, name = entry.split("\t", 1)
            mode, kind, oid = metadata.split()
            assert kind == "blob" and mode in ("100644", "100755") and re.fullmatch(r"[a-f0-9]{40}", oid)
            rel = PurePosixPath(name)
            assert not rel.is_absolute() and ".." not in rel.parts
            destination = rel.relative_to(layout).as_posix()
            if destination == "tests/workspace-relocation.json" or (checkout == root and destination in project_docs):
                continue
            original = checkout / rel
            regular(original, checkout)
            if destination in sources:
                prior, prior_checkout, prior_oid, prior_mode = sources[destination]
                if prior_oid != oid or prior_mode != mode:
                    assert destination in AGENT_DOCS, f"divergent duplicate fixture: {destination}"
                    assert prior_checkout == root, f"unexpected docs owner: {destination}"
                continue
            sources[destination] = (original, checkout, oid, mode)
    for name, (original, checkout, oid, mode) in sources.items():
        copy_tracked(original, output / name, checkout, oid, mode)
    target = Path("target") / (triple or "") / profile
    evidence = {}
    suffix = ".exe" if os.name == "nt" else ""
    for name in requested:
        owner = BINARIES[name]
        binary = Path(name + suffix)
        checkout = peer if owner == "cloud" else root
        layout = cloud_base if owner == "cloud" else PurePosixPath(".")
        source = checkout / layout / target / binary
        destination = output / target / binary
        copy(source, destination, checkout)
        evidence[name] = {
            "workspace": owner,
            "source": (Path(layout) / target / binary).as_posix(),
            "sha256": digest(destination),
            "size": destination.stat().st_size,
        }
        assert evidence[name]["size"] > 0
        if os.name != "nt":
            assert destination.stat().st_mode & stat.S_IXUSR, f"non-executable: {name}"
    if upstream:
        frozen = root / "frozen-upstream"
        assert frozen.resolve(strict=True) == frozen
        assert git("rev-parse", "HEAD", cwd=frozen).decode().strip() == UPSTREAM_COMMIT
        assert not git("diff", "--name-only", "HEAD", cwd=frozen).strip()
        (output / "frozen-upstream").symlink_to(frozen, target_is_directory=True)
    record = {
        "source_commit": git("rev-parse", "HEAD").decode().strip(),
        "cloud_fixture_commit": peer_commit,
        "target": target.as_posix(),
        "fixture_files": len(sources),
        "binaries": evidence,
        "frozen_upstream": UPSTREAM_COMMIT if upstream else None,
    }
    (output / "mixed-fixture-evidence.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record, sort_keys=True), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", choices=("debug", "release"), default="debug")
    parser.add_argument("--triple", choices=("x86_64-unknown-linux-musl",))
    parser.add_argument("--bin", action="append", choices=BINARIES, default=[])
    parser.add_argument("--frozen-upstream", action="store_true")
    args = parser.parse_args()
    stage(args.output.absolute(), args.profile, args.triple, args.bin, args.frozen_upstream)
