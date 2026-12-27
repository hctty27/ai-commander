#!/usr/bin/env python3
"""Stage a disposable legacy-shaped *test* directory from separate workspaces.

No Cargo build, release download, live endpoint, or source mutation is performed.
Current binaries must already have been built independently with --locked.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess

ROOT = Path(__file__).resolve().parents[2]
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


def stage(output, profile, triple, requested, upstream):
    root = ROOT.resolve(strict=True)
    assert output.is_absolute() and not output.exists()
    assert not output.is_relative_to(root), "stage outside the source checkout"
    assert output.parent.resolve(strict=True) == output.parent, "canonical stage parent required"
    assert len(set(requested)) == len(requested), "duplicate binary request"
    output.mkdir(mode=0o700)
    # The old fixtures sometimes read the package version, but this is not
    # a buildable combined Cargo workspace. Never run cargo in this stage.
    copy(root / "agent/Cargo.toml", output / "Cargo.toml", root)
    prefixes = [
        "agent/tests", "agent/docs", "agent/scripts", "agent/assets",
        "cloud/tests", "cloud/docs", "cloud/scripts", "cloud/assets",
        "cloud/web", "cloud/frontend",
    ]
    assert not git("diff", "--name-only", "HEAD", "--", *prefixes).strip(), "tracked fixture source changed"
    tracked = git("ls-files", "-z", "--", *prefixes).decode("utf-8").split("\0")
    sources = {}
    for name in sorted(filter(None, tracked)):
        rel = PurePosixPath(name)
        assert not rel.is_absolute() and ".." not in rel.parts
        owner, *rest = rel.parts
        destination = PurePosixPath(*rest).as_posix()
        if destination == "tests/workspace-relocation.json":
            continue
        original = root / rel
        regular(original, root)
        if destination in sources:
            prior = sources[destination]
            if digest(prior) != digest(original):
                assert destination in AGENT_DOCS, f"divergent duplicate fixture: {destination}"
                assert prior.is_relative_to(root / "agent"), f"unexpected docs owner: {destination}"
            continue
        sources[destination] = original
    for name, original in sources.items():
        copy(original, output / name, root)
    target = Path("target") / (triple or "") / profile
    evidence = {}
    suffix = ".exe" if os.name == "nt" else ""
    for name in requested:
        owner = BINARIES[name]
        binary = Path(name + suffix)
        source = root / owner / target / binary
        destination = output / target / binary
        copy(source, destination, root)
        evidence[name] = {
            "workspace": owner,
            "source": (Path(owner) / target / binary).as_posix(),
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
