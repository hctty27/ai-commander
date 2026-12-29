#!/usr/bin/env python3
"""Build and independently verify the immutable Cloud server release artifact.

The caller supplies the exact exported cloud/ tree, built static musl server
binary, and source provenance from the release workflow.
"""
import argparse, gzip, hashlib, io, json, os, pathlib, re, struct, tarfile, tomllib

TAG = ""
VERSION = ""
COMPONENT_RELEASE = False
PLATFORM = "linux-x86_64-musl"
FILES = {
    "README.md": "README.md",
    "oauth-design.md": "docs/oauth-design.md",
    "database.md": "docs/database.md",
    "component-releases.md": "docs/component-releases.md",
    "LICENSE": "LICENSE",
}
def configure(tag):
    global TAG, VERSION, ARCHIVE, NOTES
    assert re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", tag) and tag != "v0.0.0"
    TAG, VERSION = tag, tag[1:]
    ARCHIVE = f"ai-commander-{TAG}-linux-x86_64-server.tar.gz"
    NOTES = (
        f"# AI Commander {TAG} Cloud Server\n"
        "Independent Rust Cloud relay and OAuth/OIDC server.\n"
        "Supports multi-account email/Google sign-in, isolated per-account device management, "
        "customizable 1-90 day OAuth client authorization, account-wide device pairing decoupled "
        "from OAuth clients, localized Linux/Windows installer routes, and owner-controlled signed web updates.\n"
        "SQLite (default) and PostgreSQL are alternative native Cloud database backends. See database.md for configuration and verified offline migration.\n"
        "Previous immutable v0.2.3 and earlier installer routes are preserved unchanged.\n"
    ).encode("utf-8")



def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def provenance(root):
    source = os.environ["SOURCE"]
    tree = os.environ["SOURCE_TREE"]
    run = os.environ.get("AIC_PACKAGE_BUILD_RUN") or os.environ["GITHUB_RUN_ID"]
    assert re.fullmatch("[0-9a-f]{40}", source) and re.fullmatch("[0-9a-f]{40}", tree) and run.isdecimal()
    manifest = tomllib.loads((root / "Cargo.toml").read_text())
    assert manifest["package"]["name"] == "ai-commander-cloud"
    cloud_version = manifest["package"]["version"]
    if COMPONENT_RELEASE:
        assert (root / "release.version").read_text() == TAG + "\n"
    else:
        assert cloud_version == VERSION
    lock = tomllib.loads((root / "Cargo.lock").read_text())
    packages = lock["package"]
    local = {p["name"]: p["version"] for p in packages if "source" not in p}
    assert set(local) == {"ai-commander-cloud", "ai-commander-protocol"}
    assert local["ai-commander-cloud"] == cloud_version
    if not COMPONENT_RELEASE:
        assert local["ai-commander-protocol"] == VERSION
    return source, tree, run


def verify_elf(data):
    assert len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01"
    assert struct.unpack_from("<H", data, 18) == (0x3E,)


def source_members(root, source, tree, run):
    out = {}
    for leaf, rel in FILES.items():
        p = root / rel
        assert p.is_file() and not p.is_symlink(), rel
        out[leaf] = p.read_bytes()
    out["PREVIEW-NOTES.md"] = NOTES
    out["BUILD-INFO.txt"] = (
        f"version={TAG}\nsource_commit={source}\nsource_tree={tree}\nvalidated_ci_run={run}\n"
        f"platform={PLATFORM}\ncomponent=cloud-server\n"
    ).encode("utf-8")
    return out


def checksums(data):
    return "".join(f"{sha(data[n])}  {n}\n" for n in sorted(data)).encode("ascii")


def pack(root, bin_dir, out):
    source, tree, run = provenance(root)
    out.mkdir(parents=True, exist_ok=True)
    data = source_members(root, source, tree, run)
    server = bin_dir / "server"
    assert server.is_file() and not server.is_symlink()
    data["server"] = server.read_bytes()
    verify_elf(data["server"])
    if COMPONENT_RELEASE:
        assert TAG.encode() in data["server"]
    assert all(0 < len(b) <= 512 * 1024 * 1024 for b in data.values())
    data["SHA256SUMS"] = checksums(data)
    dst = out / ARCHIVE
    with (
        dst.open("xb") as raw,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as t,
    ):
        for n in sorted(data):
            i = tarfile.TarInfo(n)
            i.size = len(data[n])
            i.mode = 0o755 if n == "server" else 0o644
            i.mtime = 0
            i.uid = i.gid = 0
            i.uname = i.gname = ""
            t.addfile(i, io.BytesIO(data[n]))
    print("PACKED", dst.name, dst.stat().st_size, sha(dst.read_bytes()), flush=True)


def verify(root, out, record=None):
    source, tree, run = provenance(root)
    archive = out / ARCHIVE
    expected = source_members(root, source, tree, run)
    names = set(expected) | {"server", "SHA256SUMS"}
    assert archive.is_file() and not archive.is_symlink() and 0 < archive.stat().st_size <= 512 * 1024 * 1024
    with tarfile.open(archive, "r:gz") as t:
        entries = t.getmembers()
        assert len(entries) == len(names) and {x.name for x in entries} == names
        assert all(
            x.isfile()
            and 0 < x.size <= 512 * 1024 * 1024
            and x.mtime == 0
            and x.uid == x.gid == 0
            and x.mode == (0o755 if x.name == "server" else 0o644)
            for x in entries
        )
        data = {x.name: t.extractfile(x).read() for x in entries}
    sums = data.pop("SHA256SUMS")
    assert sums == checksums(data)
    for leaf, raw in expected.items():
        assert data[leaf] == raw, leaf
    verify_elf(data["server"])
    if COMPONENT_RELEASE:
        assert TAG.encode() in data["server"]
    result = {
        "name": archive.name,
        "size": archive.stat().st_size,
        "sha256": sha(archive.read_bytes()),
        "members": {n: sha(b) for n, b in data.items()},
        "member_sizes": {**{n: len(b) for n, b in data.items()}, "SHA256SUMS": len(sums)},
        "version": TAG,
        "source_commit": source,
        "source_tree": tree,
        "validated_ci_run": int(run),
        "platform": PLATFORM,
        "component": "cloud-server",
    }
    raw = json.dumps(result, sort_keys=True)
    print(raw, flush=True)
    if record is not None:
        with record.open("x", encoding="utf-8", newline="\n") as f:
            f.write(raw + "\n")
    return result


def main():
    global COMPONENT_RELEASE
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["pack", "verify"])
    parser.add_argument("--component-release", action="store_true")
    parser.add_argument("--version", help="Stable tag, defaults to the exported Cargo package version")
    parser.add_argument("--root", type=pathlib.Path, required=True)
    parser.add_argument("--bin-dir", type=pathlib.Path)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--record", type=pathlib.Path)
    args = parser.parse_args()
    COMPONENT_RELEASE = args.component_release
    configure(args.version or "v" + tomllib.loads((args.root / "Cargo.toml").read_text())["package"]["version"])
    if args.operation == "pack":
        assert args.bin_dir is not None and args.record is None
        pack(args.root.resolve(strict=True), args.bin_dir, args.out)
    else:
        verify(args.root.resolve(strict=True), args.out, args.record)


if __name__ == "__main__":
    main()
