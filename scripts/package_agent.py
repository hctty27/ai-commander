#!/usr/bin/env python3
"""Build and independently verify immutable Agent-only release artifacts.

The caller supplies the exact exported repository tree and source provenance
from the release workflow; this script never reads Cloud source, creates a
tag, publishes a release, or downloads a package.
"""
import argparse, gzip, hashlib, io, json, os, pathlib, re, stat, struct, tarfile, tomllib, zipfile

TAG = ""
VERSION = ""
COMPONENT_RELEASE = False
def configure(tag):
    global TAG, VERSION, SPECS, NOTES
    assert re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", tag) and tag != "v0.0.0"
    TAG, VERSION = tag, tag[1:]
    SPECS = {
        "linux": (
            f"ai-commander-{TAG}-linux-x86_64-agent.tar.gz", "linux-x86_64-musl",
            {"agent": None},
            {"install-linux.sh": "scripts/install-linux.sh", "device-install.md": "docs/device-install.md", "LICENSE": "LICENSE"},
        ),
        "windows": (
            f"ai-commander-{TAG}-windows-x64-agent.zip", "windows-x64",
            {"agent.exe": 3, "agent-tray.exe": 2},
            {"windows-boot-task.ps1": "scripts/windows-boot-task.ps1", "windows-os-user-boot-task.ps1": "scripts/windows-os-user-boot-task.ps1",
             "windows-device-install.md": "docs/windows-device-install.md", "LICENSE": "LICENSE"},
        ),
    }
    NOTES = (
        f"# AI Commander {TAG}\n"
        "Independent Rust Agent; not the official Desktop Commander hosted service.\n"
        "Standalone local MCP stdio uses the current locally authorized OS account and the currently supported 24-tool native kernel, with no Cloud login or pairing. Remote mode remains separate.\n"
        "Linux installed update command verifies a selected immutable installer and asks for explicit local confirmation; one-click install preserves the supported exact prior pairing/access scope.\n"
        "Actual ordinary and root consent remain distinct. Root is actual machine authority, not a sandbox. Hosted isolated tests do not certify actual unattended Windows reboot or Linux full-system reboot.\n"
    ).encode("utf-8")

FORBIDDEN = {"rusqlite", "libsqlite3-sys", "axum", "axum-server", "rmcp", "oxide-auth", "oxide-auth-axum", "openidconnect"}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def provenance(root, platform):
    source = os.environ["SOURCE"]
    tree = os.environ["SOURCE_TREE"]
    run = os.environ.get("AIC_PACKAGE_BUILD_RUN") or os.environ["GITHUB_RUN_ID"]
    assert re.fullmatch("[0-9a-f]{40}", source) and re.fullmatch("[0-9a-f]{40}", tree) and run.isdecimal()
    manifest = tomllib.loads((root / "Cargo.toml").read_text())
    protocol = tomllib.loads((root / "protocol/Cargo.toml").read_text())
    agent_version = manifest["package"]["version"]
    protocol_version = protocol["package"]["version"]
    assert manifest["package"]["name"] == "ai-commander"
    assert protocol["package"]["name"] == "ai-commander-protocol"
    if COMPONENT_RELEASE:
        assert (root / f"releases/{platform}.version").read_text() == TAG + "\n"
    else:
        assert agent_version == protocol_version == VERSION
    lock = tomllib.loads((root / "Cargo.lock").read_text())
    packages = lock["package"]
    assert {(p["name"],p["version"]) for p in packages if "source" not in p} == {("ai-commander",agent_version),("ai-commander-protocol",protocol_version)}
    assert not FORBIDDEN & {p["name"] for p in packages}
    assert not (root / "src/relay.rs").exists() and not (root / "src/db.rs").exists() and not (root / "src/bin/server.rs").exists()
    return source, tree, run

def native_binary(data, subsystem):
    if subsystem is None:
        assert len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01"
        assert struct.unpack_from("<H",data,18)==(0x3e,)
    else:
        assert data[:2] == b"MZ" and len(data)>=256
        off=struct.unpack_from("<I",data,0x3c)[0]
        assert 0x40<=off<=len(data)-94 and data[off:off+4]==b"PE\0\0"
        assert struct.unpack_from("<H",data,off+4)==(0x8664,) and struct.unpack_from("<H",data,off+24)==(0x20b,)
        assert struct.unpack_from("<H",data,off+24+68)==(subsystem,)

def source_members(root,spec,source,tree,run):
    _,platform,_,files=spec
    out={}
    for leaf,path in files.items():
        p=root/path
        assert p.is_file() and not p.is_symlink()
        out[leaf]=p.read_bytes()
    out["PREVIEW-NOTES.md"]=NOTES
    out["BUILD-INFO.txt"]=(f"version={TAG}\nsource_commit={source}\nsource_tree={tree}\nvalidated_ci_run={run}\n"
        f"platform={platform}\ncomponent=agent\nwindows_unattended_reboot_verified=false\nlinux_actual_reboot_verified=false\n").encode()
    return out

def checksums(data,platform):
    sep=" *" if platform=="windows" else "  "
    return "".join(f"{sha(data[n])}{sep}{n}\n" for n in sorted(data)).encode("ascii")

def pack(platform,root,bin_dir,out):
    spec=SPECS[platform];source,tree,run=provenance(root,platform);out.mkdir(parents=True,exist_ok=True)
    data=source_members(root,spec,source,tree,run)
    for binary,subsystem in spec[2].items():
        p=bin_dir/binary;assert p.is_file() and not p.is_symlink()
        data[binary]=p.read_bytes();native_binary(data[binary],subsystem)
    assert TAG.encode() in data["agent.exe" if platform=="windows" else "agent"]
    assert all(0<len(b)<=512*1024*1024 for b in data.values())
    data["SHA256SUMS"]=checksums(data,platform)
    dst=out/spec[0]
    if platform=="windows":
        with zipfile.ZipFile(dst,"x",compression=zipfile.ZIP_DEFLATED) as z:
            for n in sorted(data):
                i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=(stat.S_IFREG|0o644)<<16
                z.writestr(i,data[n],compress_type=zipfile.ZIP_DEFLATED)
    else:
        with dst.open("xb") as raw,gzip.GzipFile(filename="",mode="wb",fileobj=raw,mtime=0) as gz,tarfile.open(fileobj=gz,mode="w",format=tarfile.USTAR_FORMAT) as t:
            for n in sorted(data):
                i=tarfile.TarInfo(n);i.size=len(data[n]);i.mode=0o755 if n in ("agent","install-linux.sh") else 0o644
                i.mtime=0;i.uid=i.gid=0;i.uname=i.gname=""
                t.addfile(i,io.BytesIO(data[n]))
    print("PACKED",dst.name,dst.stat().st_size,sha(dst.read_bytes()),flush=True)

def verify(platform,root,out,extract=None,record=None):
    spec=SPECS[platform];source,tree,run=provenance(root,platform);archive=out/spec[0]
    expected=source_members(root,spec,source,tree,run)
    names=set(expected)|set(spec[2])|{"SHA256SUMS"}
    assert archive.is_file() and not archive.is_symlink() and 0<archive.stat().st_size<=512*1024*1024
    if platform=="windows":
        with zipfile.ZipFile(archive) as z:
            entries=z.infolist();assert len(entries)==len(names) and {x.filename for x in entries}==names
            assert all(stat.S_ISREG(x.external_attr>>16) and x.date_time==(1980,1,1,0,0,0) and 0<x.file_size<=512*1024*1024 for x in entries)
            data={x.filename:z.read(x) for x in entries}
    else:
        with tarfile.open(archive,"r:gz") as t:
            entries=t.getmembers();assert len(entries)==len(names) and {x.name for x in entries}==names
            assert all(x.isfile() and 0<x.size<=512*1024*1024 and x.mtime==0 and x.uid==x.gid==0 and x.mode==(0o755 if x.name in ("agent","install-linux.sh") else 0o644) for x in entries)
            data={x.name:t.extractfile(x).read() for x in entries}
    sums=data.pop("SHA256SUMS");assert sums==checksums(data,platform)
    for leaf,raw in expected.items():assert data[leaf]==raw,leaf
    for leaf,subsystem in spec[2].items():native_binary(data[leaf],subsystem)
    assert TAG.encode() in data["agent.exe" if platform=="windows" else "agent"]
    if extract is not None:
        extract.mkdir(exist_ok=True,parents=True)
        for leaf in spec[2]:
            dst=extract/leaf;assert not dst.exists() and not dst.is_symlink()
            dst.write_bytes(data[leaf]);dst.chmod(0o755)
    result={"name":archive.name,"size":archive.stat().st_size,"sha256":sha(archive.read_bytes()),
        "members":{n:sha(b) for n,b in data.items()},"member_sizes":{**{n:len(b) for n,b in data.items()},"SHA256SUMS":len(sums)},
        "version":TAG,"source_commit":source,"source_tree":tree,"validated_ci_run":int(run),"platform":spec[1],"artifact_only":True,"published":False}
    raw=json.dumps(result,sort_keys=True)
    print(raw,flush=True)
    if record is not None:
        with record.open("x",encoding="utf-8",newline="\n") as f:f.write(raw+"\n")
    return result

def main():
    global COMPONENT_RELEASE
    parser=argparse.ArgumentParser()
    parser.add_argument("operation",choices=["pack","verify"])
    parser.add_argument("--platform",choices=["linux","windows"],required=True)
    parser.add_argument("--component-release", action="store_true")
    parser.add_argument("--version", help="Stable tag, defaults to the exported Cargo package version")
    parser.add_argument("--root",type=pathlib.Path,required=True)
    parser.add_argument("--bin-dir",type=pathlib.Path)
    parser.add_argument("--out",type=pathlib.Path,required=True)
    parser.add_argument("--extract",type=pathlib.Path)
    parser.add_argument("--record",type=pathlib.Path)
    args=parser.parse_args()
    COMPONENT_RELEASE = args.component_release
    configure(args.version or "v" + tomllib.loads((args.root / "Cargo.toml").read_text())["package"]["version"])
    if args.operation=="pack":
        assert args.bin_dir is not None and args.extract is None and args.record is None
        pack(args.platform,args.root.resolve(strict=True),args.bin_dir,args.out)
    else:verify(args.platform,args.root.resolve(strict=True),args.out,args.extract,args.record)

if __name__=="__main__":main()
