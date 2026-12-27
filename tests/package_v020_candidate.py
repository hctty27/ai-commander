#!/usr/bin/env python3
"""Artifact-only v0.2.0 package builder and independent verifier.
No tag, release upload, hosted route, wrapper pin or grant modification.
All document/helper member bytes come from exact Git objects, not CRLF
working-tree conversion. Archives are canonical for the given inputs/run.
"""
import argparse,gzip,hashlib,io,json,os,pathlib,re,stat,subprocess,tarfile,tomllib,zipfile

TAG="v0.2.0"
HELPER_BLOB="0efec4c50f3980af10661b59963bedd1ccc8fbb0"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(*args):return subprocess.check_output(["git",*args])
def source_gate():
    source=os.environ["SOURCE"];tree=os.environ["SOURCE_TREE"];run=os.environ["GITHUB_RUN_ID"]
    assert re.fullmatch("[0-9a-f]{40}",source) and re.fullmatch("[0-9a-f]{40}",tree) and run.isdecimal()
    assert git("rev-parse",source+"^{tree}").decode().strip()==tree
    assert tomllib.loads(git("show",source+":Cargo.toml").decode())["package"]["version"]=="0.2.0"
    assert git("rev-parse",source+":scripts/windows-os-user-boot-task.ps1").decode().strip()==HELPER_BLOB
    return source,tree,run

# Preserve existing seven-member Linux archive contracts. The approved
# Windows wrapper now requires both legacy and exact OS-user task helpers,
# eight regular members and seven binary-format checksum lines.
SPECS={
    f"ai-commander-{TAG}-linux-x86_64-agent.tar.gz":("linux-x86_64-musl","agent","agent",{
        "install-linux.sh":"scripts/install-linux.sh","device-install.md":"docs/device-install.md","LICENSE":"LICENSE"}),
    f"ai-commander-{TAG}-linux-x86_64-server.tar.gz":("linux-x86_64-musl","server","server",{
        "README.md":"README.md","oauth-design.md":"docs/oauth-design.md","LICENSE":"LICENSE"}),
    f"ai-commander-{TAG}-windows-x64-agent.zip":("windows-x64","agent","agent.exe",{
        "windows-boot-task.ps1":"scripts/windows-boot-task.ps1",
        "windows-os-user-boot-task.ps1":"scripts/windows-os-user-boot-task.ps1",
        "windows-device-install.md":"docs/windows-device-install.md","LICENSE":"LICENSE"}),
}
NOTES=(
    "# AI Commander v0.2.0\n"
    "Independent Rust implementation, not the official Desktop Commander hosted product.\n"
    "Actual unattended Windows reboot has NOT been verified; actual Linux reboot and CentOS 7 systemd boot have not been verified.\n"
    "This package does not by itself change the published v0.1.0 release, hosted routes, or existing device grants. "
    "New OS-user mode requires explicit local consent and the owner-selected authenticated client grant; no automatic migration.\n"
).encode()
def source_members(spec,source,tree,run):
    platform,component,_,files=spec
    out={leaf:git("show",source+":"+path) for leaf,path in files.items()}
    out["PREVIEW-NOTES.md"]=NOTES # established installer filename; not a preview version
    out["BUILD-INFO.txt"]=(
        f"version={TAG}\nsource_commit={source}\nsource_tree={tree}\nvalidated_ci_run={run}\n"
        f"platform={platform}\ncomponent={component}\nwindows_unattended_reboot_verified=false\n"
        "linux_actual_reboot_verified=false\n"
    ).encode()
    return out

def select(platform):
    return {name:spec for name,spec in SPECS.items() if (name.endswith(".zip"))==(platform=="windows")}

def pack(platform,bin_dir,out):
    source,tree,run=source_gate()
    out.mkdir(parents=True,exist_ok=True)
    for name,spec in select(platform).items():
        _,_,binary,_=spec
        data=source_members(spec,source,tree,run)
        data[binary]=(bin_dir/binary).read_bytes()
        assert all(0<len(raw)<=512*1024*1024 for raw in data.values())
        separator=" *" if platform=="windows" else "  "
        data["SHA256SUMS"]="".join(f"{sha(data[n])}{separator}{n}\n" for n in sorted(data)).encode()
        target=out/name
        if platform=="windows":
            with zipfile.ZipFile(target,"x",compression=zipfile.ZIP_DEFLATED) as z:
                for n in sorted(data):
                    info=zipfile.ZipInfo(n,date_time=(1980,1,1,0,0,0));info.create_system=3
                    info.external_attr=(stat.S_IFREG|0o644)<<16
                    z.writestr(info,data[n],compress_type=zipfile.ZIP_DEFLATED)
        else:
            with target.open("xb") as raw,gzip.GzipFile(filename="",mode="wb",fileobj=raw,mtime=0) as gz,tarfile.open(fileobj=gz,mode="w",format=tarfile.USTAR_FORMAT) as t:
                for n in sorted(data):
                    m=tarfile.TarInfo(n);m.size=len(data[n]);m.mode=0o755 if n in (binary,"install-linux.sh") else 0o644
                    m.mtime=0;m.uid=0;m.gid=0;m.uname="";m.gname=""
                    t.addfile(m,io.BytesIO(data[n]))
        print(f"PACKED {name} {sha(target.read_bytes())}",flush=True)

def verify(path,spec,source,tree,run):
    _,_,binary,files=spec
    expected=set(files)|{binary,"PREVIEW-NOTES.md","BUILD-INFO.txt","SHA256SUMS"}
    windows=path.name.endswith(".zip")
    if windows:
        with zipfile.ZipFile(path) as z:
            members=z.infolist()
            assert len(members)==len(expected) and {m.filename for m in members}==expected
            assert all(stat.S_ISREG(m.external_attr>>16) and 0<m.file_size<=512*1024*1024 and m.date_time==(1980,1,1,0,0,0) for m in members)
            data={m.filename:z.read(m) for m in members}
    else:
        with tarfile.open(path,"r:gz") as t:
            members=t.getmembers()
            assert len(members)==len(expected) and {m.name for m in members}==expected
            assert all(m.isfile() and 0<m.size<=512*1024*1024 and m.mtime==0 and m.uid==0 and m.gid==0
                       and m.mode==(0o755 if m.name in (binary,"install-linux.sh") else 0o644) for m in members)
            data={m.name:t.extractfile(m).read() for m in members}
    hashes={}
    for line in data["SHA256SUMS"].decode("ascii").splitlines():
        m=re.fullmatch(r"([0-9a-f]{64}) "+(r"\*" if windows else " ")+r"([A-Za-z0-9._-]+)",line)
        assert m and m[2] not in hashes
        hashes[m[2]]=m[1]
    assert set(hashes)==expected-{"SHA256SUMS"}
    assert all(sha(data[n])==h for n,h in hashes.items())
    for leaf,raw in source_members(spec,source,tree,run).items():assert data[leaf]==raw,leaf
    if spec[1]=="agent":assert TAG.encode() in data[binary],"compiled release stamp missing"
    if windows:assert data[binary].startswith(b"MZ")
    else:assert data[binary].startswith(b"\x7fELF")
    result={"name":path.name,"size":path.stat().st_size,"sha256":sha(path.read_bytes()),"members":hashes,"member_sizes":{n:len(b) for n,b in data.items()}}
    return result,data[binary]

def verify_platform(platform,out,extract):
    source,tree,run=source_gate();specs=select(platform)
    assert {p.name for p in out.iterdir()}==set(specs)
    extract.mkdir(parents=True,exist_ok=True)
    for name,spec in specs.items():
        result,binary=verify(out/name,spec,source,tree,run)
        dst=extract/spec[2];assert not dst.exists();dst.write_bytes(binary);dst.chmod(0o755)
        print(f"VERIFIED EXACT {name} {result['sha256']} binary={result['members'][spec[2]]}",flush=True)

def manifest(out):
    source,tree,run=source_gate()
    assert {p.name for p in out.iterdir()}==set(SPECS)
    packages=[verify(out/name,spec,source,tree,run)[0] for name,spec in sorted(SPECS.items())]
    data={"version":TAG,"source_commit":source,"source_tree":tree,"validated_ci_run":int(run),
          "artifact_only":True,"published":False,"windows_unattended_reboot_verified":False,
          "linux_actual_reboot_verified":False,"centos7_systemd_boot_verified":False,
          "build_platforms":["linux-x86_64-musl","windows-x64"],"packages":packages}
    (out/"release-manifest.json").write_bytes((json.dumps(data,indent=2,sort_keys=True)+"\n").encode())
    (out/"SHA256SUMS").write_text("".join(f"{sha(p.read_bytes())}  {p.name}\n" for p in sorted(out.iterdir()) if p.is_file()),encoding="ascii")
    print(json.dumps(data,indent=2,sort_keys=True),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("operation",choices=["pack","verify","manifest"])
    p.add_argument("--platform",choices=["linux","windows"]);p.add_argument("--bin-dir",type=pathlib.Path)
    p.add_argument("--out",type=pathlib.Path,required=True);p.add_argument("--extract",type=pathlib.Path)
    a=p.parse_args()
    if a.operation=="pack":assert a.platform and a.bin_dir;pack(a.platform,a.bin_dir,a.out)
    elif a.operation=="verify":assert a.platform and a.extract;verify_platform(a.platform,a.out,a.extract)
    else:manifest(a.out)
