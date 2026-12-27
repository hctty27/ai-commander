#!/usr/bin/env python3
"""Windows-only v0.2.1 release candidate packaging and verification.
No tag, public release or hosted URL is changed; no Linux asset is rebuilt.
"""
import argparse, hashlib, json, os, pathlib, re, stat, struct, subprocess, tomllib, zipfile

TAG = "v0.2.1"
NAME = f"ai-commander-{TAG}-windows-x64-agent.zip"
OLD_NAME = "ai-commander-v0.2.0-windows-x64-agent.zip"
OLD_ARCHIVE_SHA = "0e5696950d63a7b61e87ff33d0fadd7ca5353c2f93231dde89dd8f240aa84842"
OLD_AGENT_SHA = "0660218a32f72a7db08bac8310797d0cf19bb41c3b734fa6ee3d993c6389d01d"
OLD_SOURCE = "179445ec4c9b3bb958b9bde9dd00a4b1e4a14705"
OLD_TREE = "f8206f2ad20b52ba312d7466cee8cd2fe6a17a2c"
OLD_RUN = "52091419614"
FILES = {
    "windows-boot-task.ps1":"scripts/windows-boot-task.ps1",
    "windows-os-user-boot-task.ps1":"scripts/windows-os-user-boot-task.ps1",
    "windows-device-install.md":"docs/windows-device-install.md",
    "LICENSE":"LICENSE",
}
BINS = {"agent.exe":3, "agent-tray.exe":2}
NOTES = (
    "# AI Commander v0.2.1\n"
    "Windows x64 device-only startup and visible tray lifecycle update; Linux v0.2.0 remains unchanged.\n"
    "Actual unattended Windows reboot is not verified. Hosted task demand-start and synthetic GUI lifecycle tests do not prove actual Explorer sign-in or reboot on a user device.\n"
    "Existing OS-user local consent and trusted selected-client grant are retained; no automatic grant expansion.\n"
    "Independent Rust implementation, not the official Desktop Commander hosted product.\n"
).encode()

def sha(raw): return hashlib.sha256(raw).hexdigest()
def git(*args): return subprocess.check_output(["git", *args])
def source_gate():
    source, tree = [os.environ[k] for k in ("SOURCE","SOURCE_TREE")]
    run=os.environ.get("AIC_PACKAGE_BUILD_RUN",os.environ["GITHUB_RUN_ID"])
    assert re.fullmatch("[0-9a-f]{40}",source) and re.fullmatch("[0-9a-f]{40}",tree) and run.isdecimal()
    assert git("rev-parse",source+"^{tree}").decode().strip()==tree
    cargo=tomllib.loads(git("show",source+":Cargo.toml").decode())
    assert cargo["package"]["version"]=="0.2.1"
    assert any(b["name"]=="agent-tray" for b in cargo["bin"])
    return source, tree, run

def pe(raw, subsystem):
    assert len(raw)>=0x100 and raw[:2]==b"MZ"
    offset=struct.unpack_from("<I",raw,0x3c)[0]
    assert 0x40<=offset<=len(raw)-24-70 and raw[offset:offset+4]==b"PE\0\0"
    machine, sections, _, _, _, optional_size, characteristics = struct.unpack_from("<HHIIIHH", raw, offset+4)
    assert machine==0x8664 and sections>0 and characteristics & 0x0002 and not characteristics & 0x2000
    assert optional_size>=70 and offset+24+optional_size<=len(raw)
    opt=offset+24
    assert struct.unpack_from("<H",raw,opt)[0]==0x20b
    assert struct.unpack_from("<H",raw,opt+68)[0]==subsystem

def source_members(source,tree,run):
    data={leaf:git("show",source+":"+path) for leaf,path in FILES.items()}
    data["PREVIEW-NOTES.md"]=NOTES # historical archive entry filename, not a preview version
    data["BUILD-INFO.txt"]=(
      f"version={TAG}\nsource_commit={source}\nsource_tree={tree}\nvalidated_ci_run={run}\n"
      "platform=windows-x64\ncomponent=agent\nwindows_unattended_reboot_verified=false\n"
      "linux_actual_reboot_verified=false\n"
    ).encode()
    return data

def checksums(data):
    return "".join(f"{sha(data[n])} *{n}\n" for n in sorted(data)).encode("ascii")
def pack(bin_dir,out):
    source,tree,run=source_gate(); data=source_members(source,tree,run)
    for name,subsystem in BINS.items():
        data[name]=(bin_dir/name).read_bytes();pe(data[name],subsystem)
    assert TAG.encode() in data["agent.exe"], "compiled release stamp absent"
    assert all(0<len(raw)<=512*1024*1024 for raw in data.values())
    data["SHA256SUMS"]=checksums(data)
    out.mkdir(exist_ok=True,parents=True)
    with zipfile.ZipFile(out/NAME,"x",compression=zipfile.ZIP_DEFLATED) as z:
        for n in sorted(data):
            info=zipfile.ZipInfo(n,date_time=(1980,1,1,0,0,0));info.create_system=3
            info.external_attr=(stat.S_IFREG|0o644)<<16
            z.writestr(info,data[n],compress_type=zipfile.ZIP_DEFLATED)
    print("PACKED",NAME,sha((out/NAME).read_bytes()),flush=True)

def read_archive(path,expected):
    with zipfile.ZipFile(path) as z:
        entries=z.infolist()
        assert len(entries)==len(expected) and set(z.namelist())==expected
        assert all(stat.S_ISREG(i.external_attr>>16) and i.date_time==(1980,1,1,0,0,0) and 0<i.file_size<=512*1024*1024 for i in entries)
        data={i.filename:z.read(i) for i in entries}
    sums=data.pop("SHA256SUMS")
    assert sums==checksums(data)
    return data,sums

def verify(path,extract=None):
    source,tree,run=source_gate()
    expected=source_members(source,tree,run)
    data,sums=read_archive(path,set(expected)|set(BINS)|{"SHA256SUMS"})
    for leaf,raw in expected.items():assert data[leaf]==raw,leaf
    for leaf,subsystem in BINS.items(): pe(data[leaf],subsystem)
    assert TAG.encode() in data["agent.exe"]
    result={"name":NAME,"size":path.stat().st_size,"sha256":sha(path.read_bytes()),
            "members":{n:sha(b) for n,b in data.items()},
            "member_sizes":{**{n:len(b) for n,b in data.items()},"SHA256SUMS":len(sums)}}
    if extract:
        extract.mkdir(parents=True,exist_ok=False)
        for leaf,raw in data.items(): (extract/leaf).write_bytes(raw)
        (extract/"SHA256SUMS").write_bytes(sums)
    print(json.dumps(result,sort_keys=True),flush=True)
    return result

def verify_old(path,extract):
    assert path.name==OLD_NAME and path.stat().st_size==4432722 and sha(path.read_bytes())==OLD_ARCHIVE_SHA
    data,_=read_archive(path,set(FILES)|{"agent.exe","PREVIEW-NOTES.md","BUILD-INFO.txt","SHA256SUMS"})
    assert len(data["agent.exe"])==10805760 and sha(data["agent.exe"])==OLD_AGENT_SHA
    pe(data["agent.exe"],3)
    fields=dict(x.split("=",1) for x in data["BUILD-INFO.txt"].decode().splitlines())
    assert fields["version"]=="v0.2.0" and fields["source_commit"]==OLD_SOURCE and fields["source_tree"]==OLD_TREE and fields["validated_ci_run"]==OLD_RUN
    extract.mkdir(parents=True,exist_ok=False)
    (extract/"agent.exe").write_bytes(data["agent.exe"])
    print("VERIFIED OLD PUBLIC",OLD_ARCHIVE_SHA,OLD_AGENT_SHA,flush=True)

def manifest(out):
    source,tree,run=source_gate()
    assert {p.name for p in out.iterdir()}=={NAME}
    data={"version":TAG,"source_commit":source,"source_tree":tree,"validated_ci_run":int(run),
          "artifact_only":True,"published":False,"windows_unattended_reboot_verified":False,
          "windows_actual_explorer_signin_verified":False,"build_platforms":["windows-x64"],
          "packages":[verify(out/NAME)],"linux_release_unchanged":"v0.2.0"}
    if os.environ["GITHUB_RUN_ID"]!=run:
        data["additional_validation_ci_run"]=int(os.environ["GITHUB_RUN_ID"])
    (out/"release-manifest.json").write_bytes((json.dumps(data,indent=2,sort_keys=True)+"\n").encode())
    (out/"SHA256SUMS").write_bytes("".join(f"{sha(p.read_bytes())}  {p.name}\n" for p in sorted(out.iterdir()) if p.is_file()).encode("ascii"))
    print(json.dumps(data,indent=2,sort_keys=True),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("operation",choices=["pack","verify","verify-old","manifest"])
    p.add_argument("--out",required=True,type=pathlib.Path)
    p.add_argument("--bin-dir",type=pathlib.Path)
    p.add_argument("--extract",type=pathlib.Path)
    a=p.parse_args()
    if a.operation=="pack":assert a.bin_dir;pack(a.bin_dir,a.out)
    elif a.operation=="verify":verify(a.out/NAME,a.extract)
    elif a.operation=="verify-old":assert a.extract;verify_old(a.out/OLD_NAME,a.extract)
    else:manifest(a.out)
