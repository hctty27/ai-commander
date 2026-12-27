#!/usr/bin/env python3
"""Artifact-only v0.2.2 Linux/Windows build packaging, independent verification."""
import argparse,gzip,hashlib,io,json,os,pathlib,re,stat,struct,subprocess,tarfile,tomllib,zipfile

TAG="v0.2.2"
ICO_SHA="bcee3f57103121405089966a244429b954893e7fff60141b6f429e1c3a9f827b"
SPECS={
 f"ai-commander-{TAG}-linux-x86_64-agent.tar.gz":("linux-x86_64-musl","agent",{"agent":None},{"install-linux.sh":"scripts/install-linux.sh","device-install.md":"docs/device-install.md","LICENSE":"LICENSE"}),
 f"ai-commander-{TAG}-linux-x86_64-server.tar.gz":("linux-x86_64-musl","server",{"server":None},{"README.md":"README.md","oauth-design.md":"docs/oauth-design.md","LICENSE":"LICENSE"}),
 f"ai-commander-{TAG}-windows-x64-agent.zip":("windows-x64","agent",{"agent.exe":3,"agent-tray.exe":2},{"windows-boot-task.ps1":"scripts/windows-boot-task.ps1","windows-os-user-boot-task.ps1":"scripts/windows-os-user-boot-task.ps1","windows-device-install.md":"docs/windows-device-install.md","LICENSE":"LICENSE"}),
}
NOTES=(
 "# AI Commander v0.2.2\n"
 "Independent Rust implementation; not the official Desktop Commander hosted service.\n"
 "Linux explicit ordinary-account/root profile and Windows unified native icon and local tray/startup update.\n"
 "Existing ordinary grants are not silently widened; Linux-root requires local consent and exact authenticated owner approval. Root is actual OS authority, not a sandbox. Existing root-disabled document worker is not enabled.\n"
 "Actual unattended Windows reboot, this version's actual Explorer sign-in, and this version's actual Linux reboot are not certified by isolated package tests.\n"
).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(*args):return subprocess.check_output(["git",*args])
def source_gate():
 source=os.environ["SOURCE"];tree=os.environ["SOURCE_TREE"];run=os.environ.get("AIC_PACKAGE_BUILD_RUN",os.environ["GITHUB_RUN_ID"])
 assert re.fullmatch("[0-9a-f]{40}",source) and re.fullmatch("[0-9a-f]{40}",tree) and run.isdecimal()
 assert git("rev-parse",source+"^{tree}").decode().strip()==tree
 assert tomllib.loads(git("show",source+":Cargo.toml").decode())["package"]["version"]=="0.2.2"
 assert sha(git("show",source+":assets/ai-commander.ico"))==ICO_SHA
 return source,tree,run
def pe(data,subsystem):
 assert data[:2]==b"MZ" and len(data)>=256
 off=struct.unpack_from("<I",data,0x3c)[0]
 assert 0x40<=off<=len(data)-94 and data[off:off+4]==b"PE\0\0"
 assert struct.unpack_from("<H",data,off+4)==(0x8664,) and struct.unpack_from("<H",data,off+24)==(0x20b,)
 assert struct.unpack_from("<H",data,off+24+68)==(subsystem,)
def source_members(spec,source,tree,run):
 platform,component,_,files=spec
 out={leaf:git("show",source+":"+path) for leaf,path in files.items()}
 out["PREVIEW-NOTES.md"]=NOTES
 out["BUILD-INFO.txt"]=(f"version={TAG}\nsource_commit={source}\nsource_tree={tree}\nvalidated_ci_run={run}\n"
  f"platform={platform}\ncomponent={component}\nwindows_unattended_reboot_verified=false\nlinux_actual_reboot_verified=false\n").encode()
 return out
def select(platform):return {n:s for n,s in SPECS.items() if n.endswith(".zip")== (platform=="windows")}
def checksums(data,windows):
 sep=" *" if windows else "  "
 return "".join(f"{sha(data[n])}{sep}{n}\n" for n in sorted(data)).encode("ascii")
def pack(platform,bin_dir,out):
 source,tree,run=source_gate();out.mkdir(parents=True,exist_ok=True)
 for name,spec in select(platform).items():
  data=source_members(spec,source,tree,run)
  for binary,subsystem in spec[2].items():
   data[binary]=(bin_dir/binary).read_bytes()
   if subsystem:pe(data[binary],subsystem)
   else:assert data[binary].startswith(b"\x7fELF")
  if spec[1]=="agent":assert TAG.encode() in data["agent.exe" if platform=="windows" else "agent"]
  assert all(0<len(b)<=512*1024*1024 for b in data.values())
  data["SHA256SUMS"]=checksums(data,platform=="windows")
  target=out/name
  if platform=="windows":
   with zipfile.ZipFile(target,"x",compression=zipfile.ZIP_DEFLATED) as z:
    for n in sorted(data):
     i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=(stat.S_IFREG|0o644)<<16
     z.writestr(i,data[n],compress_type=zipfile.ZIP_DEFLATED)
  else:
   with target.open("xb") as raw,gzip.GzipFile(filename="",mode="wb",fileobj=raw,mtime=0) as gz,tarfile.open(fileobj=gz,mode="w",format=tarfile.USTAR_FORMAT) as t:
    for n in sorted(data):
     i=tarfile.TarInfo(n);i.size=len(data[n]);i.mode=0o755 if n in ("agent","server","install-linux.sh") else 0o644
     i.mtime=0;i.uid=i.gid=0;i.uname=i.gname=""
     t.addfile(i,io.BytesIO(data[n]))
  print("PACKED",name,sha(target.read_bytes()),flush=True)
def read_archive(path,expected):
 windows=path.name.endswith(".zip")
 if windows:
  with zipfile.ZipFile(path) as z:
   m=z.infolist();assert len(m)==len(expected) and set(z.namelist())==expected
   assert all(stat.S_ISREG(x.external_attr>>16) and x.date_time==(1980,1,1,0,0,0) and 0<x.file_size<=512*1024*1024 for x in m)
   data={x.filename:z.read(x) for x in m}
 else:
  with tarfile.open(path,"r:gz") as t:
   m=t.getmembers();assert len(m)==len(expected) and {x.name for x in m}==expected
   assert all(x.isfile() and 0<x.size<=512*1024*1024 and x.mtime==0 and x.uid==x.gid==0 and x.mode==(0o755 if x.name in ("agent","server","install-linux.sh") else 0o644) for x in m)
   data={x.name:t.extractfile(x).read() for x in m}
 sums=data.pop("SHA256SUMS");assert sums==checksums(data,windows)
 return data,sums
def verify(path,spec,source,tree,run,extract=None):
 expected=source_members(spec,source,tree,run);windows=path.name.endswith(".zip")
 data,sums=read_archive(path,set(expected)|set(spec[2])|{"SHA256SUMS"})
 for leaf,raw in expected.items():assert data[leaf]==raw,leaf
 for leaf,subsystem in spec[2].items():
  if subsystem:pe(data[leaf],subsystem)
  else:assert data[leaf].startswith(b"\x7fELF")
 if spec[1]=="agent":assert TAG.encode() in data["agent.exe" if windows else "agent"]
 if extract:
  extract.mkdir(exist_ok=True,parents=True)
  for leaf in spec[2]:
   dst=extract/leaf;assert not dst.exists();dst.write_bytes(data[leaf]);dst.chmod(0o755)
 result={"name":path.name,"size":path.stat().st_size,"sha256":sha(path.read_bytes()),"members":{n:sha(b) for n,b in data.items()},"member_sizes":{**{n:len(b) for n,b in data.items()},"SHA256SUMS":len(sums)}}
 print(json.dumps(result,sort_keys=True),flush=True)
 return result
def verify_old_windows(path,extract):
 assert path.stat().st_size==4833928 and sha(path.read_bytes())=="d1a93c3591087f236c30d1daca42eb980d48389714db3225005f2e84ec75edf3"
 names={"agent.exe","agent-tray.exe","windows-boot-task.ps1","windows-os-user-boot-task.ps1","windows-device-install.md","LICENSE","PREVIEW-NOTES.md","BUILD-INFO.txt","SHA256SUMS"}
 data,_=read_archive(path,names)
 for leaf,size,digest,subsystem in [("agent.exe",10830336,"a12864c4caba00a299c555576c0da2023d987ed7455acc08cd6359f8d800d866",3),("agent-tray.exe",859648,"0172bef1d5448930a3f4b99d01fc71c5b1f639cf8492f9e9959d6d2d3c65507b",2)]:
  assert len(data[leaf])==size and sha(data[leaf])==digest;pe(data[leaf],subsystem)
  extract.mkdir(exist_ok=True,parents=True);(extract/leaf).write_bytes(data[leaf])
 fields=dict(x.split("=",1) for x in data["BUILD-INFO.txt"].decode().splitlines())
 assert fields["version"]=="v0.2.1" and fields["source_commit"]=="e80b8d880de9a531598e7e0272b1f40383990464" and fields["validated_ci_run"]=="52105954215"
 print("VERIFIED exact public v0.2.1 Windows package and both native executables")
def manifest(out):
 source,tree,run=source_gate();assert {p.name for p in out.iterdir()}==set(SPECS)
 packages=[verify(out/name,spec,source,tree,run) for name,spec in sorted(SPECS.items())]
 data={"version":TAG,"source_commit":source,"source_tree":tree,"validated_ci_run":int(run),"artifact_only":True,"published":False,
       "windows_unattended_reboot_verified":False,"windows_actual_explorer_signin_verified":False,"linux_actual_reboot_verified":False,
       "centos7_systemd_boot_verified":False,"build_platforms":["linux-x86_64-musl","windows-x64"],"packages":packages}
 if os.environ["GITHUB_RUN_ID"]!=run:data["additional_validation_ci_run"]=int(os.environ["GITHUB_RUN_ID"])
 if "AIC_PACKAGE_LINUX_VALIDATION_RUN" in os.environ:data["linux_native_validation_ci_run"]=int(os.environ["AIC_PACKAGE_LINUX_VALIDATION_RUN"])
 if "AIC_PACKAGE_WINDOWS_VALIDATION_RUN" in os.environ:data["windows_native_validation_ci_run"]=int(os.environ["AIC_PACKAGE_WINDOWS_VALIDATION_RUN"])
 (out/"release-manifest.json").write_bytes((json.dumps(data,indent=2,sort_keys=True)+"\n").encode())
 (out/"SHA256SUMS").write_bytes("".join(f"{sha(p.read_bytes())}  {p.name}\n" for p in sorted(out.iterdir()) if p.is_file()).encode("ascii"))
 print(json.dumps(data,indent=2,sort_keys=True),flush=True)
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("operation",choices=["pack","verify","verify-old-windows","manifest"]);p.add_argument("--platform",choices=["linux","windows"]);p.add_argument("--bin-dir",type=pathlib.Path);p.add_argument("--out",type=pathlib.Path,required=True);p.add_argument("--extract",type=pathlib.Path);a=p.parse_args()
 if a.operation=="pack":assert a.platform and a.bin_dir;pack(a.platform,a.bin_dir,a.out)
 elif a.operation=="verify":
  source,tree,run=source_gate();specs=select(a.platform);assert {x.name for x in a.out.iterdir()}==set(specs)
  for n,s in specs.items():verify(a.out/n,s,source,tree,run,a.extract)
 elif a.operation=="verify-old-windows":assert a.extract;verify_old_windows(a.out/"ai-commander-v0.2.1-windows-x64-agent.zip",a.extract)
 else:manifest(a.out)
