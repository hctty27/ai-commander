#!/usr/bin/env python3
"""Independent stable release planning, signing and verification.

Component tags are independent; shared Rust crate versions are implementation
metadata, pinned through Cargo.lock. Cloud activation is independently verified by the Cloud repository.
"""
import argparse
import json
import os
from pathlib import Path
import re
import tarfile
import tomllib

from release import ROOT, MANIFESTS, LOCKS, PUBLISHER, PINNED_KEY, numbers, sequence, git, sha, check
from build_release_channel import (
    CHANNEL_DOMAIN, MAX_SCRIPT, MAX_TOTAL, LINUX_LEGACY, WINDOWS_LEGACY,
    b64decode, digest, openssl, parse_release, pin, render_linux, render_windows,
    require, sign, verify_signature, write_tar,
)
from mirror_release_r2 import upload

LEGACY_VERSION = "v0.3.9"
COMPONENTS = {
    "linux-agent": ("agent/releases/linux.version", "agent", "linux", "linux-agent.record.json", "linux-x86_64-agent.tar.gz", "linux-x86_64-musl"),
    "windows-agent": ("agent/releases/windows.version", "agent", "windows", "windows-agent.record.json", "windows-x64-agent.zip", "windows-x64"),
}
SCRIPTS = {"linux": ("linux.sh",), "windows": ("windows.ps1", "windows-repair.ps1")}


def release_version(root, component):
    text = (root / COMPONENTS[component][0]).read_text()
    version = text.removesuffix("\n")
    require(text == version + "\n" and numbers(version) > numbers(LEGACY_VERSION), "component version must exceed the frozen unified version")
    return version


def validate(root, component, tag=None):
    version = release_version(root, component)
    require(tag is None or tag == component + "-" + version, "tag/component version mismatch")
    local_versions = {}
    for path, name in MANIFESTS.items():
        package = tomllib.loads((root / path).read_text())["package"]
        require(package["name"] == name, "unexpected workspace package")
        numbers("v" + package["version"])
        local_versions[name] = package["version"]
    for path, names in LOCKS.items():
        local = {(p["name"], p["version"]) for p in tomllib.loads((root / path).read_text())["package"] if "source" not in p}
        require(local == {(name, local_versions[name]) for name in names}, "Cargo lock local version mismatch")
    return version


def selected_from_tag(tag):
    for component in COMPONENTS:
        if tag.startswith(component + "-"):
            numbers(tag.removeprefix(component + "-"))
            return component
    raise ValueError("expected linux-agent-vX.Y.Z or windows-agent-vX.Y.Z")


def source_record(root, dist, component, version, run):
    _, workspace, _, record_name, suffix, arch = COMPONENTS[component]
    record = json.loads((dist / record_name).read_text())
    name = f"ai-commander-{version}-{suffix}"
    path = dist / name
    require((record["version"], record["name"], record["platform"]) == (version, name, arch), "component package identity mismatch")
    require(record["source_commit"] == git(root, "rev-parse", "HEAD") and record["source_tree"] == git(root, "rev-parse", "HEAD:" + workspace), "component package source mismatch")
    require(record["validated_ci_run"] == int(run), "artifact belongs to a different CI run")
    require(path.is_file() and not path.is_symlink() and pin(path.read_bytes()) == {"size":record["size"], "sha256":record["sha256"]}, "archive differs from verified record")
    return record


def historic_pins(history, platform, target):
    linux, windows = list(LINUX_LEGACY), list(WINDOWS_LEGACY)
    previous = []
    for d in history.iterdir():
        if not d.is_dir(): continue
        if d.name.startswith("v"):
            ver = d.name
            require(numbers("v0.3.1") <= numbers(ver) <= numbers(LEGACY_VERSION), "unexpected unified history")
            platforms = ("linux", "windows")
        else:
            prefix = platform + "-agent-"
            require(d.name.startswith(prefix), "foreign platform history")
            ver = d.name.removeprefix(prefix)
            require(numbers(LEGACY_VERSION) < numbers(ver) < numbers(target), "unexpected component history")
            platforms = (platform,)
        previous.append((numbers(ver), ver, d, platforms))
    unified = {ver for _, ver, _, platforms in previous if len(platforms) == 2}
    require({"v0.3.1", LEGACY_VERSION} <= unified, "missing verified unified migration history")
    previous.sort()
    require(len(previous) <= 100 and len({v for _,v,_,_ in previous}) == len(previous), "invalid release history")
    for _, ver, d, platforms in previous:
        pins = parse_release((d/"official-release.json").read_bytes(), PUBLISHER, ver, platforms)
        p = pins[platform]
        if platform == "linux":
            linux.append(p["agent"]["sha256"])
        else:
            windows.append((ver, p["agent"]["sha256"], p["agent"]["size"], p["tray"]["sha256"], p["tray"]["size"], True))
    if platform == "linux":
        # The actual stopped native updater must recognise the exact historic
        # bytes, not merely trust an installer-supplied path or hash.
        native = (ROOT/"agent/src/bin/agent/install.rs").read_text()
        allowed = set(re.findall(r'const LINUX_V[0-9]+_AGENT_SHA256: &str =\s*"([a-f0-9]{64})";', native))
        require(set(linux) <= allowed, "native stopped-upgrade pins missing a verified release")
    return linux, windows


def build_channel(dist, history, component, version, key, record, public):
    _, _, platform, _, _, _ = COMPONENTS[component]
    envelope = (dist/"official-release.json").read_bytes()
    artifact = parse_release(envelope, public, version, (platform,))[platform]
    archive = (dist/record["name"]).read_bytes()
    require(pin(archive) == artifact["archive"], "signed archive mismatch")
    members = {"agent":"agent"} if platform == "linux" else {
        "agent":"agent.exe", "tray":"agent-tray.exe", "boot_helper":"windows-os-user-boot-task.ps1"}
    for field, member in members.items():
        require(artifact[field] == {"size":record["member_sizes"][member], "sha256":record["members"][member]}, "signed executable pin mismatch")
    old_linux, old_windows = historic_pins(history, platform, version)
    if platform == "linux":
        scripts = {"linux.sh": render_linux(version, artifact, old_linux)}
    else:
        win, repair = render_windows(version, artifact, record["source_commit"], old_windows)
        scripts = {"windows.ps1":win, "windows-repair.ps1":repair}
    files = {f"versions/{version}/{k}": v for k,v in scripts.items()}
    files.update({"official-release.json": envelope, "packages/"+record["name"]: archive})
    require(sum(map(len, files.values())) <= MAX_TOTAL, "component channel exceeds size bound")
    raw = json.dumps({"format":1,"version":version,"files":{name:pin(data) for name,data in files.items()}}, sort_keys=True, separators=(",", ":")).encode()
    files.update({"index.json":raw, "index.sig":sign(raw,key,CHANNEL_DOMAIN)})
    verify_signature(raw,files["index.sig"],public,CHANNEL_DOMAIN)
    write_tar(dist/"component-channel.tar.gz",files)
    verify_channel(dist/"component-channel.tar.gz",platform,version,public)


def verify_channel(bundle, platform, version, public=PUBLISHER):
    require(numbers(version) > numbers(LEGACY_VERSION), "invalid component release version")
    name = f"ai-commander-{version}-{COMPONENTS[platform+'-agent'][4]}"
    scripts = {f"versions/{version}/{name}" for name in SCRIPTS[platform]}
    expected = scripts | {"index.json","index.sig","official-release.json","packages/"+name}
    files = {}
    total = 0
    with tarfile.open(bundle,"r:gz") as tf:
        for member in tf:
            require(member.isfile() and member.name in expected and member.name not in files, "unknown/duplicate/unsafe channel path")
            maximum = MAX_SCRIPT if member.name in scripts else (512*1024 if member.name == "index.json" else 64 if member.name == "index.sig" else 32768 if member.name == "official-release.json" else MAX_TOTAL)
            total += member.size
            require(0 < member.size <= maximum and total <= MAX_TOTAL + 512*1024 + 64, "channel bounds exceeded")
            files[member.name] = tf.extractfile(member).read()
    require(set(files) == expected, "missing component channel file")
    verify_signature(files["index.json"], files["index.sig"], public, CHANNEL_DOMAIN)
    idx = json.loads(files["index.json"])
    require(set(idx) == {"format","version","files"} and idx["format"] == 1 and idx["version"] == version and set(idx["files"]) == expected-{"index.json","index.sig"}, "component index identity mismatch")
    for key, value in idx["files"].items():
        require(pin(files[key]) == value, "signed member integrity mismatch")
    pinned = parse_release(files["official-release.json"],public,version,(platform,))[platform]
    require(pin(files["packages/"+name]) == pinned["archive"], "signed archive differs from index")
    return files


def write_manifest(root,dist,component,version,record,run,published,key_id):
    body = {
        "component":component, "version":version, "tag":component+"-"+version,
        "source_commit": record["source_commit"], "source_tree":record["source_tree"],
        "protocol_source_tree":git(root,"rev-parse","HEAD:agent/protocol"),
        "build_ci_run":int(run), "integration_ci_run":int(run),
        "sequence":sequence(version), "published":published, "publisher_public_key_id":key_id,
        "installer_channel_activated":False,
        "packages":[{k:record[k] for k in ("name","size","sha256","members","member_sizes")}],
    }
    path=dist/"release-manifest.json"
    path.write_text(json.dumps(body,sort_keys=True,indent=2)+"\n")
    names=[record["name"],path.name,"official-release.json","component-channel.tar.gz"]
    (dist/"SHA256SUMS").write_text("".join(f"{sha(dist/n)}  {n}\n" for n in sorted(names)))


def verify_dist(dist,component,version,public=PUBLISHER,published=True):
    _,_,platform,_,suffix,_=COMPONENTS[component]
    name=f"ai-commander-{version}-{suffix}"
    expected={name,"release-manifest.json","official-release.json","component-channel.tar.gz"}
    sums={}
    for line in (dist/"SHA256SUMS").read_text().splitlines():
        m=re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9.+_-]+)",line)
        require(m and m[2] in expected and m[2] not in sums,"invalid checksum entry")
        sums[m[2]]=m[1]
    require(set(sums)==expected,"missing component checksums")
    for n,h in sums.items():
        f=dist/n
        require(f.is_file() and not f.is_symlink() and 0<f.stat().st_size<=MAX_TOTAL and sha(f)==h,"component checksum mismatch")
    raw=(dist/"release-manifest.json").read_bytes()
    m=json.loads(raw)
    require(m["component"]==component and m["tag"]==component+"-"+version and m["version"]==version and m["sequence"]==sequence(version) and m["published"] is published and m["publisher_public_key_id"]==digest(public),"component release identity mismatch")
    require(len(m["packages"])==1 and m["packages"][0]["name"]==name,"foreign package in component release")
    data=(dist/name).read_bytes()
    require(pin(data)=={k:m["packages"][0][k] for k in ("size","sha256")},"component package pin mismatch")
    files={"packages/"+name:data}
    channel=verify_channel(dist/"component-channel.tar.gz",platform,version,public)
    require(channel["packages/"+name]==data and channel["official-release.json"]==(dist/"official-release.json").read_bytes(),"component channel differs from published assets")
    for script in SCRIPTS[platform]: files[script]=channel[f"versions/{version}/{script}"]
    # Public URL paths and signed channel names are unchanged. The R2 writer
    # independently places future assets in the component-specific namespace.
    return files


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="cmd",required=True)
    v=sub.add_parser("plan");v.add_argument("--tag");v.add_argument("--component",choices=COMPONENTS);v.add_argument("--paths",type=Path);v.add_argument("--github-output",type=Path)
    b=sub.add_parser("assemble");b.add_argument("--component",choices=COMPONENTS,required=True);b.add_argument("--dist",type=Path,required=True);b.add_argument("--history",type=Path);b.add_argument("--run",required=True);b.add_argument("--key",type=Path);b.add_argument("--published",action="store_true")
    x=sub.add_parser("mirror");x.add_argument("--component",choices=COMPONENTS,required=True);x.add_argument("--version",required=True);x.add_argument("--dist",type=Path,required=True);x.add_argument("--verify-only",action="store_true")
    args=p.parse_args()
    if args.cmd=="plan":
        selected=selected_from_tag(args.tag) if args.tag else args.component
        components=[selected] if selected else list(COMPONENTS)
        if args.paths and not selected:
            from ci_scope import scope, ALL
            raw=args.paths.read_bytes()
            if raw and not raw.endswith(b"\0"): paths=ALL
            else:
                try: paths=scope([s.decode("utf-8") for s in raw.split(b"\0") if s])
                except UnicodeDecodeError: paths=ALL
            mapping={"linux-agent":"agent-linux","windows-agent":"agent-windows"}
            components=[c for c in COMPONENTS if mapping[c] in paths] or list(COMPONENTS)
            if len(components)==1: selected=components[0]
        matrix={"include":[{"component":c,"version":validate(ROOT,c,args.tag),"runner":"windows-latest" if c=="windows-agent" else "ubuntu-24.04"} for c in components]}
        compatibility = selected or ("agents" if set(components) == {"linux-agent", "windows-agent"} else "all")
        output={"matrix":json.dumps(matrix,separators=(",",":")),"component":compatibility}
        if selected: output.update(version=matrix["include"][0]["version"],sequence=sequence(matrix["include"][0]["version"]))
        print(output)
        if args.github_output:
            with args.github_output.open("a") as f:
                for key,value in output.items(): f.write(f"{key}={value}\n")
    elif args.cmd=="assemble":
        version=validate(ROOT,args.component)
        record=source_record(ROOT,args.dist,args.component,version,args.run)
        require(args.key is not None,"component manifest requires a signing key")
        public=openssl("pkey","-in",args.key,"-pubout","-outform","DER")[-32:]
        require(not args.published or public==PUBLISHER,"publisher key mismatch")
        require(args.key and args.history,"missing Agent signing key/history")
        build_channel(args.dist,args.history,args.component,version,args.key,record,public)
        write_manifest(ROOT,args.dist,args.component,version,record,args.run,args.published,digest(public))
        verify_dist(args.dist,args.component,version,public,args.published)
    elif args.cmd=="mirror":
        files=verify_dist(args.dist,args.component,args.version)
        if not args.verify_only:
            endpoint=os.environ["AIC_R2_ENDPOINT"]
            require(re.fullmatch(r"https://[a-f0-9]{32}\.r2\.cloudflarestorage\.com",endpoint),"invalid R2 endpoint")
            upload(endpoint,args.component,args.version,files)

if __name__=="__main__":
    main()
