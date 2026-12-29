#!/usr/bin/env python3
"""Exercise actual component renderer, signature validation and activation."""
import base64
import io
import tarfile
import json
from pathlib import Path
import tempfile
import time
import subprocess
import os
import re
import sys
from types import SimpleNamespace
from unittest.mock import patch

import mirror_release_r2 as mirror

import component_release as c
from release import sequence, numbers, ROOT
from build_release_channel import sign, pin, digest, MANIFEST_DOMAIN, openssl, write_tar, CHANNEL_DOMAIN
from test_release import elf, pe, write, cmd, py, test_linux_receipt_order


def envelope(key, public, version, artifacts):
    body=json.dumps({"manifest_version":1,"publisher_key_id":digest(public),"version":version,
                     "sequence":sequence(version),"published_at":int(time.time())-10,
                     "expires_at":int(time.time())+10000,"artifacts":artifacts},separators=(",",":")).encode()
    b64=lambda d:base64.urlsafe_b64encode(d).rstrip(b"=").decode()
    return json.dumps({"payload":b64(body),"signature":b64(sign(body,key,MANIFEST_DOMAIN))}).encode()


def artifact(platform,archive,agent=None):
    return {"platform":platform,"arch":"x86_64","archive":pin(archive),"agent":pin(agent or platform.encode()),
            "tray":pin(b"tray") if platform=="windows" else None,"boot_helper":pin(b"helper") if platform=="windows" else None}


def rejected(fn):
    try: fn()
    except (ValueError,KeyError,OSError,subprocess.CalledProcessError,AssertionError):return
    raise AssertionError("accepted invalid component channel")



def prove_independent_package_versions(root,key,public):
    source=root/"source";source.mkdir()
    # Workspace implementation versions intentionally differ from all public
    # component releases. The root validator still checks each Cargo lock.
    versions={"ai-commander":"0.3.9","ai-commander-protocol":"0.3.8"}
    for p,name in c.MANIFESTS.items():
        write(source,p,f'[package]\nname="{name}"\nversion="{versions[name]}"\n')
    for p,names in c.LOCKS.items():
        write(source,p,"".join(f'[[package]]\nname="{name}"\nversion="{versions[name]}"\n' for name in sorted(names)))
    releases={"linux-agent":"v0.3.10","windows-agent":"v0.3.11"}
    for component,version in releases.items():
        write(source,c.COMPONENTS[component][0],version+"\n")
        assert c.validate(source,component,component+"-"+version)==version
        rejected(lambda:c.validate(source,component,component+"-v1.0.0"))
    for path in ("agent/scripts/install-linux.sh","agent/docs/device-install.md","agent/LICENSE",
                 "agent/scripts/windows-boot-task.ps1","agent/scripts/windows-os-user-boot-task.ps1","agent/docs/windows-device-install.md"):
        write(source,path,"synthetic fixture: "+path+"\n")
    cmd("git","init","-q",cwd=source);cmd("git","add",".",cwd=source)
    cmd("git","-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","fixture",cwd=source)
    # Keep canonical Git blob bytes identical across Windows and Linux verification.
    def archive_script(*options):
        raw = subprocess.check_output(["git", *options, "archive", "HEAD:agent"], cwd=source)
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            return archive.extractfile("scripts/windows-boot-task.ps1").read()
    exact=(source/"agent/scripts/windows-boot-task.ps1").read_bytes()
    assert archive_script("-c","core.autocrlf=false","-c","core.eol=lf")==exact
    assert archive_script("-c","core.autocrlf=true")!=exact
    commit=cmd("git","rev-parse","HEAD",cwd=source)
    for component,version in releases.items():
        dist=root/("package-"+component)
        bins=root/("bins-"+component);bins.mkdir()
        _,workspace,platform,record_name,_,_=c.COMPONENTS[component]
        if component=="linux-agent": (bins/"agent").write_bytes(elf(version))
        elif component=="windows-agent":
            (bins/"agent.exe").write_bytes(pe(version,3));(bins/"agent-tray.exe").write_bytes(pe(version,2))
        source_tree=cmd("git","rev-parse","HEAD:"+workspace,cwd=source)
        env=dict(os.environ,SOURCE=commit,SOURCE_TREE=source_tree,GITHUB_RUN_ID="123",AIC_PACKAGE_BUILD_RUN="123")
        args=["--component-release","--version",version,"--root",source/workspace,"--out",dist]
        if platform: args += ["--platform",platform]
        script=f'{workspace}/scripts/package_{workspace}.py'
        py(script,"pack",*args,"--bin-dir",bins,env=env)
        py(script,"verify",*args,"--record",dist/record_name,env=env)
        record=c.source_record(source,dist,component,version,123)
        assert record["version"]==version and len(list(dist.glob("*.tar.gz")))+len(list(dist.glob("*.zip")))==1
        py(script,"verify",*args,"--version","v9.0.1",fail=True,env=env)
        archive=dist/record["name"]
        contents=archive.read_bytes()
        archive.write_bytes(contents+b"tampered")
        rejected(lambda:c.source_record(source,dist,component,version,123))
        archive.write_bytes(contents)


def prove_r2_immutable_platform_prefix():
    # Memory-only S3 API: no credentials, DNS, network, or real object writes.
    old_linux = "v0.3.10/linux.sh"
    old_windows = "v0.3.11/windows.ps1"
    objects = {old_linux: (b"published linux", digest(b"published linux")),
               old_windows: (b"published windows", digest(b"published windows"))}
    original = dict(objects)
    calls = []
    def fake_aws(endpoint, action, *args):
        assert endpoint == "fixture"
        key = args[args.index("--key") + 1]
        calls.append((action, key))
        if action == "put-object":
            assert args[args.index("--if-none-match") + 1] == "*"
            body = Path(args[args.index("--body") + 1]).read_bytes()
            sha = args[args.index("--metadata") + 1]
            assert sha == "sha256=" + digest(body)
            if key in objects:
                return SimpleNamespace(returncode=1, stderr="PreconditionFailed")
            objects[key] = (body, sha.removeprefix("sha256="))
            return SimpleNamespace(returncode=0, stderr="")
        assert action == "get-object"
        data, sha = objects[key]
        Path(args[-1]).write_bytes(data)
        return SimpleNamespace(returncode=0, stdout=json.dumps({"Metadata":{"sha256":sha}}))
    def files(component,version):
        _, _, suffix, scripts = mirror.LAYOUT[component]
        return {name: name.encode() for name in scripts | {f"packages/ai-commander-{version}-{suffix}"}}
    with patch.object(mirror, "aws", fake_aws):
        for component, frozen in (("linux-agent","v0.3.10"),("windows-agent","v0.3.11")):
            for version in (frozen,"v0.3.10","v0.3.9","v0.3.01","../../"):
                rejected(lambda:mirror.upload("fixture",component,version,files(component,version)))
        rejected(lambda:mirror.upload("fixture","cloud","v0.4.0",{}))
        assert not calls and objects == original
        for component,version in (("linux-agent","v0.3.11"),("linux-agent","v0.3.12"),("windows-agent","v0.3.12")):
            content=files(component,version)
            prefix="agent/"+component.removesuffix("-agent")+"/"+version+"/"
            before=len(calls)
            mirror.upload("fixture",component,version,content)
            assert set(key for _,key in calls[before:])=={prefix+name for name in content}
            # A repeat can only verify the same bytes. A collision or changed
            # SHA metadata is rejected without mutating an existing object.
            snapshot=dict(objects)
            mirror.upload("fixture",component,version,content)
            assert objects==snapshot
            key=prefix+sorted(content)[0]
            changed=dict(content);changed[sorted(content)[0]]=b"different bytes"
            rejected(lambda:mirror.upload("fixture",component,version,changed))
            assert objects==snapshot
            data, sha=objects[key]; objects[key]=(data,"0"*64)
            rejected(lambda:mirror.upload("fixture",component,version,content))
            objects[key]=(data,sha)
            rejected(lambda:mirror.upload("fixture",component,version,{**content,"../bad":b"bad"}))
        assert all(objects[key]==value for key,value in original.items())
        assert all(key.startswith(("agent/linux/","agent/windows/")) for _,key in calls)
    print("PASS future-only Agent R2 prefixes, legacy write refusal, create-only retries and hash conflicts")


def main():
    prove_r2_immutable_platform_prefix()
    assert c.selected_from_tag("linux-agent-v1.0.0")=="linux-agent"
    assert c.selected_from_tag("windows-agent-v2.0.1")=="windows-agent"
    for t in ("cloud-v0.4.1","v0.4.1","cloud-v01.0.1","windows-agent-v0.3.10-preview.0","cloud-v0.0.0"):
        rejected(lambda:c.selected_from_tag(t))
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);key=root/"key"
        openssl("genpkey","-algorithm","ED25519","-out",key)
        public=openssl("pkey","-in",key,"-pubout","-outform","DER")[-32:]
        # Actual immutable-history signature reader is exercised with a
        # disposable publisher and synthetic rows carrying the existing
        # exact Linux native pins, not the production private key.
        c.PUBLISHER=public
        for path,component,count in (
            ("agent/releases/linux.version","linux-agent",1),
            ("agent/releases/windows.version","windows-agent",1),
            (".github/actions/windows-read-benchmark/action.yml","windows-agent",1),
            (".github/actions/windows-read-benchmark/prepare.py","windows-agent",1),
            ("agent/tests/windows_mcp_benchmark.py","windows-agent",1),
            ("agent/tests/windows_local_stdio_native_standard_account.ps1","windows-agent",1),
            ("agent/src/os_user_path_windows.rs","windows-agent",1),
            ("agent/src/os_user_file_kernel.rs","agents",2),
            (".github/actions/unknown/action.yml","agents",2),
            (".github/workflows/component-release.yml","agents",2),
            (".github/scripts/component_release.py","agents",2),
            ("agent/protocol/src/wire.rs","agents",2),
        ):
            paths=root/"paths";output=root/"scope-output";output.unlink(missing_ok=True)
            paths.write_bytes(path.encode()+b"\0")
            py(".github/scripts/component_release.py","plan","--paths",paths,"--github-output",output)
            result=dict(line.split("=",1) for line in output.read_text().splitlines())
            assert result["component"]==component and len(json.loads(result["matrix"])["include"])==count
        prove_independent_package_versions(root,key,public)
        history=root/"history";history.mkdir()
        source=(ROOT/"agent/src/bin/agent/install.rs").read_text()
        for ver,constant in (("v0.3.1","031"),("v0.3.9","039")):
            d=history/ver;d.mkdir()
            l=artifact("linux",b"historic")
            l["agent"]["sha256"]=re.search(r'const LINUX_V'+constant+r'_AGENT_SHA256: &str =\s*"([a-f0-9]{64})";',source)[1]
            w=artifact("windows",b"historic")
            (d/"official-release.json").write_bytes(envelope(key,public,ver,[l,w]))
        def build(platform,version):
            dist=root/(platform+version);dist.mkdir()
            component=platform+"-agent"; name="ai-commander-"+version+"-"+c.COMPONENTS[component][4]
            archive=b"bounded fake native package "+platform.encode()+version.encode()
            (dist/name).write_bytes(archive)
            a=artifact(platform,archive)
            record={"name":name,"source_commit":"a"*40,"source_tree":"b"*40,
                    "size":len(archive),"sha256":digest(archive),"members":{},"member_sizes":{}}
            for field,member in ({"agent":"agent"} if platform=="linux" else {"agent":"agent.exe","tray":"agent-tray.exe","boot_helper":"windows-os-user-boot-task.ps1"}).items():
                record["members"][member]=a[field]["sha256"];record["member_sizes"][member]=a[field]["size"]
            (dist/"official-release.json").write_bytes(envelope(key,public,version,[a]))
            c.build_channel(dist,history,component,version,key,record,public)
            bundle=dist/"component-channel.tar.gz"
            verified=c.verify_channel(bundle,platform,version,public)
            assert verified["packages/"+name]==archive
            assert len(json.loads(base64.urlsafe_b64decode(json.loads(verified["official-release.json"])["payload"]+"==="))["artifacts"])==1
            for script in c.SCRIPTS[platform]:
                assert version.encode() in verified[f"versions/{version}/{script}"]
            rejected(lambda:c.verify_channel(bundle,"windows" if platform=="linux" else "linux",version,public))
            rejected(lambda:c.verify_channel(bundle,platform,version,bytes(32)))
            rejected(lambda:c.verify_channel(bundle,platform,"v1.9.0",public))
            altered=dict(verified)
            script=f"versions/{version}/{c.SCRIPTS[platform][0]}"
            altered[script]+=b"bad"
            bad=dist/"tampered.tar.gz";write_tar(bad,altered)
            rejected(lambda:c.verify_channel(bad,platform,version,public))
            # Validate foreign platform member cannot be smuggled under an
            # apparently correct signed index.
            altered=dict(verified);altered["versions/"+version+"/foreign.ps1"]=b"bad"
            write_tar(bad,altered)
            rejected(lambda:c.verify_channel(bad,platform,version,public))
            c.write_manifest(ROOT,dist,component,version,record,123,False,digest(public))
            assert c.verify_dist(dist,component,version,public,False)["packages/"+name]==archive
            rejected(lambda:c.verify_dist(dist,component,version,public,True))
            metadata=dist/"release-manifest.json"
            original=metadata.read_bytes()
            m=json.loads(original);m["version"]="v9.9.9";metadata.write_text(json.dumps(m))
            sums=dist/"SHA256SUMS";text=sums.read_text()
            sums.write_text("\n".join(
                f"{c.sha(metadata)}  release-manifest.json" if line.endswith("  release-manifest.json") else line
                for line in text.splitlines())+"\n")
            rejected(lambda:c.verify_dist(dist,component,version,public,False))
            metadata.write_bytes(original);sums.write_text(text)
            return bundle
        linux=build("linux","v0.3.10");windows=build("windows","v0.3.10")
        original=windows.read_bytes()
        # The next Linux component's wrapper and native stopped updater must
        # agree on the exact published v0.3.10 binary hash, not a version prefix.
        linux_history=history/"linux-agent-v0.3.10";linux_history.mkdir()
        historic=artifact("linux",b"historic component")
        historic["agent"]["sha256"]="9ba7b362e2675203667e5f4d4a6ba6abed1071949c74ff0a1b2074e44296e639"
        (linux_history/"official-release.json").write_bytes(envelope(key,public,"v0.3.10",[historic]))
        new_linux=build("linux","v0.3.11")
        assert windows.read_bytes()==original
        generated=c.verify_channel(new_linux,"linux","v0.3.11",public)["versions/v0.3.11/linux.sh"]
        assert generated.startswith(b"#!/bin/sh\n") and generated.endswith(b")\n") and b"\0" not in generated
        assert historic["agent"]["sha256"].encode() in generated
        test_linux_receipt_order(generated,root)
    print("PASS independent Agent packages, signed platform channels, tamper rejection and unchanged other platform")


if __name__=="__main__": main()
