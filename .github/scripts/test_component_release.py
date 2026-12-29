#!/usr/bin/env python3
"""Exercise actual component renderer, signature validation and activation."""
import base64
import json
from pathlib import Path
import tempfile
import time
import subprocess
import os
import re
import sys

import component_release as c
from release import sequence, numbers, ROOT
from build_release_channel import sign, pin, digest, MANIFEST_DOMAIN, openssl, write_tar, CHANNEL_DOMAIN
from test_release import elf, pe, write, cmd, py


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
    versions={"ai-commander":"0.3.9","ai-commander-protocol":"0.3.8","ai-commander-cloud":"0.3.7"}
    for p,name in c.MANIFESTS.items():
        write(source,p,f'[package]\nname="{name}"\nversion="{versions[name]}"\n')
    for p,names in c.LOCKS.items():
        write(source,p,"".join(f'[[package]]\nname="{name}"\nversion="{versions[name]}"\n' for name in sorted(names)))
    releases={"linux-agent":"v0.3.10","windows-agent":"v0.3.11","cloud":"v0.3.12"}
    for component,version in releases.items():
        write(source,c.COMPONENTS[component][0],version+"\n")
        assert c.validate(source,component,component+"-"+version)==version
        rejected(lambda:c.validate(source,component,component+"-v1.0.0"))
    for path in ("agent/scripts/install-linux.sh","agent/docs/device-install.md","agent/LICENSE",
                 "agent/scripts/windows-boot-task.ps1","agent/scripts/windows-os-user-boot-task.ps1","agent/docs/windows-device-install.md",
                 "cloud/README.md","cloud/docs/oauth-design.md","cloud/docs/database.md","cloud/docs/component-releases.md","cloud/LICENSE"):
        write(source,path,"synthetic fixture: "+path+"\n")
    cmd("git","init","-q",cwd=source);cmd("git","add",".",cwd=source)
    cmd("git","-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","fixture",cwd=source)
    commit=cmd("git","rev-parse","HEAD",cwd=source)
    for component,version in releases.items():
        dist=root/("package-"+component)
        bins=root/("bins-"+component);bins.mkdir()
        _,workspace,platform,record_name,_,_=c.COMPONENTS[component]
        if component=="linux-agent": (bins/"agent").write_bytes(elf(version))
        elif component=="windows-agent":
            (bins/"agent.exe").write_bytes(pe(version,3));(bins/"agent-tray.exe").write_bytes(pe(version,2))
        else: (bins/"server").write_bytes(elf(version))
        source_tree=cmd("git","rev-parse","HEAD:"+workspace,cwd=source)
        env=dict(os.environ,SOURCE=commit,SOURCE_TREE=source_tree,GITHUB_RUN_ID="123",AIC_PACKAGE_BUILD_RUN="123")
        args=["--component-release","--version",version,"--root",source/workspace,"--out",dist]
        if platform: args += ["--platform",platform]
        script=f'{workspace}/scripts/package_{workspace}.py'
        py(script,"pack",*args,"--bin-dir",bins,env=env)
        py(script,"verify",*args,"--record",dist/record_name,env=env)
        record=c.source_record(source,dist,component,version,123)
        assert record["version"]==version and len(list(dist.glob("*.tar.gz")))+len(list(dist.glob("*.zip")))==1
        if component=="cloud":
            c.write_manifest(source,dist,component,version,record,123,False,digest(public),key=key)
            files=c.verify_dist(dist,component,version,public,False)
            assert set(files)=={"packages/"+record["name"]}
            signed=dist/"release-manifest.json"
            data=json.loads(signed.read_text());data["source_commit"]="f"*40
            signed.write_text(json.dumps(data))
            # Updating checksums cannot forge the independent publisher signature.
            sums=dist/"SHA256SUMS";sums.write_text("\n".join(
                f"{c.sha(signed)}  release-manifest.json" if line.endswith("  release-manifest.json") else line
                for line in sums.read_text().splitlines())+"\n")
            rejected(lambda:c.verify_dist(dist,component,version,public,False))


def main():
    assert c.selected_from_tag("linux-agent-v1.0.0")=="linux-agent"
    assert c.selected_from_tag("windows-agent-v2.0.1")=="windows-agent"
    assert c.selected_from_tag("cloud-v0.4.1")=="cloud"
    for t in ("v0.4.1","cloud-v01.0.1","windows-agent-v0.3.10-preview.0","cloud-v0.0.0"):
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
            (".github/actions/unknown/action.yml","all",3),
            (".github/workflows/component-release.yml","all",3),
            (".github/scripts/component_release.py","all",3),
            ("cloud/release.version","cloud",1),
            ("agent/protocol/src/wire.rs","all",3),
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
        deployment=root/"deployment";deployment.mkdir()
        def build(platform,version):
            dist=root/(platform+version);dist.mkdir()
            component=platform+"-agent"; name="ai-commander-"+version+"-"+c.COMPONENTS[component][4]
            archive=b"bounded fake native package "+platform.encode()+version.encode()
            (dist/name).write_bytes(archive)
            a=artifact(platform,archive)
            record={"name":name,"source_commit":"a"*40,"members":{},"member_sizes":{}}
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
            c.activate(bundle,platform,version,deployment,public)
            return bundle
        linux=build("linux","v0.3.10");windows=build("windows","v0.3.10")
        c.activate(linux,"linux","v0.3.10",deployment,public)
        build("linux","v0.3.11")
        assert (deployment/"linux/active").read_text()=="v0.3.11\n"
        assert (deployment/"windows/active").read_text()=="v0.3.10\n"
        assert (deployment/"linux/v0.3.10/index.json").is_file()
        rejected(lambda:c.activate(linux,"linux","v0.3.10",deployment,public))
        rejected(lambda:c.activate(windows,"linux","v0.3.10",deployment,public))
    print("PASS independent signed platform releases, invalid signatures, immutable activation and no cross-platform overwrite")


if __name__=="__main__": main()
