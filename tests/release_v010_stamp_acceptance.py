import hashlib, json, os, pathlib, re, stat, subprocess, sys, tarfile, zipfile

ROOT=pathlib.Path(__file__).resolve().parents[1]
SOURCE='f7c87d15f7a38c9751c14072fff0db469e11962e'
RUN=52068519086
VERSION='v0.1.0'
SPECS={
 'ai-commander-v0.1.0-linux-x86_64-agent.tar.gz': {'agent','install-linux.sh','device-install.md','LICENSE','PREVIEW-NOTES.md','BUILD-INFO.txt','SHA256SUMS'},
 'ai-commander-v0.1.0-linux-x86_64-server.tar.gz': {'server','README.md','oauth-design.md','LICENSE','PREVIEW-NOTES.md','BUILD-INFO.txt','SHA256SUMS'},
 'ai-commander-v0.1.0-windows-x64-agent.zip': {'agent.exe','windows-boot-task.ps1','windows-device-install.md','LICENSE','PREVIEW-NOTES.md','BUILD-INFO.txt','SHA256SUMS'},
}
def sha(b): return hashlib.sha256(b).hexdigest()
def sums(data, binary=False):
    result={}
    for line in data.decode('utf-8').splitlines():
        m=re.fullmatch(r'([0-9a-f]{64}) '+(r'\*' if binary else ' ')+r'([A-Za-z0-9._-]+)',line)
        assert m and m[2] not in result
        result[m[2]]=m[1]
    return result
def replace_once(path, old, new):
    s=path.read_text(encoding='utf-8')
    assert s.count(old)==1,(path.name,'expected exact fixture marker')
    path.write_text(s.replace(old,new,1),encoding='utf-8')
def source_bytes(path):
    return subprocess.check_output(['git','show',SOURCE+':'+path],cwd=ROOT)
def inspect_packages(d):
    final_run=int(os.environ.get('FINAL_RUN',os.environ['GITHUB_RUN_ID']))
    manifest={"version":VERSION,"source_commit":SOURCE,"validated_ci_run":RUN,
        "manifest_stamp_ci_run":final_run,"windows_unattended_reboot_verified":False,
        "linux_actual_reboot_verified":False,
        "windows_stopped_installer_fixture_blob":"d071e5126de7e59445a5746f21712e3e0ce2b4d1",
        "windows_stopped_upgrade_fixture_blob":"3cf458858fe937952bb8034184754e57116045d3",
        "packages":[]}
    payloads={}
    for name,members in sorted(SPECS.items()):
        p=d/name; win=name.endswith('.zip')
        assert p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=100*1024*1024
        if win:
            with zipfile.ZipFile(p) as z:
                e=z.infolist()
                assert len(e)==len(members) and {x.filename for x in e}==members and all(stat.S_ISREG(x.external_attr>>16) and x.file_size<=100*1024*1024 for x in e)
                data={x.filename:z.read(x) for x in e}
        else:
            with tarfile.open(p,'r:gz') as t:
                e=t.getmembers()
                assert len(e)==len(members) and {x.name for x in e}==members and all(x.isfile() and x.size<=100*1024*1024 for x in e)
                data={x.name:t.extractfile(x).read() for x in e}
        h=sums(data['SHA256SUMS'],win)
        assert set(h)==members-{'SHA256SUMS'} and all(sha(data[n])==v for n,v in h.items())
        exe='agent.exe' if win else ('server' if '-server.' in name else 'agent')
        component='agent' if win else exe
        platform='windows-x64' if win else 'linux-x86_64-musl'
        info=dict(line.split('=',1) for line in data['BUILD-INFO.txt'].decode().splitlines())
        assert info=={'version':VERSION,'source_commit':SOURCE,'validated_ci_run':str(RUN),'platform':platform,'component':component,'windows_unattended_reboot_verified':'false'}
        assert b"unattended Windows reboot has NOT been verified" in data['PREVIEW-NOTES.md']
        mapping={'LICENSE':'LICENSE'}
        if win:
            mapping.update({'windows-boot-task.ps1':'scripts/windows-boot-task.ps1','windows-device-install.md':'docs/windows-device-install.md'})
        elif component=='agent':
            mapping.update({'install-linux.sh':'scripts/install-linux.sh','device-install.md':'docs/device-install.md'})
        else:
            mapping.update({'README.md':'README.md','oauth-design.md':'docs/oauth-design.md'})
        windows_expected={
            'windows-boot-task.ps1':(14874,'6bd2194f7210216ef6208688ad55edd3d8b68eebd3a7029260b8ae9caaf2cc1b',215,15089,'acfced3b76d2d09e76cd2ccb12cf499a4a4ff5ce5a44ee88d581c2c388640461'),
            'windows-device-install.md':(5709,'ec495b6b08fac9f3058912c693e2ab9f5666570b2ef405a2478630dbc901c4db',113,5822,'82ed7941f7d60bd72c594d659ee110c009954bf77630e34f51f7c644b9603544'),
            'LICENSE':(1108,'e77cff545e0506903bf6a4bf29169fa40911eb76d70d239267df10c5c59370dd',20,1128,'0fac4e4dfbd64a2a616b9ae2e14c4a3a5635d2a5fc9c43177fb834059afa58e3'),
        }
        for n,path in mapping.items():
            raw=source_bytes(path)
            if win:
                length,rawsha,lf,actual_len,actual_sha=windows_expected[n]
                assert len(raw)==length and sha(raw)==rawsha and raw.count(b'\n')==lf and b'\r' not in raw
                assert raw.replace(b'\n',b'\r\n')==data[n] and len(data[n])==actual_len and sha(data[n])==actual_sha
                print('PASS exact canonical Git LF -> Windows CRLF only',n,actual_sha,flush=True)
            else:
                assert raw==data[n],n
        manifest['packages'].append({'name':name,'size':p.stat().st_size,'sha256':sha(p.read_bytes()),'members':h,'member_sizes':{n:len(x) for n,x in data.items()}})
        payloads[exe]=data[exe]
        print('PASS exact archive/member',name,p.stat().st_size,sha(p.read_bytes()),exe,h[exe],flush=True)
    return manifest,payloads
def assemble():
    d=ROOT/'deliver'
    assert {x.name for x in d.iterdir()}==set(SPECS)
    manifest,_=inspect_packages(d)
    (d/'release-manifest.json').write_bytes((json.dumps(manifest,indent=2)+'\n').encode())
    (d/'SHA256SUMS').write_bytes(''.join(f'{sha(x.read_bytes())}  {x.name}\n' for x in sorted(d.iterdir())).encode())
    print('PASS assembled manifest SHA',sha((d/'release-manifest.json').read_bytes()),flush=True)
def verify():
    d=ROOT/'deliver'; out=ROOT/'exact-bin'; out.mkdir(exist_ok=False)
    expected=set(SPECS)|{'release-manifest.json'}
    assert {p.name for p in d.iterdir()}==expected|{'SHA256SUMS'}
    assert all(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=100*1024*1024 for p in d.iterdir())
    outer=sums((d/'SHA256SUMS').read_bytes()); assert set(outer)==expected
    assert all(sha((d/n).read_bytes())==h for n,h in outer.items())
    manifest,payloads=inspect_packages(d)
    assert json.loads((d/'release-manifest.json').read_bytes())==manifest
    hashes={}
    for exe,data in payloads.items():
        (out/exe).write_bytes(data); (out/exe).chmod(0o755)
        hashes[exe]=sha(data)
    (out/'executables.json').write_text(json.dumps(hashes),encoding='utf-8')
    print('PASS independent manifest SHA',outer['release-manifest.json'],flush=True)
def recheck():
    out=ROOT/'exact-bin'; hashes=json.loads((out/'executables.json').read_text(encoding='utf-8'))
    assert set(hashes)=={'agent','server','agent.exe'}
    for n,h in hashes.items(): assert sha((out/n).read_bytes())==h
    print('PASS exact packaged binaries unchanged',flush=True)
if sys.argv[1]=='assemble': assemble()
elif sys.argv[1]=='verify': verify()
elif sys.argv[1]=='linux':
    assert os.getuid()!=0
    p=ROOT/'tests/device_release_notice.py'
    replace_once(p,'BIN = ROOT / "target/debug"','BIN = ROOT / "exact-bin"')
    replace_once(p,'expected="v0.1.0-preview.0"','expected="v0.1.0"')
    subprocess.run([sys.executable,str(p)],check=True,cwd=ROOT)
    recheck()
elif sys.argv[1]=='windows-prepare':
    p=ROOT/'tests/windows_foreground_mock_wire.py'
    old='            require(stats["poll"] == 1, "no confirmed mock pairing")'
    replace_once(p,old,old+'\n            require(self.headers.get_all("x-aic-release-version", []) == ["v0.1.0"], "exact authenticated release header")')
    p=ROOT/'tests/windows_foreground_standard_account.ps1'
    old="    Copy-Item -LiteralPath $agentPath -Destination (Join-Path $fixture 'agent.exe')"
    replace_once(p,old,old+"\n    Assert ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $fixture 'agent.exe')).Hash -eq (Get-FileHash -Algorithm SHA256 -LiteralPath $agentPath).Hash) 'exact packaged agent copied to ordinary account fixture'")
    old="    Write-Output 'This was a synthetic mock-wire lifecycle, not the real Linux relay or real service registration.'"
    replace_once(p,old,"    Assert ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $fixture 'agent.exe')).Hash -eq (Get-FileHash -Algorithm SHA256 -LiteralPath $agentPath).Hash) 'unchanged exact packaged agent transmitted v0.1.0 on both authenticated WSS connections'\n"+old)
elif sys.argv[1]=='recheck': recheck()
else: raise ValueError('unknown proof mode')
