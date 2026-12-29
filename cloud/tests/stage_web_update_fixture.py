"""Disposable CI build only. Sign synthetic non-executable bytes and use
loopback HTTPS. No release keys, live hosts, updater processes or installer.
This modifies only the untracked archive under RUNNER_TEMP.
"""
import base64
import io
import tarfile
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import tempfile


def openssl(*args):
    return subprocess.check_output(['openssl', *map(str, args)])


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def pin(data):
    return {'size':len(data), 'sha256':hashlib.sha256(data).hexdigest()}


def one(source, old, new):
    assert source.count(old)==1, old
    return source.replace(old,new)


base=Path.cwd().resolve()
assert os.environ.get('GITHUB_ACTIONS')=='true'
assert base.is_relative_to(Path(os.environ['RUNNER_TEMP']).resolve()) and not (base/'.git').exists()
component=os.environ.get('AIC_COMPONENT_RELEASE_FIXTURE')=='1'
version='v0.3.11' if component else 'v0.3.1'
sequence=6291467 if component else 2
manifest_path=f'{version}/manifest/linux' if component else 'official-release.json'
web=base/'public/install'
web.mkdir(parents=True)
parts={name:b'fixture' for name in ('agent','device-install.md','BUILD-INFO.txt','LICENSE','PREVIEW-NOTES.md','install-linux.sh')}
parts['SHA256SUMS']=''.join(hashlib.sha256(v).hexdigest()+'  '+k+'\n' for k,v in parts.items()).encode()
stream=io.BytesIO()
with tarfile.open(fileobj=stream, mode='w:gz',format=tarfile.USTAR_FORMAT) as package:
    for name, content in parts.items():
        header=tarfile.TarInfo(name)
        header.size=len(content)
        package.addfile(header,io.BytesIO(content))
archive=stream.getvalue()
path=web/f'{version}/packages/ai-commander-{version}-linux-x86_64-agent.tar.gz'
path.parent.mkdir(parents=True)
path.write_bytes(archive)
with tempfile.TemporaryDirectory() as tmp:
    secret=Path(tmp)/'key'
    openssl('genpkey','-algorithm','ED25519','-out',secret)
    pub=openssl('pkey','-in',secret,'-pubout','-outform','DER')[-32:]
    now=int(time.time())
    payload=json.dumps(dict(manifest_version=1,publisher_key_id=hashlib.sha256(pub).hexdigest(),
        version=version,sequence=sequence,published_at=now-10,expires_at=now+3600,artifacts=[
            dict(platform='linux',arch='x86_64',archive=pin(archive),agent=pin(b'fixture'),tray=None,boot_helper=None)
        ]),separators=(',',':')).encode()
    message=Path(tmp)/'message'
    message.write_bytes(b'AI-COMMANDER/official-release-manifest/v1\0'+payload)
    sig=openssl('pkeyutl','-sign','-rawin','-inkey',secret,'-in',message)
    (web/manifest_path).parent.mkdir(parents=True,exist_ok=True)
    (web/manifest_path).write_text(json.dumps(dict(payload=b64(payload),signature=b64(sig))))
openssl('req','-newkey','rsa:2048','-nodes','-x509','-days','1','-subj','/CN=localhost',
        '-addext','subjectAltName=DNS:localhost','-addext','basicConstraints=critical,CA:FALSE',
        '-keyout','tls-key.pem','-out','tls-cert.pem')
cloud=base/'cloud/src/web_update.rs'
cloud.write_text(one(cloud.read_text(), 'const RELEASE: Option<(&[u8; 32], &[u8])> = None;',
    'const RELEASE: Option<(&[u8; 32], &[u8])> = Some((&'+str(list(pub))+', include_bytes!("../../public/install/'+manifest_path+'")));'))
agent=base/'agent/src/web_update.rs'
raw=one(agent.read_text(),"""const POLICY: Option<Policy> = Some(Policy {
    key: PUBLISHER_PUBLIC_KEY,
    sequence_floor: durable_sequence_floor,
    handoff: stage_verified_handoff,
});""","""
const POLICY: Option<Policy> = Some(Policy {
    key: PUBLIC_KEY,
    sequence_floor: |_,_| Some(1),
    handoff: |local,pair,permit,release,archive| {
        ensure!(archive.agent==b"fixture" && archive.boot_helper.is_none() && archive.tray.is_none(), "wrong archive");
        ensure!(permit.intent().device_id==pair.device_id() && release.sequence()==EXPECTED_SEQUENCE,"wrong grant");
        let output=local.cwd().parent().unwrap().join("handoff");
        ensure!(!output.exists(),"duplicate delivery");
        std::fs::write(output,permit.intent().request_id.to_string())?;
        Ok(())
    },
});
""".replace('PUBLIC_KEY',str(list(pub))).replace('EXPECTED_SEQUENCE',str(sequence)))
raw=one(raw,'local.relay_origin() != OFFICIAL_ORIGIN','!local.relay_origin().starts_with("https://localhost:")')
raw=one(raw,'{OFFICIAL_ORIGIN}{path}','https://localhost:18443{path}')
raw=one(raw,'.https_only(true)','.https_only(true).no_proxy().add_root_certificate(reqwest::Certificate::from_pem(include_bytes!("../../tls-cert.pem"))?)')
agent.write_text(raw)
