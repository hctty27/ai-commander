"""Exact release publication. No operation unless all independent evidence pins match."""
import hashlib,json,os,pathlib,re,subprocess,sys,zipfile,io

ROOT=pathlib.Path(__file__).resolve().parents[1]
pin=json.loads((ROOT/'tests/release_v010_publish_pins.json').read_text())
repo='hctty27/ai-commander'; source='f7c87d15f7a38c9751c14072fff0db469e11962e'; tag='v0.1.0'
assert pin['source']==source and pin['tag']==tag and pin['package_run']==52068519086
assert pin['package_head']=='42bd880f6241d7790408b8f74b8142ae129ad4e8'
for k in ('stamp_run','draft_run','draft_artifact_id','draft_artifact_size','release_id'):
    assert type(pin[k]) is int and pin[k]>0,k
for k,n in (('stamp_head',40),('draft_head',40),('draft_artifact_sha256',64),('release_body_sha256',64),('manifest_sha256',64)):
    assert isinstance(pin[k],str) and re.fullmatch('[0-9a-f]{'+str(n)+'}',pin[k]),k
assert pin['stamp_head']=='b0e05482448b4885dab902326ea7f0d80a841e6d' and pin['stamp_run']==52069732806
assert os.environ['GITHUB_REPOSITORY']==repo and os.environ['GITHUB_REF']=='refs/heads/test/release-v0.1.0-publish-once'
def git(*cmd): return subprocess.check_output(['git',*cmd],text=True,cwd=ROOT).strip()
assert git('rev-parse','HEAD^')==source and git('rev-parse',source+'^{tree}')=='c0e5e65bdd24efb2b30a018d57da90788713b531'
assert set(git('diff','--name-only','HEAD^','HEAD').splitlines())=={'.github/workflows/release-v0.1.0-publish.yml','tests/release_v010_publish.py','tests/release_v010_publish_pins.json'}
def sha(b): return hashlib.sha256(b).hexdigest()
def api(path,*args,raw=False):
    data=subprocess.check_output(['gh','api','repos/'+repo+'/'+path,*args],cwd=ROOT)
    return data if raw else json.loads(data)
def runcheck(run,head,path,conclusion='success'):
    r=api('actions/runs/'+str(run))
    assert r['head_sha']==head and r['path']==path and r['status']=='completed' and r['conclusion']==conclusion
def jobs(run,names):
    r=api('actions/runs/'+str(run)+'/jobs?filter=latest&per_page=100')['jobs']
    assert sorted(x['name'] for x in r)==sorted(names) and all(x['status']=='completed' and x['conclusion']=='success' for x in r)
assert api('git/ref/heads/main')['object']['sha']==source
runcheck(pin['package_run'],pin['package_head'],'.github/workflows/release-v0.1.0-package-proof.yml','failure')
runcheck(pin['stamp_run'],pin['stamp_head'],'.github/workflows/release-v0.1.0-manifest-stamp-recovery.yml')
runcheck(pin['draft_run'],pin['draft_head'],'.github/workflows/release-v0.1.0-draft-only.yml')
original_jobs=api('actions/runs/'+str(pin['package_run'])+'/jobs?filter=latest&per_page=100')['jobs']
assert sorted((r['id'],r['name'],r['status'],r['conclusion']) for r in original_jobs)==[(160997684875,'gate','completed','success'),(160997739274,'linux','completed','success'),(160997739280,'windows','completed','success'),(160998854537,'legacy','completed','success'),(160999316793,'independent-manifest','completed','failure')]
jobs(pin['stamp_run'],['manifest','linux','windows'])
jobs(pin['draft_run'],['read-only-gate','private-draft'])
a=api('actions/artifacts/'+str(pin['draft_artifact_id']))
assert a['name']=='v010-private-draft-evidence' and not a['expired'] and a['workflow_run']['id']==pin['draft_run'] and a['workflow_run']['head_sha']==pin['draft_head']
assert a['size_in_bytes']==pin['draft_artifact_size'] and a['digest']=='sha256:'+pin['draft_artifact_sha256']
# Binary artifact bytes go to a private file; no terminal escaping, no printed
# token or redirects with Authorization forwarded to another host. Config stdin
# avoids placing the authorization value in the subprocess argument list.
import tempfile
with tempfile.TemporaryDirectory(prefix="aic-release-evidence-",dir=os.environ["RUNNER_TEMP"]) as td:
    f=pathlib.Path(td)/"evidence.zip"
    fd=os.open(f,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    os.close(fd)
    code=subprocess.run(["curl","--config","-","--fail","--silent","--show-error",
        "--location","--proto","=https","--proto-redir","=https","--max-time","120",
        "--output",str(f),"https://api.github.com/repos/"+repo+"/actions/artifacts/"+str(pin["draft_artifact_id"])+"/zip"],
        input=('header = "Authorization: Bearer '+os.environ["GH_TOKEN"]+'"\nheader = "Accept: application/vnd.github+json"\n').encode(),
        cwd=ROOT).returncode
    assert code==0,"binary draft evidence retrieval failed"
    assert 0<f.stat().st_size<=10*1024*1024
    raw=f.read_bytes()
assert len(raw)==pin['draft_artifact_size'] and sha(raw)==pin['draft_artifact_sha256']
with zipfile.ZipFile(io.BytesIO(raw)) as z:
    names={'draft-evidence.json','deliver/release-manifest.json','deliver/SHA256SUMS'}
    assert len(z.namelist())==3 and set(z.namelist())==names
    evidence=json.loads(z.read('draft-evidence.json')); mf=z.read('deliver/release-manifest.json'); sums=z.read('deliver/SHA256SUMS')
names={'ai-commander-v0.1.0-linux-x86_64-agent.tar.gz','ai-commander-v0.1.0-linux-x86_64-server.tar.gz','ai-commander-v0.1.0-windows-x64-agent.zip','release-manifest.json','SHA256SUMS'}
expected={x['name']:x for x in pin['assets']}
assert len(pin['assets'])==5 and set(expected)==names
for x in expected.values():
    assert set(x)=={'id','name','size','digest'} and type(x['id']) is int and x['id']>0 and type(x['size']) is int and x['size']>0 and re.fullmatch('sha256:[0-9a-f]{64}',x['digest'])
assert len(set(x['id'] for x in expected.values()))==5
rid=pin['release_id']
assert evidence['release_id']==rid and evidence['tag']==tag and evidence['source']==source and evidence['draft'] is True and evidence['prerelease'] is False
assert evidence['package_run']==pin['package_run'] and evidence['stamp_run']==pin['stamp_run'] and evidence['manifest_sha256']==pin['manifest_sha256']
assert len(evidence['assets'])==5 and {x['name']:x for x in evidence['assets']}==expected
assert sha(mf)==pin['manifest_sha256']
m=json.loads(mf)
assert m['version']==tag and m['source_commit']==source and m['validated_ci_run']==pin['package_run'] and m['manifest_stamp_ci_run']==pin['stamp_run']
assert m['windows_unattended_reboot_verified'] is False and m['linux_actual_reboot_verified'] is False
assert m['windows_stopped_installer_fixture_blob']=='d071e5126de7e59445a5746f21712e3e0ce2b4d1' and m['windows_stopped_upgrade_fixture_blob']=='3cf458858fe937952bb8034184754e57116045d3'
assert len(m['packages'])==3 and {p['name'] for p in m['packages']}==names-{'release-manifest.json','SHA256SUMS'}
for p in m['packages']:
    x=expected[p['name']]
    assert x['size']==p['size'] and x['digest']=='sha256:'+p['sha256']
    assert len(p['members'])==6 and all(re.fullmatch('[0-9a-f]{64}',v) for v in p['members'].values())
for n,b in (('release-manifest.json',mf),('SHA256SUMS',sums)):
    assert expected[n]['size']==len(b) and expected[n]['digest']=='sha256:'+sha(b)
actual={}
for line in sums.decode().splitlines():
    mat=re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9._-]+)',line)
    assert mat and mat[2] not in actual
    actual[mat[2]]='sha256:'+mat[1]
assert actual=={n:x['digest'] for n,x in expected.items() if n!='SHA256SUMS'}
def verify(r,draft):
    assert r['id']==rid and r['tag_name']==tag and r['target_commitish']==source and r['draft'] is draft and r['prerelease'] is False
    assert r['name']=='AI Commander v0.1.0'
    assert sha(r['body'].encode())==pin['release_body_sha256']
    assert 'Unattended Windows reboot' in r['body'] and 'actual Linux reboot/legacy systemd boot were not verified' in r['body']
    assert len(r['assets'])==5 and all(x['state']=='uploaded' for x in r['assets'])
    assert {x['name']:{k:x[k] for k in ('id','name','size','digest')} for x in r['assets']}==expected
    for n,h in actual.items(): assert f'{h[7:]}  {n}' in r['body']
def verify_tag(required):
    refs=[r for r in api('git/matching-refs/tags/'+tag) if r['ref']=='refs/tags/'+tag]
    if not required:
        assert not refs
        return
    assert len(refs)==1
    obj=refs[0]['object']
    for _ in range(4):
        if obj['type']=='commit': break
        assert obj['type']=='tag'
        obj=api('git/tags/'+obj['sha'])['object']
    assert obj['type']=='commit' and obj['sha']==source
verify(api('releases/'+str(rid)),True)
verify_tag(False)
print('PASS exact private draft, all five assets, manifest, release body, and proofs')
if sys.argv[1]=='gate':
    sys.exit(0)
assert sys.argv[1]=='publish'
assert api('git/ref/heads/main')['object']['sha']==source
verify(api('releases/'+str(rid)),True); verify_tag(False)
r=api('releases/'+str(rid),'-X','PATCH','-F','draft=false','-f','make_latest=true')
verify(r,False); verify_tag(True)
public=api('releases/tags/'+tag); verify(public,False)
assert api('releases/latest')['id']==rid
print('PASS public FORMAL release and exact tag:',public['html_url'])
(ROOT/'public-release-evidence.json').write_text(json.dumps({'id':rid,'tag':tag,'source':source,'draft':False,'prerelease':False,'url':public['html_url'],'assets':list(expected.values()),'windows_unattended_reboot_verified':False,'linux_actual_reboot_verified':False},indent=2)+'\n')
