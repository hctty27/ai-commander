"""Actual Rust servers, isolated test login; Chromium mobile cold transfer measurement."""
import hashlib, json, os, re, secrets, stat, statistics, subprocess, sys, tempfile, time
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
ROOT=Path(__file__).resolve().parents[1]
BASE='bd7cbaa12fc15f66cfd8369debf0e39e2b36c81a'
TOKEN=secrets.token_urlsafe(32)
ASSETS={'/':'web/index.html','/assets/dashboard.js':'web/dashboard.js','/assets/dashboard.css':'web/dashboard.css'}
def launch(binary:Path,directory:Path):
    log=directory/'server.log'
    env=dict(os.environ)
    # The isolated server must not use inherited production configuration.
    env={k:v for k,v in env.items() if not k.startswith('AIC_')}
    env['AIC_TEST_OWNER_TOKEN']=TOKEN
    with log.open('wb') as sink:
        proc=subprocess.Popen([str(binary.resolve()),'127.0.0.1:0',str(directory/'state.sqlite')],stdout=sink,stderr=subprocess.STDOUT,env=env)
    for _ in range(200):
        match=re.search(r'127\.0\.0\.1:(\d+)',log.read_text(errors='replace'))
        if match:return proc,'http://127.0.0.1:'+match.group(1)
        if proc.poll() is not None:break
        time.sleep(.05)
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=10)
    raise RuntimeError('isolated server startup failed: '+log.read_text(errors='replace').replace(TOKEN,'<test-token>'))
def expected(label,path):
    name=ASSETS[path]
    return subprocess.check_output(['git','show',BASE+':'+name],cwd=ROOT) if label=='baseline' else (ROOT/name).read_bytes()
def sample(browser,label,url):
    ctx=browser.new_context(locale='zh-CN',viewport={'width':390,'height':844},is_mobile=True,has_touch=True)
    page=ctx.new_page()
    errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
    responses={}
    page.on('response',lambda r:responses.update({urlsplit(r.url).path:r}) if urlsplit(r.url).path in ASSETS else None)
    cdp=ctx.new_cdp_session(page)
    cdp.send('Network.enable')
    cdp.send('Network.emulateNetworkConditions',{'offline':False,'latency':50,'downloadThroughput':200000,'uploadThroughput':90000,'connectionType':'cellular4g'})
    cdp.send('Emulation.setCPUThrottlingRate',{'rate':4})
    t=time.monotonic()
    page.goto(url+'/')
    page.locator('#local-auth').wait_for(state='visible')
    page.locator('#credential').fill(TOKEN)
    page.locator('#signin-form button').click()
    page.locator('#app').wait_for(state='visible')
    page.locator('.empty').wait_for(state='visible')
    ms=round((time.monotonic()-t)*1000)
    assert not errors,errors
    assert set(responses)==set(ASSETS),responses.keys()
    total=0;encodings={}
    for path,r in responses.items():
        raw=expected(label,path)
        headers=r.headers
        assert r.status==200
        assert headers['cache-control']=='no-store'
        assert headers['x-content-type-options']=='nosniff'
        assert headers['content-security-policy']=="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        actual_sha=hashlib.sha256(r.body()).hexdigest(); expected_sha=hashlib.sha256(raw).hexdigest()
        assert actual_sha==expected_sha,(label,path,actual_sha,expected_sha)
        encoding=headers.get('content-encoding','identity');encodings[path]=encoding
        if label=='candidate' and path!='/':
            assert headers['vary']=='Accept-Encoding'
            assert encoding in ['br','gzip'],(path,encoding)
            encoded=(ROOT/(ASSETS[path]+('.br' if encoding=='br' else '.gz'))).read_bytes()
            assert int(headers['content-length'])==len(encoded)
            assert headers['etag']=='"'+hashlib.sha256(encoded).hexdigest()+'"'
            total+=len(encoded)
        else:
            assert encoding=='identity'
            total+=int(headers.get('content-length',len(raw)))
    ctx.close()
    return {'app_ready_ms':ms,'body_bytes':total,'encodings':encodings}
with tempfile.TemporaryDirectory(prefix='aic-asset-bench-') as tmp:
    root=Path(tmp);servers={}
    try:
        for label,binpath in [('baseline',sys.argv[1]),('candidate',sys.argv[2])]:
            directory=root/label;directory.mkdir(mode=0o700)
            assert stat.S_IMODE(directory.stat().st_mode)==0o700
            servers[label]=launch(Path(binpath),directory)
        results={label:[] for label in servers}
        with sync_playwright() as p:
            browser=p.chromium.launch(args=['--no-sandbox'])
            for _ in range(5):
                for label,(_,url) in servers.items():results[label].append(sample(browser,label,url))
            browser.close()
        print(json.dumps({'method':'actual Rust loopback server, synthetic local sign-in, 390px Chromium, 4x CPU, 50ms latency, 200000B/s download, five alternating cold contexts','samples':results,'median_ms':{k:statistics.median(x['app_ready_ms'] for x in v) for k,v in results.items()}},indent=2),flush=True)
    finally:
        for proc,_ in servers.values():
            proc.terminate()
            try:proc.wait(timeout=10)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
