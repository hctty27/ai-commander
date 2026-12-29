import json, os, pathlib, secrets, subprocess, tempfile, time, urllib.request, urllib.error, uuid, re, hashlib, base64, zipfile, sqlite3

BIN=pathlib.Path(__file__).resolve().parents[1]/'target'/'debug'
HTTP=urllib.request.build_opener(urllib.request.ProxyHandler({}))
secret=secrets.token_urlsafe(32)
server=None; agent=None
base=None; session=None; protocol='2025-11-25'; counter=0

def req(path,data=None,token=None,mcp=False):
    headers={'Content-Type':'application/json'}
    if token is not None: headers['Authorization']='Bearer '+token
    if mcp:
        headers['Accept']='application/json, text/event-stream'
        if session: headers['Mcp-Session-Id']=session
        if path=='/mcp' and data.get('method')!='initialize': headers['MCP-Protocol-Version']=protocol
    r=urllib.request.Request(base+path,data=None if data is None else json.dumps(data).encode(),headers=headers)
    try: resp=HTTP.open(r,timeout=20)
    except urllib.error.HTTPError as e: resp=e
    with resp:
        raw=resp.read().decode(); hdr=resp.headers; status=resp.status
    if raw.startswith('event:') or raw.startswith('data:'):
        vals=[json.loads(x[5:].strip()) for x in raw.splitlines() if x.startswith('data:')]
        body=next((v for v in reversed(vals) if 'result' in v or 'error' in v),{})
    else:
        try: body=json.loads(raw) if raw else {}
        except ValueError: body={'raw':raw}
    return status,body,hdr

def rpc(method,params=None,token=secret):
    global counter,session,protocol
    counter+=1; payload={'jsonrpc':'2.0','id':counter,'method':method}
    if params is not None: payload['params']=params
    st,b,h=req('/mcp',payload,token,mcp=True)
    if h.get('Mcp-Session-Id'):session=h['Mcp-Session-Id']
    if method=='initialize' and st==200: protocol=b['result']['protocolVersion']
    assert st==200 and 'result' in b,(st,b)
    return b['result']

def check(label,cond):
    assert cond,label
    print('PASS',label,flush=True)

def call(name,arguments):
    res=rpc('tools/call',{'name':name,'arguments':arguments})
    meta=res.get('structuredContent',{})
    if name!='get_tool_result' and meta.get('call_id'):
        for _ in range(100):
            result=rpc('tools/call',{'name':'get_tool_result','arguments':{'call_id':meta['call_id']}})
            m=result.get('structuredContent',{})
            if m.get('result') is not None:return m['result']
            time.sleep(.1)
        raise AssertionError('call did not finish')
    return res


import sys
mode=sys.argv[1]
assert mode in ('baseline','candidate')
cases=json.loads((pathlib.Path(__file__).parent/'utf16_write_cases.json').read_text())
gold={r['name']:r for r in json.loads((pathlib.Path(__file__).parent/'utf16_write_baseline.json').read_text())}
def source(c):
    if 'raw' in c:return bytes.fromhex(c['raw'])
    text='a'*c['repeat'] if 'repeat' in c else c['initial']
    if c['enc']=='utf16':return b'\xff\xfe'+text.encode('utf-16-le')
    if c['enc']=='utf8bom':return b'\xef\xbb\xbf'+text.encode()
    return text.encode()
def mcp(name,**kw):return call(name,{'deviceId':device,**kw})
def operation(c, path):
    if c['op']=='edit':return mcp('edit_block',file_path=path,old_string=c['old'],new_string=c['content'],expected_replacements=c.get('expected',1))
    return mcp('write_file',path=path,mode=c['op'],content=c['content'])
try:
  with tempfile.TemporaryDirectory(prefix='aic-utf16-native-') as td:
    p=pathlib.Path(td);root=p/'allowed';root.mkdir();outside=p/'outside.txt';outside.write_bytes(b'outside-safe')
    (root/'escape.txt').symlink_to(outside)
    server=subprocess.Popen([str(BIN/'server'),'127.0.0.1:0',str(p/'relay.db')],env={**os.environ,'AIC_TEST_OWNER_TOKEN':secret},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=server.stdout.readline();match=re.search(r'127\.0\.0\.1:\d+',line);assert match,line;base='http://'+match.group(0)
    agent=subprocess.Popen([str(BIN/'agent'),base,str(root),'utf16-synthetic','--allow-write','--state-dir',str(p/'agent-state')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=agent.stdout.readline();m=re.search(r'Pairing code: ([A-Z0-9]+)',line);assert m,line
    assert req('/device/approve',{'user_code':m.group(1)},secret)[0]==200
    line=agent.stdout.readline();assert 'Device ready' in line,line
    ds=req('/devices',None,secret)[1]; dev=next(d for d in ds if d['device_name']=='utf16-synthetic');check('real isolated paired WSS online',dev['status']=='online');device=dev['id']
    rpc('initialize',{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'utf16-probe','version':'1.0'}})
    req('/mcp',{'jsonrpc':'2.0','method':'notifications/initialized'},secret,True)
    for c in cases:
        before=source(c);f=root/(c['name']+'.txt');f.write_bytes(before);f.chmod(0o640)
        if c['name'] in ('utf16-append','utf16-edit','utf16-rewrite'):
            check(c['name']+' actual UTF16 read works',mcp('read_file',path=f.name,length=1)['content'][0]['text'].endswith('测试'))
        result=operation(c,f.name)
        after=f.read_bytes();err=bool(result.get('isError'))
        print('NATIVE_ACTUAL',json.dumps(dict(name=c['name'],before=len(before),after=len(after),sha=hashlib.sha256(after).hexdigest(),short_hex=after.hex() if len(after)<100 else None,changed=before!=after,error=err,text=result.get('content',[{}])[0].get('text','')[:220]),ensure_ascii=True),flush=True)
        if c['name'] in ('utf8-append','utf8-bom-append'):
            check(c['name'],not err and after==before+c['content'].encode())
        elif c['name'] in ('utf8-edit','utf8-bom-edit'):
            check(c['name'],not err and after==before.replace(c['old'].encode(),c['content'].encode()))
        elif c['op']=='rewrite':
            check(c['name']+' explicit rewrite contract unchanged',not err and after==c['content'].encode())
        elif mode=='candidate' and c['name'] in ('utf16-append','utf16-empty','utf16-output-exact'):
            check(c['name']+' encoded append',not err and after==before+c['content'].encode('utf-16-le'))
        elif mode=='candidate' and c['name'] in ('utf16-edit','utf16-repeat-edit','utf16-repeat-astral-edit'):
            check(c['name']+' encoded edit',not err and after==before.replace(c['old'].encode('utf-16-le'),c['content'].encode('utf-16-le')))
        else:
            check(c['name']+' refusal and no change',err and after==before)
        if c['name'] in gold:
            g=gold[c['name']]; check(c['name']+' exact historical text/error/hash',err==g['error'] and hashlib.sha256(after).hexdigest()==g['sha'] and result['content'][0]['text'][:220]==g['text'])
        if mode=='candidate' and c['name'] in ('utf16-append','utf16-edit'):
            expected=after[2:].decode('utf-16-le').replace('\r\n','\n')
            check(c['name']+' actual read after mutation',mcp('read_file',path=f.name)['content'][0]['text'].endswith('\n\n'+expected))
        check(c['name']+' permission preserved',f.stat().st_mode&0o777==0o640)
    for name in ('escape.txt','../outside.txt'):
        for op in ('append','edit'):
            check(name+' '+op+' escape refused',operation(dict(op=op,old='outside',content='bad'),name).get('isError') is True and outside.read_bytes()==b'outside-safe')
    check('no pending temporary writes',not list(root.glob('.ai-commander-*.tmp')))
    print('PASS native real isolated WSS '+mode,flush=True)
finally:
    for proc in (agent,server):
        if proc and proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=10)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
