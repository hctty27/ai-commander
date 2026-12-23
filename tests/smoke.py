import json, os, pathlib, secrets, subprocess, tempfile, time, urllib.request, urllib.error, uuid, re, hashlib, base64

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

def call(name,arguments): return rpc('tools/call',{'name':name,'arguments':arguments})

try:
  with tempfile.TemporaryDirectory(prefix='aic-test-') as td:
    root=pathlib.Path(td)/'allowed';root.mkdir();(root/'fixture.txt').write_text('AI Commander fixture\nsecond line\n');(pathlib.Path(td)/'outside.txt').write_text('not authorized');(root/'escape').symlink_to(pathlib.Path(td)/'outside.txt')
    dbpath=str(pathlib.Path(td)/'relay.db'); statepath=str(pathlib.Path(td)/'agent-state')
    server=subprocess.Popen([str(BIN/'server'),'127.0.0.1:0',dbpath],env={**os.environ,'AIC_TEST_OWNER_TOKEN':secret},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=server.stdout.readline();match=re.search(r'127\.0\.0\.1:\d+',line);assert match,line;base='http://'+match.group(0)
    st,_,_=req('/mcp',{'jsonrpc':'2.0','id':1,'method':'tools/list'},None,True);check('unauthenticated MCP denied',st==401)
    verifier=secrets.token_urlsafe(32);challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    st,p,_=req('/device/start',{'name':'negative-test','code_challenge':challenge});assert st==200
    check('unauthenticated approval denied',req('/device/approve',{'user_code':p['user_code']})[0]==401)
    check('unapproved pairing denied',req('/device/poll',{'device_code':p['device_code'],'code_verifier':verifier})[0]==409)
    check('wrong PKCE proof denied',req('/device/poll',{'device_code':p['device_code'],'code_verifier':'wrong'})[0]==403)
    assert req('/device/approve',{'user_code':p['user_code']},secret)[0]==200
    st,unconnected,_=req('/device/poll',{'device_code':p['device_code'],'code_verifier':verifier});assert st==200
    check('one-time pairing code cannot be replayed',req('/device/poll',{'device_code':p['device_code'],'code_verifier':verifier})[0]==404)
    check('device token cannot authenticate MCP owner',req('/mcp',{'jsonrpc':'2.0','id':1,'method':'tools/list'},unconnected['device_token'],True)[0]==401)
    agent_args=[str(BIN/'agent'),base,str(root),'synthetic-agent','--allow-write','--allow-command',"printf 'approved command\\n'",'--allow-command','cat','--state-dir',statepath]
    agent=subprocess.Popen(agent_args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=agent.stdout.readline();m=re.search(r'Pairing code: ([A-Z0-9]+)',line);assert m,line
    assert req('/device/approve',{'user_code':m.group(1)},secret)[0]==200
    line=agent.stdout.readline();assert 'Device ready' in line,line
    ds=req('/devices',None,secret)[1]; dev=next(d for d in ds if d['device_name']=='synthetic-agent');check('actual agent websocket online',dev['status']=='online');device=dev['id']
    rpc('initialize',{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'smoke-client','version':'1.0'}})
    req('/mcp',{'jsonrpc':'2.0','method':'notifications/initialized'},secret,True)
    tools=rpc('tools/list')['tools'];names={t['name'] for t in tools};check('official SDK exposes implemented MCP tools only','read_file' in names and 'start_process' in names and 'kill_process' not in names)
    a={'deviceId':device,'path':'fixture.txt'};res=call('read_file',a);check('real MCP round trip read',res['content'][0]['text']=='AI Commander fixture\nsecond line')
    res=call('read_file',{**a,'offset':-1,'length':0});check('negative offset matches tail',res['content'][0]['text']=='second line')
    for path in ('../outside.txt',str(pathlib.Path(td)/'outside.txt'),'escape'):
        check('path escape rejected: '+pathlib.Path(path).name,call('read_file',{**a,'path':path}).get('isError') is True)
    check('wrong/offline device rejected',call('read_file',{**a,'deviceId':unconnected['device_id']}).get('isError') is True)
    check('create directory via MCP',not call('create_directory',{'deviceId':device,'path':'sub'}).get('isError'))
    check('write file via MCP',not call('write_file',{'deviceId':device,'path':'sub/new.txt','content':'hello'}).get('isError'))
    check('append via MCP',not call('write_file',{'deviceId':device,'path':'sub/new.txt','content':' world','mode':'append'}).get('isError'))
    check('exact edit via MCP',not call('edit_block',{'deviceId':device,'file_path':'sub/new.txt','old_string':'world','new_string':'Rust'}).get('isError'))
    check('mismatched edit refused',call('edit_block',{'deviceId':device,'file_path':'sub/new.txt','old_string':'hello','new_string':'bad','expected_replacements':2}).get('isError') is True)
    check('move file via MCP',not call('move_file',{'deviceId':device,'source':'sub/new.txt','destination':'moved.txt'}).get('isError'))
    check('write/edit/move data integrity',(root/'moved.txt').read_text()=='hello Rust' and not (root/'sub/new.txt').exists())
    check('write path escape denied',call('write_file',{'deviceId':device,'path':'../outside.txt','content':'bad'}).get('isError') is True and (pathlib.Path(td)/'outside.txt').read_text()=='not authorized')
    check('write through external symlink denied',call('write_file',{'deviceId':device,'path':'escape','content':'bad','mode':'append'}).get('isError') is True and (pathlib.Path(td)/'outside.txt').read_text()=='not authorized')

    check('unapproved process command rejected',call('start_process',{'deviceId':device,'command':'echo unapproved','timeout_ms':100}).get('isError') is True)
    p=call('start_process',{'deviceId':device,'command':"printf 'approved command\\n'",'timeout_ms':100});pr=json.loads(p['content'][0]['text']);check('locally preapproved command executed',pr['output']=='approved command')
    cat=call('start_process',{'deviceId':device,'command':'cat','timeout_ms':100});catpid=json.loads(cat['content'][0]['text'])['pid']
    echo=call('interact_with_process',{'deviceId':device,'pid':catpid,'input':'test-session','timeout_ms':100});check('interactive process session returns output',json.loads(echo['content'][0]['text'])['output']=='test-session')
    check('list owned sessions',any(x['pid']==catpid for x in json.loads(call('list_sessions',{'deviceId':device})['content'][0]['text'])))
    check('invalid pid denied',call('force_terminate',{'deviceId':device,'pid':0}).get('isError') is True)
    check('terminate owned process session',not call('force_terminate',{'deviceId':device,'pid':catpid}).get('isError'))
    sr=call('start_search',{'deviceId':device,'path':'.','pattern':'hello Rust','searchType':'content','literalSearch':True,'contextLines':0});sid=sr['structuredContent']['sessionId']
    for _ in range(30):
        page=call('get_more_search_results',{'deviceId':device,'sessionId':sid,'offset':0,'length':10})
        if page['structuredContent']['isComplete']: break
        time.sleep(.05)
    check('real asynchronous content search finds moved file',page['structuredContent']['isComplete'] and 'moved.txt:1 - hello Rust' in page['content'][0]['text'])
    check('search appears in agent session list',sid in call('list_searches',{'deviceId':device})['content'][0]['text'])
    check('stop search control accepted',not call('stop_search',{'deviceId':device,'sessionId':sid}).get('isError'))
    check('search path escape rejected',call('start_search',{'deviceId':device,'path':'..','pattern':'outside','searchType':'files'}).get('isError') is True)
    check('agent credential private',(pathlib.Path(statepath)/'credential.json').stat().st_mode & 0o777==0o600)
    check('database private',pathlib.Path(dbpath).stat().st_mode & 0o777==0o600)
    agent.terminate();agent.wait(timeout=5);server.terminate();server.wait(timeout=5)
    bind=base.removeprefix('http://');server=subprocess.Popen([str(BIN/'server'),bind,dbpath],env={**os.environ,'AIC_TEST_OWNER_TOKEN':secret},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=server.stdout.readline();assert 'isolated preview' in line,line
    session=None;protocol='2025-11-25'
    check('pairing identity survives relay restart',any(d['id']==device and d['status']=='offline' for d in req('/devices',None,secret)[1]))
    agent=subprocess.Popen(agent_args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=agent.stdout.readline();check('agent reconnects with saved device credential without pairing','Device ready' in line)
    rpc('initialize',{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'smoke-client','version':'1.0'}})
    req('/mcp',{'jsonrpc':'2.0','method':'notifications/initialized'},secret,True)
    check('MCP roundtrip works across both process restarts',call('read_file',a)['content'][0]['text']=='AI Commander fixture\nsecond line')
    check('revocation requires owner',req('/device/revoke',{'device_id':device})[0]==401)
    check('owner revokes device',req('/device/revoke',{'device_id':device},secret)[0]==200)
    agent.wait(timeout=15);check('revocation terminates transport',agent.returncode==0)
    check('revoked device inaccessible',call('read_file',a).get('isError') is True)
    audit=req('/audit',None,secret)[1];check('audit contains completed read and revocation',any(x['event']=='tool_call' and x['outcome']=='completed' for x in audit) and any(x['event']=='device_revoke' for x in audit))
    auditj=json.dumps(audit);check('audit does not expose file content or credentials','AI Commander fixture' not in auditj and secret not in auditj and unconnected['device_token'] not in auditj)
    server.terminate();server.wait(timeout=5)
    server=subprocess.Popen([str(BIN/'server'),bind,dbpath],env={**os.environ,'AIC_TEST_OWNER_TOKEN':secret},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=server.stdout.readline();assert 'isolated preview' in line,line
    check('revocation survives SQLite restart',not any(d['id']==device for d in req('/devices',None,secret)[1]))
    agent=subprocess.Popen(agent_args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True);agent.wait(timeout=15);check('revoked saved credential cannot reconnect',agent.returncode!=0 and 'Pairing code' not in agent.stdout.read())
finally:
  for p in (agent,server):
    if p and p.poll() is None:
        p.terminate()
        try:p.wait(timeout=5)
        except subprocess.TimeoutExpired:p.kill();p.wait()
