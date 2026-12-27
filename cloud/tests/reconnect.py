"""Actual loopback relay outage/restart, local process cleanup and no replay.
All paths, devices, credentials and approved commands are synthetic fixtures.
"""
import http.client, json, os, pathlib, re, secrets, socket, subprocess, tempfile, time, urllib.request, urllib.error, base64
BIN=pathlib.Path(__file__).resolve().parents[1]/'target/debug'
owner=secrets.token_urlsafe(32)
HTTP=urllib.request.build_opener(urllib.request.ProxyHandler({}))
session=None; seq=0; protocol='2025-11-25'
processes=[]; logs=[]
def check(label,cond):
    assert cond,label
    print('PASS',label,flush=True)
def poll(fn,timeout=18):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        result=fn()
        if result:return result
        time.sleep(.05)
    raise AssertionError('expected state did not appear')
def request(path,body=None,auth=owner,mcp=False):
    headers={'Content-Type':'application/json'}
    if auth:headers['Authorization']='Bearer '+auth
    if mcp:
        headers['Accept']='application/json, text/event-stream'
        if session:headers['Mcp-Session-Id']=session
        if body.get('method')!='initialize':headers['MCP-Protocol-Version']=protocol
    req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
    try:r=HTTP.open(req,timeout=10)
    except urllib.error.HTTPError as e:r=e
    with r:
        raw=r.read().decode();h=r.headers
        if raw.startswith(('event:','data:')):
            rows=[json.loads(x[5:].strip()) for x in raw.splitlines() if x.startswith('data:')]
            value=next((v for v in reversed(rows) if 'result' in v or 'error' in v),{})
        else:
            try:value=json.loads(raw) if raw else {}
            except ValueError:value={'text':raw}
        return r.status,value,h
def rpc(name,params):
    global seq,session,protocol
    seq+=1
    st,b,h=request('/mcp',{'jsonrpc':'2.0','id':seq,'method':name,'params':params},mcp=True)
    assert st==200 and 'result' in b,(st,b)
    if h.get('Mcp-Session-Id'):session=h['Mcp-Session-Id']
    if name=='initialize':protocol=b['result']['protocolVersion']
    return b['result']
def init():
    global session,protocol
    session=None;protocol='2025-11-25'
    rpc('initialize',{'protocolVersion':protocol,'capabilities':{},'clientInfo':{'name':'reconnect-fixture','version':'1.0'}})
    request('/mcp',{'jsonrpc':'2.0','method':'notifications/initialized'},mcp=True)
def tool(name,arguments):
    return rpc('tools/call',{'name':name,'arguments':arguments})
def call(name,arguments):
    out=tool(name,arguments);cid=out.get('structuredContent',{}).get('call_id')
    if cid and name!='get_tool_result':
        def result():
            r=tool('get_tool_result',{'call_id':cid})['structuredContent']
            return r.get('result')
        return poll(result)
    return out
def device_online(device):
    st,b,_=request('/devices')
    return st==200 and any(d['id']==device and d['status']=='online' for d in b)
def launch(name,args,marker,env={}):
    log=lab/(name+'-'+str(len(processes))+'.log')
    handle=log.open('w')
    p=subprocess.Popen([str(BIN/name),*args],env={**os.environ,**env},stdout=handle,stderr=subprocess.STDOUT,text=True)
    processes.append(p);logs.append(handle)
    try:
        def target():
            assert p.poll() is None,log.read_text()
            value=log.read_text()
            return value if marker in value else None
        text=poll(target)
    except BaseException:
        raise
    return p,log,text
def server_start():
    return launch('server',[addr,str(db)],'isolated preview',{'AIC_TEST_OWNER_TOKEN':owner})[0]
def agent_start(expect):
    return launch('agent',args,expect)
with tempfile.TemporaryDirectory(prefix='aic-reconnect-') as td:
    lab=pathlib.Path(td);root=lab/'allowed';root.mkdir();(root/'text.txt').write_text('first\nsecond\n')
    db=lab/'relay.db';state=lab/'state'
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));addr='127.0.0.1:'+str(sock.getsockname()[1])
    base='http://'+addr
    marker_cmd="printf 'once\\n' >> reconnect-marker.txt; sleep 30"
    args=[base,str(root),'reconnect-agent','--state-dir',str(state),'--allow-command','cat','--allow-command',marker_cmd]
    try:
        server=server_start()
        agent,alog,text=agent_start('Pairing code:')
        pair=re.search(r'Pairing code: ([A-Z0-9]+)',text).group(1)
        assert request('/device/approve',{'user_code':pair})[0]==200
        poll(lambda:'Device ready' in alog.read_text())
        device=next(d['id'] for d in request('/devices')[1] if d['device_name']=='reconnect-agent')
        check('actual paired agent live',device_online(device));init()
        # Device token is a synthetic fixture; do not print it.
        cred=json.loads((state/'credential.json').read_text())
        conn=http.client.HTTPConnection('127.0.0.1',int(addr.split(':')[1]),timeout=5)
        conn.request('GET','/agent',headers={'Authorization':'Bearer '+cred['device_token'],'Upgrade':'websocket','Connection':'Upgrade','Sec-WebSocket-Key':base64.b64encode(os.urandom(16)).decode(),'Sec-WebSocket-Version':'13'})
        response=conn.getresponse();status=response.status;response.read();conn.close()
        check('authenticated duplicate WebSocket cannot take over live generation',status==409 and device_online(device))
        child=call('start_process',{'deviceId':device,'command':'cat','timeout_ms':100})['structuredContent']['pid']
        check('owned process exists before transport outage',(pathlib.Path('/proc')/str(child)).exists())
        search=call('start_search',{'deviceId':device,'path':str(root),'pattern':'text','searchType':'files'})['structuredContent']['sessionId']
        check('pre-outage search obtained real ID',bool(search))
        check('persist known config before reconnect',not call('set_config_value',{'deviceId':device,'key':'fileReadLineLimit','value':1}).get('isError'))
        deferred=tool('start_process',{'deviceId':device,'command':marker_cmd,'timeout_ms':2000})
        cid=deferred['structuredContent']['call_id']
        poll(lambda:(root/'reconnect-marker.txt').exists())
        check('mutating synthetic command began once before relay loss',(root/'reconnect-marker.txt').read_text()=='once\n')
        pid=agent.pid
        server.kill();server.wait(timeout=5)
        poll(lambda:not (pathlib.Path('/proc')/str(child)).exists())
        check('agent survived abrupt relay loss and killed old owned process',agent.poll() is None and agent.pid==pid)
        server=server_start()
        poll(lambda:device_online(device))
        check('same agent process automatically rejoins same paired device',agent.poll() is None and agent.pid==pid and alog.read_text().count('Pairing code:')==1 and alog.read_text().count('Device ready')>=2)
        init()
        check('new MCP client can read after automatic reconnect',call('read_file',{'deviceId':device,'path':'text.txt'})['content'][0]['text']=='[Reading 1 lines from start (total: 2 lines, 1 remaining)]\n\nfirst')
        check('old terminal session cannot be reused',call('read_process_output',{'deviceId':device,'pid':child}).get('isError') is True)
        check('old search session cannot be reused',call('get_more_search_results',{'deviceId':device,'sessionId':search}).get('isError') is True)
        check('no retained live session from previous generation',not call('list_sessions',{'deviceId':device})['structuredContent']['sessions'])
        out=call('get_tool_result',{'call_id':cid})['structuredContent']
        check('interrupted execution remains uncertain on durable journal and is not repeated',out['status']=='interrupted' and out['result']['isError'] is True and (root/'reconnect-marker.txt').read_text()=='once\n')
        check('actual preference kept across reconnect',call('get_config',{'deviceId':device})['structuredContent']['config']['fileReadLineLimit']==1)
        st,b,_=request('/device/disconnect',{'device_id':device})
        check('dashboard stop accepted without unnecessary reconnect',st==200 and not b.get('isError'))
        agent.wait(timeout=10)
        check('explicit shutdown exits cleanly and remains offline',agent.returncode==0 and not device_online(device))
        agent,alog,_=agent_start('Device ready')
        poll(lambda:device_online(device))
        check('explicit local restart reuses stored credential without new pairing','Pairing code:' not in alog.read_text())
        local_child=call('start_process',{'deviceId':device,'command':'cat','timeout_ms':100})['structuredContent']['pid']
        agent.terminate();agent.wait(timeout=10)
        poll(lambda:not (pathlib.Path('/proc')/str(local_child)).exists() and not device_online(device))
        check('local SIGTERM also safely cleans owned sessions',agent.returncode==0)
        agent,alog,_=agent_start('Device ready');poll(lambda:device_online(device))
        check('owner revocation accepted',request('/device/revoke',{'device_id':device})[0]==200)
        agent.wait(timeout=12)
        check('live revoked agent stops permanently without re-pairing',agent.returncode==0 and 'Pairing code:' not in alog.read_text())
        rejected=subprocess.run([str(BIN/'agent'),*args],capture_output=True,text=True,timeout=10)
        check('revoked saved credential fails closed on next local start',rejected.returncode!=0 and 'Pairing code' not in rejected.stdout)
    finally:
        for p in reversed(processes):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=6)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()

# Separate synthetic wire peer: intentionally repeats one already completed
# opaque job ID after a new connection. The actual device must not execute it.
# Standard-library WebSocket test fixture, no production endpoint or credentials.
import hashlib,struct,threading,uuid
def frame(sock,opcode,payload):
    n=len(payload)
    assert n<65536
    header=bytes([0x80|opcode,n]) if n<126 else bytes([0x80|opcode,126])+struct.pack('>H',n)
    sock.sendall(header+payload)
def readframe(stream):
    header=stream.read(2);assert len(header)==2
    opcode=header[0]&15;n=header[1]&127
    if n==126:n=struct.unpack('>H',stream.read(2))[0]
    elif n==127:n=struct.unpack('>Q',stream.read(8))[0]
    assert n<=2*1024*1024 and header[1]&128
    mask=stream.read(4);payload=stream.read(n);assert len(payload)==n
    return opcode,bytes(b^mask[i%4] for i,b in enumerate(payload))
def upgrade(listener,token):
    sock,_=listener.accept();sock.settimeout(10);stream=sock.makefile('rb')
    request_line=stream.readline();assert request_line.startswith(b'GET /agent ')
    headers={}
    while True:
        line=stream.readline();assert line
        if line==b'\r\n':break
        k,v=line.decode().split(':',1);headers[k.strip().lower()]=v.strip()
    assert headers['authorization']=='Bearer '+token
    accept=base64.b64encode(hashlib.sha1((headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
    sock.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n').encode())
    return sock,stream
def send_json(sock,value):frame(sock,1,json.dumps(value).encode())
def reply(stream):
    op,data=readframe(stream);assert op==1;return json.loads(data)
with tempfile.TemporaryDirectory(prefix='aic-dedupe-') as td, socket.socket() as listener:
    root=pathlib.Path(td)/'allowed';root.mkdir();state=pathlib.Path(td)/'state';state.mkdir(mode=0o700)
    listener.bind(('127.0.0.1',0));listener.listen(2);listener.settimeout(15)
    relay='http://127.0.0.1:'+str(listener.getsockname()[1])+'/'
    ident=str(uuid.uuid4());token=secrets.token_urlsafe(32)
    c=state/'credential.json';c.write_text(json.dumps({'relay':relay,'device_id':ident,'device_token':token}));c.chmod(0o600)
    job={'id':str(uuid.uuid4()),'tool':'write_file','args':{'path':'marker.txt','mode':'append','content':'once\n'}}
    outcomes=[];errors=[]
    def peer():
        try:
            sock,stream=upgrade(listener,token)
            with sock,stream:
                send_json(sock,{'status':'ready','device_id':ident})
                send_json(sock,job);outcomes.append(reply(stream))
                sock.shutdown(socket.SHUT_RDWR)
            sock,stream=upgrade(listener,token)
            with sock,stream:
                send_json(sock,{'status':'ready','device_id':ident})
                send_json(sock,job);outcomes.append(reply(stream))
                send_json(sock,{'id':str(uuid.uuid4()),'tool':'shutdown','args':{}});outcomes.append(reply(stream))
                frame(sock,8,struct.pack('>H',4002)+b'device shutdown')
        except BaseException as exc:errors.append(exc)
    t=threading.Thread(target=peer,daemon=True);t.start()
    agent=subprocess.Popen([str(BIN/'agent'),relay,str(root),'synthetic-wire','--state-dir',str(state),'--allow-write'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        output,err=agent.communicate(timeout=30);t.join(timeout=2)
        assert not errors,errors
        check('wire fixture used fresh transport but exact same opaque job ID',agent.returncode==0 and output.count('Device ready')==2 and len(outcomes)==3 and outcomes[0]['id']==job['id']==outcomes[1]['id'])
        check('duplicate job after reconnect explicitly denied without repeating write',not outcomes[0]['result'].get('isError') and outcomes[1]['result'].get('isError') is True and 'duplicate job ID' in outcomes[1]['result']['content'][0]['text'] and (root/'marker.txt').read_text()=='once\n')
        check('wire shutdown close stopped the device normally',not outcomes[2]['result'].get('isError') and 'Pairing code:' not in output)
    finally:
        if agent.poll() is None:agent.kill();agent.wait()
