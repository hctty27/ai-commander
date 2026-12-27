"""Real TLS server, CA verification and WSS agent reconnect tests, loopback only."""
import http.client,json,os,pathlib,re,secrets,socket,ssl,subprocess,tempfile,time,urllib.error,urllib.request
from tls_fixture import ca,leaf

BIN=pathlib.Path(__file__).resolve().parents[1]/'target/debug'
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
base='https://127.0.0.1:'+str(port());addr=base.removeprefix('https://')
owner=secrets.token_urlsafe(32);procs=[]
def check(label,cond):
    assert cond,label
    print('PASS',label,flush=True)
def req(url,*,obj=None,token=owner,context=None,mcp=False):
    h={}
    if token:h['Authorization']='Bearer '+token
    if mcp:h['Accept']='application/json, text/event-stream'
    if obj is not None:
        h['Content-Type']='application/json';data=json.dumps(obj).encode()
        if mcp and obj.get('method')!='initialize':h['MCP-Protocol-Version']='2025-11-25'
    else:data=None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context or ssl.create_default_context()))
    try:r=opener.open(urllib.request.Request(url,data=data,headers=h),timeout=10)
    except urllib.error.HTTPError as e:r=e
    with r:
        raw=r.read().decode()
        try:b=json.loads(raw) if raw else {}
        except ValueError:b={'raw':raw}
        return r.status,b,r.headers
def launch(name,args,env,marker):
    p=subprocess.Popen([str(BIN/name),*args],env={**os.environ,**env},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True);procs.append(p)
    line=p.stdout.readline();assert marker in line,line
    p.first_line=line
    return p
def tls_error(url,context=None):
    try:req(url,context=context)
    except (urllib.error.URLError,ConnectionError,ssl.SSLError,http.client.HTTPException):return True
    return False
def mcp(token,method,id=1,params=None):
    p={'jsonrpc':'2.0','method':method}
    if id is not None:p['id']=id
    if params is not None:p['params']=params
    return req(base+'/mcp',obj=p,token=token,context=context,mcp=True)

def encrypted_once(name,arguments):
    # The real relay may defer any tool call if the response exceeds its 500 ms
    # immediate window. Poll the same durable call ID, never repeat execution.
    st,b,h=mcp(owner,'tools/call',params={'name':name,'arguments':arguments})
    assert st==200 and 'result' in b,(st,b)
    result=b['result']
    cid=result.get('structuredContent',{}).get('call_id')
    if cid:
        for _ in range(100):
            st,b,_=mcp(owner,'tools/call',params={'name':'get_tool_result','arguments':{'call_id':cid}})
            assert st==200 and 'result' in b,(st,b)
            state=b['result'].get('structuredContent',{})
            if state.get('result') is not None:
                assert state['status']=='completed',state
                result=state['result']
                break
            time.sleep(.05)
        else:raise AssertionError('encrypted deferred read did not finish')
    assert not result.get('isError'),result
    return result,cid

def read_encrypted_once(device_id):
    return encrypted_once('read_file',{'deviceId':device_id,'path':'fixture.txt'})[0]
with tempfile.TemporaryDirectory(prefix='aic-tls-') as td:
    root=pathlib.Path(td);ca_cert,ca_key=ca(root);cert,key=leaf(root,ca_cert,ca_key)
    wrong_ca,_=ca(root,'wrong-ca')
    wrong_cert,wrong_key=leaf(root,ca_cert,ca_key,'wrong-host',san='DNS:localhost')
    context=ssl.create_default_context(cafile=str(ca_cert))
    db=root/'relay.db';files=root/'files';files.mkdir();(files/'fixture.txt').write_text('encrypted Rust agent fixture')
    state=root/'agent-state'
    env={'AIC_TEST_OWNER_TOKEN':owner,'AIC_TLS_CERT':str(cert),'AIC_TLS_KEY':str(key)}
    agent_env={'AIC_TLS_CA':str(ca_cert)}
    deferred_command="sleep 0.8; printf 'encrypted deferred command\\n'"
    args=[base,str(files),'TLS-agent','--state-dir',str(state),'--allow-command',deferred_command]
    try:
        incomplete={**os.environ,'AIC_TEST_OWNER_TOKEN':owner,'AIC_TLS_CERT':str(cert)};incomplete.pop('AIC_TLS_KEY',None)
        r=subprocess.run([str(BIN/'server'),'127.0.0.1:0'],env=incomplete,capture_output=True,timeout=6)
        check('partial server TLS configuration refuses startup',r.returncode!=0 and b'both TLS' in r.stderr)
        key.chmod(0o644)
        r=subprocess.run([str(BIN/'server'),'127.0.0.1:0'],env={**os.environ,**env},capture_output=True,timeout=6)
        check('non-private server key rejected',r.returncode!=0 and b'private key' in r.stderr)
        key.chmod(0o600)
        r=subprocess.run([str(BIN/'server'),'127.0.0.1:0'],env={**os.environ,**env,'AIC_TLS_KEY':str(wrong_key)},capture_output=True,timeout=6)
        check('certificate with mismatched private key cannot start TLS listener',r.returncode!=0)
        server=launch('server',[addr,str(db)],env,'HTTPS/WSS')
        st,b,h=req(base+'/',context=context)
        check('actual trusted HTTPS dashboard served',st==200 and 'AI Commander' in b['raw'])
        check('server certificate not trusted without configured CA',tls_error(base+'/'))
        check('TLS listener rejects cleartext HTTP without downgrade',tls_error('http://'+addr+'/'))
        wrong_context=ssl.create_default_context(cafile=str(wrong_ca))
        check('wrong trust anchor cannot access HTTPS server',tls_error(base+'/',wrong_context))
        r=subprocess.run([str(BIN/'agent'),*args],env={**os.environ,'AIC_TLS_CA':str(wrong_ca)},capture_output=True,timeout=10)
        check('agent rejects wrong CA before device pairing',r.returncode!=0 and b'Pairing code' not in r.stdout)
        r=subprocess.run([str(BIN/'agent'),'http://'+addr,*args[1:]],env={**os.environ,**agent_env},capture_output=True,timeout=8)
        check('agent with explicit CA refuses plaintext fallback',r.returncode!=0 and b'no plaintext fallback' in r.stderr)
        agent=launch('agent',args,agent_env,'Pairing code:')
        pair=re.search(r'Pairing code: ([A-Z0-9]+)',agent.first_line).group(1)
        assert req(base+'/device/approve',obj={'user_code':pair},context=context)[0]==200
        line=agent.stdout.readline();assert 'Device ready' in line,line
        d=next(x for x in req(base+'/devices',context=context)[1] if x['device_name']=='TLS-agent')
        check('actual Rust agent is online over WSS after HTTPS pairing',d['status']=='online')
        assert mcp(owner,'initialize',params={'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'tls-fixture','version':'1'}})[0]==200
        mcp(owner,'notifications/initialized',id=None)
        check('HTTPS MCP read through encrypted WSS agent',read_encrypted_once(d['id'])['content'][0]['text']=='[Reading 1 lines from start (total: 1 lines, 0 remaining)]\n\nencrypted Rust agent fixture')
        deferred,cid=encrypted_once('start_process',{'deviceId':d['id'],'command':deferred_command,'timeout_ms':1500})
        check('encrypted deferred call polls exact durable ID without repeating command',bool(cid) and deferred['structuredContent']['status']=='finished' and 'encrypted deferred command' in deferred['content'][0]['text'])
        old_pid=agent.pid
        server.kill();server.wait(timeout=5)
        time.sleep(.25)
        check('encrypted agent survives abrupt relay outage',agent.poll() is None)
        server=launch('server',[addr,str(db)],env,'HTTPS/WSS')
        for _ in range(300):
            if any(x['id']==d['id'] and x['status']=='online' for x in req(base+'/devices',context=context)[1]):break
            time.sleep(.05)
        else:raise AssertionError('automatic WSS reconnect never became online')
        check('automatic WSS reconnect preserves same live process and identity',agent.pid==old_pid and agent.poll() is None)
        assert mcp(owner,'initialize',params={'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'tls-fixture','version':'1'}})[0]==200
        mcp(owner,'notifications/initialized',id=None)
        check('encrypted file read works after automatic WSS reconnect',read_encrypted_once(d['id'])['content'][0]['text']=='[Reading 1 lines from start (total: 1 lines, 0 remaining)]\n\nencrypted Rust agent fixture')
        # Device grant remains on disk. Restart with a leaf signed by the same
        # trusted CA but for a different host; WSS must independently verify.
        agent.terminate();agent.wait(timeout=5);server.terminate();server.wait(timeout=5)
        bad_env={**env,'AIC_TLS_CERT':str(wrong_cert),'AIC_TLS_KEY':str(wrong_key)}
        server=launch('server',[addr,str(db)],bad_env,'HTTPS/WSS')
        check('trusted CA does not bypass certificate hostname verification',tls_error(base+'/',context))
        r=subprocess.run([str(BIN/'agent'),*args],env={**os.environ,**agent_env},capture_output=True,timeout=10)
        check('saved credential WSS reconnect rejects wrong hostname certificate',r.returncode!=0 and b'Device ready' not in r.stdout and b'Pairing code' not in r.stdout)
        server.terminate();server.wait(timeout=5)
        server=launch('server',[addr,str(db)],env,'HTTPS/WSS')
        r=subprocess.run([str(BIN/'agent'),*args],env={**os.environ,'AIC_TLS_CA':str(wrong_ca)},capture_output=True,timeout=10)
        check('saved credential WSS reconnect rejects wrong trust anchor',r.returncode!=0 and b'Device ready' not in r.stdout and b'Pairing code' not in r.stdout)
        agent=launch('agent',args,agent_env,'Device ready')
        check('trusted WSS reconnect preserves existing device identity',next(x for x in req(base+'/devices',context=context)[1] if x['id']==d['id'])['status']=='online')
        check('encrypted file read works after service and agent reconnect',read_encrypted_once(d['id'])['content'][0]['text']=='[Reading 1 lines from start (total: 1 lines, 0 remaining)]\n\nencrypted Rust agent fixture')
        # A named HTTPS origin is separately authorized locally. The fixture
        # uses DNS:localhost and binds only to 127.0.0.1.
        agent.terminate();agent.wait(timeout=5);server.terminate();server.wait(timeout=5)
        named='https://localhost:'+addr.split(':')[-1]
        server=launch('server',[addr,str(db)],bad_env,'HTTPS/WSS')
        check('named HTTPS fixture certificate validates DNS SAN',req(named+'/',context=context)[0]==200)
        nstate=root/'named-state'
        narg=[named,str(files),'named-agent','--state-dir',str(nstate)]
        def reject(args,expected,extra_env={}):
            r=subprocess.run([str(BIN/'agent'),*args],env={**os.environ,**agent_env,**extra_env},capture_output=True,timeout=10)
            return r.returncode!=0 and b'Pairing code' not in r.stdout and expected in r.stderr
        check('named HTTPS refused without explicit local opt-in',reject(narg,b'--allow-remote-https') and not nstate.exists())
        check('command value cannot grant remote opt-in',reject(narg+['--allow-command','--allow-remote-https'],b'--allow-remote-https') and not nstate.exists())
        check('named HTTP refused even with explicit opt-in',reject(['http://'+named.removeprefix('https://'),*narg[1:],'--allow-remote-https'],b'HTTPS') and not nstate.exists())
        for variant in [named+'/../',named+'?x=1',named+'#x',named.replace('localhost','LOCALHOST'),named.replace('localhost','user@localhost'),named.replace('localhost','192.0.2.1')]:
            check('noncanonical or unsafe named origin refused: '+variant,reject([variant,*narg[1:],'--allow-remote-https'],b'relay') and not nstate.exists())
        check('credential cannot cross from literal IP to named origin',reject([named,*args[1:],'--allow-remote-https'],b'credential bound to another relay'))
        narg.append('--allow-remote-https')
        check('named origin refuses wrong CA before pairing',reject(narg,b'request',{'AIC_TLS_CA':str(wrong_ca)}))
        agent=launch('agent',narg,agent_env,'Pairing code:')
        pair=re.search(r'Pairing code: ([A-Z0-9]+)',agent.first_line).group(1)
        assert req(named+'/device/approve',obj={'user_code':pair},context=context)[0]==200
        assert 'Device ready' in agent.stdout.readline()
        nd=next(x for x in req(named+'/devices',context=context)[1] if x['device_name']=='named-agent')
        check('locally opted-in named HTTPS pairs and becomes online over WSS',nd['status']=='online')
        agent.terminate();agent.wait(timeout=5);server.terminate();server.wait(timeout=5)
        server=launch('server',[addr,str(db)],env,'HTTPS/WSS')
        r=subprocess.run([str(BIN/'agent'),*narg],env={**os.environ,**agent_env},capture_output=True,timeout=10)
        check('named saved credential WSS rejects IP-only SAN',r.returncode!=0 and b'Device ready' not in r.stdout and b'Pairing code' not in r.stdout)
        server.terminate();server.wait(timeout=5)
        server=launch('server',[addr,str(db)],bad_env,'HTTPS/WSS')
        agent=launch('agent',narg,agent_env,'Device ready')
        check('named HTTPS reconnect keeps device identity',any(x['id']==nd['id'] and x['status']=='online' for x in req(named+'/devices',context=context)[1]))
        agent.terminate();agent.wait(timeout=5)
        secret_file=nstate/'credential.json';original=secret_file.read_bytes()
        logout_args=['logout',named,str(files),'--state-dir',str(nstate)]
        check('named logout requires explicit remote opt-in',reject(logout_args,b'--allow-remote-https') and secret_file.read_bytes()==original)
        logout_args.append('--allow-remote-https')
        check('named logout wrong trust anchor retains credential',reject(logout_args,b'not confirmed',{'AIC_TLS_CA':str(wrong_ca)}) and secret_file.read_bytes()==original)
        server.terminate();server.wait(timeout=5)
        server=launch('server',[addr,str(db)],env,'HTTPS/WSS')
        check('named logout IP-only SAN mismatch retains credential',reject(logout_args,b'not confirmed') and secret_file.read_bytes()==original)
        server.terminate();server.wait(timeout=5)
        server=launch('server',[addr,str(db)],bad_env,'HTTPS/WSS')
        r=subprocess.run([str(BIN/'agent'),*logout_args],env={**os.environ,**agent_env},capture_output=True,timeout=10)
        check('actual named TLS logout revokes device and removes credential',r.returncode==0 and not secret_file.exists() and not any(x['id']==nd['id'] for x in req(named+'/devices',context=context)[1]))

    finally:
        for p in reversed(procs):
            if p.poll() is None:p.terminate();p.wait(timeout=5)
