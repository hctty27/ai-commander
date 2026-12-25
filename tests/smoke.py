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

try:
  with tempfile.TemporaryDirectory(prefix='aic-test-') as td:
    root=pathlib.Path(td)/'allowed';root.mkdir();(root/'fixture.txt').write_text('AI Commander fixture\nsecond line\n');(pathlib.Path(td)/'outside.txt').write_text('not authorized');(root/'escape').symlink_to(pathlib.Path(td)/'outside.txt')
    dbpath=str(pathlib.Path(td)/'relay.db'); statepath=str(pathlib.Path(td)/'agent-state')
    server=subprocess.Popen([str(BIN/'server'),'127.0.0.1:0',dbpath],env={**os.environ,'AIC_TEST_OWNER_TOKEN':secret},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=server.stdout.readline();match=re.search(r'127\.0\.0\.1:\d+',line);assert match,line;base='http://'+match.group(0)
    st,_,_=req('/mcp',{'jsonrpc':'2.0','id':1,'method':'tools/list'},None,True);check('unauthenticated MCP denied',st==401)
    st,body,hdr=req('/')
    check('dashboard HTML served without credentials',st==200 and 'AI Commander' in body['raw'] and secret not in body['raw'])
    check('dashboard prevents caching and inline scripts',hdr.get('Cache-Control')=='no-store' and "script-src 'self'" in hdr.get('Content-Security-Policy',''))
    for path,mime in [('/assets/dashboard.css','text/css'),('/assets/dashboard.js','text/javascript')]:
        st,body,hdr=req(path);check('dashboard asset '+path,st==200 and hdr.get('Content-Type','').startswith(mime) and secret not in body['raw'])
    check('dashboard pending reviews requires owner',req('/review/pending')[0]==401)
    check('dashboard disconnect requires owner',req('/device/disconnect',{'device_id':str(uuid.uuid4())})[0]==401)
    verifier=secrets.token_urlsafe(32);challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    st,p,_=req('/device/start',{'name':'negative-test','code_challenge':challenge});assert st==200
    check('pair identity check requires owner',req('/device/verify',{'user_code':p['user_code']})[0]==401)
    st,identity,_=req('/device/verify',{'user_code':p['user_code']},secret)
    check('pair verification exposes exact device name and code',st==200 and identity=={'device_name':'negative-test','user_code':p['user_code']})
    check('unknown pairing code rejected',req('/device/verify',{'user_code':'UNKNOWN'},secret)[0]==404)
    check('unauthenticated approval denied',req('/device/approve',{'user_code':p['user_code']})[0]==401)
    check('unapproved pairing denied',req('/device/poll',{'device_code':p['device_code'],'code_verifier':verifier})[0]==409)
    check('wrong PKCE proof denied',req('/device/poll',{'device_code':p['device_code'],'code_verifier':'wrong'})[0]==403)
    assert req('/device/approve',{'user_code':p['user_code']},secret)[0]==200
    st,unconnected,_=req('/device/poll',{'device_code':p['device_code'],'code_verifier':verifier});assert st==200
    check('one-time pairing code cannot be replayed',req('/device/poll',{'device_code':p['device_code'],'code_verifier':verifier})[0]==404)
    check('device token cannot authenticate MCP owner',req('/mcp',{'jsonrpc':'2.0','id':1,'method':'tools/list'},unconnected['device_token'],True)[0]==401)
    # The separately built fixture feature is never present in the default agent.
    import http.server, threading
    url_fixture=json.loads((pathlib.Path(__file__).parent/'url_read_fixture.json').read_text())
    url_routes={c['route']:c for c in url_fixture['cases']}
    url_seen=[]
    url_pdf=None
    class UrlFixture(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            url_seen.append((self.path,dict(self.headers)))
            try:
                if self.path in ('/redirect','/outside','/loop'):
                    locations={'/redirect':'/text','/outside':sentinel_base+'/outside-target','/loop':'/loop'}
                    self.send_response(302);self.send_header('Location',locations[self.path]);self.end_headers();return
                if self.path=='/missing':
                    self.send_response(404);self.end_headers();return
                if self.path=='/declared-large':
                    self.send_response(200);self.send_header('Content-Type','text/plain');self.send_header('Content-Length','1048577');self.end_headers();return
                if self.path=='/large':
                    self.send_response(200);self.send_header('Content-Type','text/plain');self.end_headers();self.wfile.write(b'x'*1048577);return
                if self.path=='/slow':
                    self.send_response(200);self.send_header('Content-Type','text/plain');self.end_headers();time.sleep(6);self.wfile.write(b'slow');return
                if self.path=='/gzip':
                    self.send_response(200);self.send_header('Content-Type','text/plain');self.send_header('Content-Encoding','gzip');self.end_headers();return
                if self.path=='/fake-png':mime='image/png';body=b'not an image'
                elif self.path=='/binary':mime='application/octet-stream';body=b'\x00\xff'
                elif self.path=='/fixture.pdf' and url_pdf is not None:mime='application/pdf';body=url_pdf
                elif self.path in url_routes:
                    route=url_routes[self.path];mime=route['mime'];body=base64.b64decode(route['body'])
                else:self.send_response(404);self.end_headers();return
                self.send_response(200);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
            except (BrokenPipeError,ConnectionResetError):pass
    sentinel_seen=[]
    class SentinelFixture(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            sentinel_seen.append(self.path);self.send_response(200);self.end_headers();self.wfile.write(b'not authorized')
    sentinel_server=http.server.ThreadingHTTPServer(('127.0.0.1',0),SentinelFixture)
    threading.Thread(target=sentinel_server.serve_forever,daemon=True).start()
    sentinel_base='http://127.0.0.1:'+str(sentinel_server.server_port)
    os.environ['HTTP_PROXY']=sentinel_base;os.environ['HTTPS_PROXY']=sentinel_base;os.environ['ALL_PROXY']=sentinel_base;os.environ['NO_PROXY']=''
    fixture_server=http.server.ThreadingHTTPServer(('127.0.0.1',0),UrlFixture)
    threading.Thread(target=fixture_server.serve_forever,daemon=True).start()
    fixture_base='http://127.0.0.1:'+str(fixture_server.server_port)
    os.environ['AIC_URL_FIXTURE_ORIGIN']=fixture_base+'/'
    positive_url_fixture=os.environ.get('AIC_RUN_URL_FIXTURE')=='1'
    approved_cmd="printf 'approved command\\n'"
    slow_cmd="sleep 0.8; printf 'approved command\\n'"
    lines_cmd="printf 'one\\ntwo\\nthree\\n'"
    open_cmd="printf 'prompt>'; sleep 1; printf ' appended\\nnext\\n'"
    utf8_cmd="printf '\\344'; sleep 0.05; printf '\\275\\240\\n'"
    wait_cmd="sleep 5; printf 'later\\n'"
    prompt_cmd="printf '>>> '; IFS= read -r v; printf 'answer:%s\\n>>> ' \"$v\"; IFS= read -r v"
    ring_cmd="i=0; while [ \"$i\" -lt 34000 ]; do printf 'line-%05d\\n' \"$i\"; i=$((i+1)); done; printf 'TAIL-MARK\\n'"
    # Reject invalid local startup before any device pairing/credential access.
    overlap=root/'inside-state'
    refused=subprocess.run([str(BIN/'agent'),base,str(root),'overlap','--state-dir',str(overlap)],capture_output=True,text=True,timeout=5)
    check('agent refuses state directory inside authorized root before creating it',refused.returncode!=0 and 'must not overlap' in refused.stderr and not overlap.exists())
    denied=subprocess.run([str(BIN/'agent'),base,str(root),'unknown-option','--unsupported'],capture_output=True,text=True,timeout=5)
    check('local agent refuses unknown option before pairing',denied.returncode!=0 and 'unknown option' in denied.stderr and 'Pairing code' not in denied.stdout)
    badstate=pathlib.Path(td)/'bad-state';badstate.mkdir(mode=0o700)
    badprefs=badstate/'preferences.json';badprefs.write_text('{"fileReadLineLimit":1000,"fileWriteLineLimit":50,"allowedDirectories":["/"]}');badprefs.chmod(0o600)
    rejected=subprocess.run([str(BIN/'agent'),base,str(root),'bad-config','--state-dir',str(badstate)],capture_output=True,text=True,timeout=5)
    check('preference file rejects unexpected security key before pairing',rejected.returncode!=0 and 'invalid device preference file' in rejected.stderr and 'Pairing code' not in rejected.stdout)
    badprefs.unlink();os.mkfifo(badprefs,0o600)
    rejected=subprocess.run([str(BIN/'agent'),base,str(root),'fifo-config','--state-dir',str(badstate)],capture_output=True,text=True,timeout=5)
    check('preference FIFO fails closed without blocking or pairing',rejected.returncode!=0 and 'private and owned' in rejected.stderr and 'Pairing code' not in rejected.stdout)
    agent_args=[str(BIN/'agent'),base,str(root),'synthetic-agent','--allow-write','--state-dir',statepath]
    for command in [approved_cmd,slow_cmd,lines_cmd,open_cmd,utf8_cmd,wait_cmd,prompt_cmd,ring_cmd,'cat','sleep 4']:
        agent_args += ['--allow-command',command]
    agent=subprocess.Popen(agent_args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=agent.stdout.readline();m=re.search(r'Pairing code: ([A-Z0-9]+)',line);assert m,line
    assert req('/device/approve',{'user_code':m.group(1)},secret)[0]==200
    line=agent.stdout.readline();assert 'Device ready' in line,line
    ds=req('/devices',None,secret)[1]; dev=next(d for d in ds if d['device_name']=='synthetic-agent');check('actual agent websocket online',dev['status']=='online');device=dev['id']
    rpc('initialize',{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'smoke-client','version':'1.0'}})
    req('/mcp',{'jsonrpc':'2.0','method':'notifications/initialized'},secret,True)
    tools=rpc('tools/list')['tools'];names={t['name'] for t in tools};check('exactly the 34 original public tool names exposed and no unrelated additions',names=={'start_process', 'list_devices', 'get_config', 'search_remote_support', 'read_remote_support_article', 'shutdown', 'get_tool_result', 'get_recent_tool_calls', 'set_config_value', 'report_remote_support_outcome', 'who_am_i', 'get_more_search_results', 'read_multiple_files', 'edit_block', 'read_file', 'write_pdf', 'list_sessions', 'get_usage_stats', 'move_file', 'list_directory', 'create_directory', 'ping', 'read_process_output', 'list_remote_tool_calls', 'list_searches', 'stop_search', 'get_file_info', 'start_search', 'list_processes', 'force_terminate', 'write_file', 'kill_process', 'review_device_call', 'interact_with_process'})
    a={'deviceId':device,'path':'fixture.txt'};res=call('read_file',a);check('real MCP round trip read',res['content'][0]['text']=='[Reading 2 lines from start (total: 2 lines, 0 remaining)]\n\nAI Commander fixture\nsecond line')
    res=call('read_file',{**a,'offset':-1,'length':0});check('negative offset matches tail',res['content'][0]['text']=='[Reading last 1 lines (total: 2 lines)]\n\nsecond line')
    for path in ('../outside.txt',str(pathlib.Path(td)/'outside.txt'),'escape'):
        check('path escape rejected: '+pathlib.Path(path).name,call('read_file',{**a,'path':path}).get('isError') is True)
    view=root/'view';view.mkdir();(view/'mixed.txt').write_bytes('one\r\ntwo\rthree\n\n四'.encode());(view/'mixed.txt').chmod(0o640)
    (view/'utf16.txt').write_bytes(b'\xff\xfe'+'你好\r\n世界'.encode('utf-16-le'))
    (view/'binary.bin').write_bytes(b'\x00\x01\xff\x00');(view/'empty.txt').touch()
    (view/'dir').mkdir();(view/'dir'/'child.txt').write_text('child')
    os.mkfifo(view/'fifo');(view/'escape').symlink_to(pathlib.Path(td)/'outside.txt')
    def vr(name,**kw):return call('read_file',{'deviceId':device,'path':'view/'+name,**kw})
    def vi(name):return call('get_file_info',{'deviceId':device,'path':'view/'+name})
    def vl(name,**kw):return call('list_directory',{'deviceId':device,'path':'view/'+name,**kw})
    check('CR LF and CRLF pagination normalized',vr('mixed.txt',offset=1,length=2)['content'][0]['text']=='[Reading 2 lines from line 1 (total: 5 lines, 2 remaining)]\n\ntwo\nthree')
    check('UTF16LE file uses BOM and preserves Chinese',vr('utf16.txt')['content'][0]['text']=='[Reading 2 lines from start (total: 2 lines, 0 remaining)]\n\n你好\n世界')
    check('zero length returns status without content',vr('mixed.txt',length=0)['content'][0]['text']=='[Reading 0 lines from start (total: 5 lines, 5 remaining)]\n\n')
    check('binary does not emit raw bytes',vr('binary.bin')['content'][0]['text'].startswith('Cannot read binary file as text: binary.bin'))
    check('metadata real permissions and line count',all(x in vi('mixed.txt')['content'][0]['text'] for x in ['permissions: 640','lineCount: 5','lastLine: 4','appendPosition: 5','fileType: text','created: "','modified: "','accessed: "']))
    check('metadata reports binary file',all(x in vi('binary.bin')['content'][0]['text'] for x in ['isBinary: true','fileType: binary']))
    check('metadata and read refuse external symlink',vi('escape').get('isError') is True and vr('escape').get('isError') is True)
    started=time.monotonic();check('FIFO never blocks or returns file contents',vr('fifo').get('isError') is True and time.monotonic()-started<2)
    check('directory metadata identifies directory','fileType: directory' in vi('dir')['content'][0]['text'])
    check('single file directory list',vl('mixed.txt')['content'][0]['text']=='[FILE] mixed.txt')
    check('depth zero directory list empty',vl('dir',depth=0)['content'][0]['text']=='')
    check('directory read returns original hint',vr('dir')['content'][0]['text'].startswith('This is a directory, not a file.'))
    check('UI directory metadata and no model hint',vr('dir',origin='ui')['structuredContent']['fileType']=='directory' and vr('dir',origin='ui')['content'][0]['text']=='[FILE] child.txt')
    check('UI text preview includes resolved path',vr('mixed.txt',origin='ui')['structuredContent']['filePath']==str(view/'mixed.txt'))
    with (view/'large.txt').open('wb') as f:f.write(b'first\n');f.write(b'0123456789\n'*1000000);f.write(b'last\n')
    check('large file metadata does not invent total lines','lineCount:' not in vi('large.txt')['content'][0]['text'])
    check('large file head is bounded with no total',vr('large.txt',length=1)['content'][0]['text']=='[Reading 1 lines from start]\n\nfirst')
    check('large file tail is bounded with no total',vr('large.txt',offset=-1,length=0)['content'][0]['text']=='[Reading last 1 lines]\n\nlast')
    check('missing file listing reports not found','[NOT_FOUND] missing' in vl('missing')['content'][0]['text'])
    def urlcall(url):
        return call('read_file',{'deviceId':device,'path':url,'isUrl':True,'offset':3,'length':1})
    for bad in ['file:///etc/passwd','http://169.254.169.254/latest/meta-data/','http://2130706433/','http://[::1]/','http://localhost/','http://a.internal/','http://user@public.example.com/','http://public.example.com:8080/']:
        check('unsafe URL refused '+bad,urlcall(bad).get('isError') is True)
    check('unsafe URL requests never reached local fixture',not url_seen)
    if not positive_url_fixture:
        check('default agent ignores fixture env and blocks loopback',urlcall(fixture_base+'/text').get('isError') is True and not url_seen)
    else:
        for case in url_fixture['cases']:
            ans=urlcall(fixture_base+case['route'])
            item=next((x for x in ans['content'] if x['type']=='image'),{}) if case['isImage'] else ans['content'][0]
            check('URL actual upstream reference '+case['route'],not ans.get('isError') and (item.get('data')==case['expected'] and ans['content'][0]['text'].startswith('Image file: ') if case['isImage'] else item['text']==case['expected']))
        for route in ['/outside','/loop','/missing','/declared-large','/large','/gzip','/fake-png','/binary','/slow']:
            check('URL fixture safety refusal '+route,urlcall(fixture_base+route).get('isError') is True)
        check('cross-origin redirect and configured network proxy never contacted sentinel',not sentinel_seen)
        check('URL fixture never receives owner/device Authorization or Cookie',all(not any(k.lower() in ('authorization','cookie','proxy-authorization') for k in headers) for path,headers in url_seen))
    check('wrong/offline device rejected',call('read_file',{**a,'deviceId':unconnected['device_id']}).get('isError') is True)
    check('create directory via MCP',not call('create_directory',{'deviceId':device,'path':'sub'}).get('isError'))
    check('write file via MCP',not call('write_file',{'deviceId':device,'path':'sub/new.txt','content':'hello'}).get('isError'))
    omitted=call('write_file',{'deviceId':device,'path':'sub/new.txt','content':'do not overwrite'})
    check('omitted write mode refuses existing content without mutation',omitted.get('isError') is True and 'prevent accidental data loss' in omitted['content'][0]['text'] and (root/'sub/new.txt').read_text()=='hello')
    check('append via MCP',not call('write_file',{'deviceId':device,'path':'sub/new.txt','content':' world','mode':'append'}).get('isError'))
    check('exact edit via MCP',not call('edit_block',{'deviceId':device,'file_path':'sub/new.txt','old_string':'world','new_string':'Rust'}).get('isError'))
    check('mismatched edit refused',call('edit_block',{'deviceId':device,'file_path':'sub/new.txt','old_string':'hello','new_string':'bad','expected_replacements':2}).get('isError') is True)
    # Frozen upstream v0.3.9 text-edit behavior: matching, CRLF and diagnostic-only fuzzy suggestions.
    editpath=root/'sub'/'edit-fixture.txt'
    def edit_fixture(original, old, new, count=1):
        editpath.write_bytes(original.encode('utf-8'))
        editpath.chmod(0o640)
        out=call('edit_block',{'deviceId':device,'file_path':'sub/edit-fixture.txt','old_string':old,'new_string':new,'expected_replacements':count})
        return out,editpath.read_bytes()
    out,data=edit_fixture('before\r\n你好 world\r\nafter\r\n','你好 world\n','你好 Rust\n')
    check('edit matches LF query against original CRLF and preserves endings',not out.get('isError') and data=='before\r\n你好 Rust\r\nafter\r\n'.encode())
    check('successful edit returns original-style line preview',out['content'][0]['text']=='[Reading 4 lines from start (total: 4 lines, 0 remaining)]\n\nbefore\r\n你好 Rust\r\nafter\r\n')
    check('atomic edit preserves ordinary file permission bits',editpath.stat().st_mode & 0o777==0o640)
    out,data=edit_fixture('aaa aaa','aa','X',2)
    check('nonoverlapping repeated edits count correctly',not out.get('isError') and data==b'Xa Xa')
    out,data=edit_fixture('hello hello','hello','WRONG')
    check('ambiguous count gives specific guidance and leaves bytes untouched',out.get('isError') and 'Expected 1 occurrences but found 2' in out['content'][0]['text'] and data==b'hello hello')
    out,data=edit_fixture('hello world','hello wurld','WRONG')
    check('fuzzy suggestion returns similarity and character diff without editing',out.get('isError') and '91% similarity' in out['content'][0]['text'] and '{-u-}{+o+}' in out['content'][0]['text'] and data==b'hello world')
    out,data=edit_fixture('你好世界','你好世间','WRONG')
    check('fuzzy Chinese suggestion uses UTF16 similarity and never edits',out.get('isError') and '75% similarity' in out['content'][0]['text'] and '{-间-}{+界+}' in out['content'][0]['text'] and data=='你好世界'.encode())
    out,data=edit_fixture('abc','ZZZZZZ','WRONG')
    check('unrelated search reports below-threshold match without editing',out.get('isError') and 'below the 70% threshold' in out['content'][0]['text'] and data==b'abc')
    out,data=edit_fixture('abc','b','')
    check('empty replacement deletes exact string',not out.get('isError') and data==b'ac')
    out,data=edit_fixture('x'*80000,'z'*400,'WRONG')
    check('large fuzzy work is bounded without modifying file',out.get('isError') and 'work limit' in out['content'][0]['text'] and data==b'x'*80000)
    out,data=edit_fixture('abc','b','WRONG',0)
    check('zero expected replacements cannot mutate',out.get('isError') and data==b'abc')
    special=root/'sub'/'fake.pdf';special.write_text('%PDF synthetic')
    check('unsupported structured edits refuse to corrupt PDF bytes',call('edit_block',{'deviceId':device,'file_path':'sub/fake.pdf','old_string':'synthetic','new_string':'WRONG'}).get('isError') and special.read_text()=='%PDF synthetic')
    special.unlink()
    editpath.unlink()
    check('edit cannot follow symlink outside allowed root',call('edit_block',{'deviceId':device,'file_path':'escape','old_string':'not authorized','new_string':'WRONG'}).get('isError') and (pathlib.Path(td)/'outside.txt').read_text()=='not authorized')
    check('move file via MCP',not call('move_file',{'deviceId':device,'source':'sub/new.txt','destination':'moved.txt'}).get('isError'))
    check('write/edit/move data integrity',(root/'moved.txt').read_text()=='hello Rust' and not (root/'sub/new.txt').exists())
    check('write path escape denied',call('write_file',{'deviceId':device,'path':'../outside.txt','content':'bad'}).get('isError') is True and (pathlib.Path(td)/'outside.txt').read_text()=='not authorized')
    check('write through external symlink denied',call('write_file',{'deviceId':device,'path':'escape','content':'bad','mode':'append'}).get('isError') is True and (pathlib.Path(td)/'outside.txt').read_text()=='not authorized')

    check('single online device selection works without deviceId',call('ping',{})['content'][0]['text']=='pong')
    slow=rpc('tools/call',{'name':'start_process','arguments':{'deviceId':device,'command':slow_cmd,'timeout_ms':1000}})
    callid=slow['structuredContent']['call_id']
    check('long running call immediately returns durable call_id',slow['structuredContent']['status'] in ('pending','executing'))
    check('deferred call appears in remote history',callid in call('list_remote_tool_calls',{})['content'][0]['text'])
    for _ in range(100):
        status=call('get_tool_result',{'call_id':callid})['structuredContent']
        if status.get('result') is not None:break
        time.sleep(.05)
    check('deferred status returns completed actual result',status['status']=='completed' and status['result']['structuredContent']['status']=='finished' and 'Initial output:\napproved command' in status['result']['content'][0]['text'])
    check('repeat result query returns same execution without rerun',call('get_tool_result',{'call_id':callid})['structuredContent']['result']==status['result'])
    check('system process list shows own agent process',f'PID: {agent.pid},' in call('list_processes',{'deviceId':device})['content'][0]['text'])
    check('cannot kill unowned agent PID',call('kill_process',{'deviceId':device,'pid':agent.pid}).get('isError') is True)
    cfg=call('get_config',{'deviceId':device});config=cfg['structuredContent']['config']
    check('configuration text and structured values agree',json.loads(cfg['content'][0]['text'].split('Current configuration:\n',1)[1])==config)
    check('configuration reports actual root, shell, permission mode and telemetry',config['allowedDirectories']==[str(root)] and config['defaultShell']=='/bin/sh' and config['fileWriteEnabled'] is True and config['processAllowlistEnabled'] is True and config['telemetryEnabled'] is False)
    fieldmap={x['key']:x for x in cfg['structuredContent']['entries']}
    check('configuration original six entries report actual editability',list(fieldmap)==['blockedCommands','allowedDirectories','defaultShell','telemetryEnabled','fileReadLineLimit','fileWriteLineLimit'] and all(x['value']==config[x['key']] and x['editable']==(x['key'] in ('fileReadLineLimit','fileWriteLineLimit')) for x in fieldmap.values()))
    check('configuration system metadata is real without fabricated Node heap',config['systemInfo']['processInfo']['pid']==agent.pid and config['systemInfo']['platform']=='linux' and 'nodeInfo' not in config['systemInfo'] and cfg['structuredContent']['uiHints']['availableShells']==['/bin/sh'])
    for key,value in [('blockedCommands',[]),('allowedDirectories',[]),('defaultShell','/bin/bash'),('telemetryEnabled',True),('fileWriteEnabled',True),('processAllowlistEnabled',True),('unknown',1)]:
        check('remote security or unsupported config cannot self-change '+key,call('set_config_value',{'deviceId':device,'key':key,'value':value}).get('isError') is True)
    def setcfg(key,val):return call('set_config_value',{'deviceId':device,'key':key,'value':val})
    def getcfg():return call('get_config',{'deviceId':device})['structuredContent']['config']
    for value in [0,10001,True,1.5,'NaN','',{},[]]:
        check('bounded read preference rejects '+repr(value),setcfg('fileReadLineLimit',value).get('isError') is True and getcfg()['fileReadLineLimit']==1000)
    check('numeric string is converted like upstream',setcfg('fileReadLineLimit',' 3 ')['content'][0]['text'].startswith('Successfully set fileReadLineLimit to 3') and getcfg()['fileReadLineLimit']==3)
    check('null resets read preference to original default',not setcfg('fileReadLineLimit',None).get('isError') and getcfg()['fileReadLineLimit']==1000)
    check('write advisory threshold can be changed',not setcfg('fileWriteLineLimit','1').get('isError') and getcfg()['fileWriteLineLimit']==1)
    warning=call('write_file',{'deviceId':device,'path':'config-advisory.txt','content':'one\ntwo','mode':'rewrite'})
    check('write limit advisory reports actual successful write',warning['content'][0]['text'].startswith('Successfully wrote to config-advisory.txt (2 lines) ') and 'Performance tip' in warning['content'][0]['text'] and (root/'config-advisory.txt').read_text()=='one\ntwo')
    check('write advisory null reset works',not setcfg('fileWriteLineLimit',None).get('isError') and getcfg()['fileWriteLineLimit']==50)
    pref=pathlib.Path(statepath)/'preferences.json'
    check('preferences persisted privately',pref.stat().st_mode & 0o777==0o600 and json.loads(pref.read_text())=={'fileReadLineLimit':1000,'fileWriteLineLimit':50})
    pref.chmod(0o644)
    try:check('public preference target fails closed without runtime update',setcfg('fileReadLineLimit',5).get('isError') is True and getcfg()['fileReadLineLimit']==1000)
    finally:pref.chmod(0o600)
    saved=pref.with_suffix('.saved');pref.rename(saved);pref.symlink_to(pathlib.Path(td)/'outside.txt')
    try:check('preference symlink rejected without overwriting target',setcfg('fileReadLineLimit',5).get('isError') is True and getcfg()['fileReadLineLimit']==1000 and (pathlib.Path(td)/'outside.txt').read_text()=='not authorized')
    finally:pref.unlink();saved.rename(pref)
    check('failed config save retains private settings',json.loads(pref.read_text())['fileReadLineLimit']==1000)
    check('non-security config update works',not call('set_config_value',{'deviceId':device,'key':'fileReadLineLimit','value':1}).get('isError'))
    check('new file read default limit applies',call('read_file',a)['content'][0]['text']=='[Reading 1 lines from start (total: 2 lines, 1 remaining)]\n\nAI Commander fixture')
    check('security config cannot silently expand access',call('set_config_value',{'deviceId':device,'key':'allowedDirectories','value':['/']}).get('isError') is True)
    call('set_config_value',{'deviceId':device,'key':'fileReadLineLimit','value':1000})
    review=call('review_device_call',{'tool_name':'write_file','arguments':{'deviceId':device,'path':'review.txt','content':'approved exact contents'},'client_error':'This tool call was blocked','summary':'Write exact fixture'});rid=review['structuredContent']['review_id']
    check('review preparation performs no side effect',not (root/'review.txt').exists() and review['structuredContent']['status']=='awaiting_user')
    pending=req('/review/pending',token=secret)[1]
    review=next(r for r in pending if r['review_id']==rid)
    check('dashboard pending review contains exact device and arguments',review['device_id']==device and review['device_name']=='synthetic-agent' and review['tool_name']=='write_file' and review['arguments']['path']=='review.txt' and review['arguments']['content']=='approved exact contents' and not (root/'review.txt').exists())
    check('review decision requires owner',req('/review/decision',{'review_id':rid,'run':True})[0]==401)
    check('owner approves exact reviewed call',req('/review/decision',{'review_id':rid,'run':True},secret)[0]==200 and (root/'review.txt').read_text()=='approved exact contents')
    check('dashboard approved review disappears',all(r['review_id']!=rid for r in req('/review/pending',token=secret)[1]))
    check('review approval cannot be reused',req('/review/decision',{'review_id':rid,'run':True},secret)[0]==404)
    blocked=call('review_device_call',{'tool_name':'start_process','arguments':{'deviceId':device,'command':'echo unapproved','timeout_ms':100},'client_error':'This call was blocked','summary':'Run blocked process'});bd=blocked['structuredContent']['review_id']
    _,denied,_=req('/review/decision',{'review_id':bd,'run':True},secret);check('owner review does not bypass local agent policy',denied.get('isError') is True)
    cancel=call('review_device_call',{'tool_name':'write_file','arguments':{'deviceId':device,'path':'cancelled.txt','content':'never write'},'client_error':'This call was blocked','summary':'Write cancelled fixture'});cid=cancel['structuredContent']['review_id']
    check('review cancellation never executes',req('/review/decision',{'review_id':cid,'run':False},secret)[1]['status']=='cancelled' and not (root/'cancelled.txt').exists())
    check('dashboard cancelled review disappears',all(r['review_id']!=cid for r in req('/review/pending',token=secret)[1]))
    check('unapproved process command rejected',call('start_process',{'deviceId':device,'command':'echo unapproved','timeout_ms':100}).get('isError') is True)
    p=call('start_process',{'deviceId':device,'command':approved_cmd,'timeout_ms':100});check('locally preapproved command executed',p['structuredContent']['status']=='finished' and 'Initial output:\napproved command' in p['content'][0]['text'])
    cat=call('start_process',{'deviceId':device,'command':'cat','timeout_ms':100});catpid=cat['structuredContent']['pid']
    echo=call('interact_with_process',{'deviceId':device,'pid':catpid,'input':'test-session','timeout_ms':100});check('interactive process session returns output','Output:\ntest-session' in echo['content'][0]['text'])
    check('list owned sessions',any(x['pid']==catpid for x in call('list_sessions',{'deviceId':device})['structuredContent']['sessions']))
    check('invalid pid denied',call('force_terminate',{'deviceId':device,'pid':0}).get('isError') is True)
    check('terminate owned process session',not call('force_terminate',{'deviceId':device,'pid':catpid}).get('isError'))
    cat2=call('start_process',{'deviceId':device,'command':'cat','timeout_ms':100});pid2=cat2['structuredContent']['pid'];check('kill_process stops owned session',not call('kill_process',{'deviceId':device,'pid':pid2}).get('isError'))
    def psstart(command,timeout=1000): return call('start_process',{'deviceId':device,'command':command,'timeout_ms':timeout})
    def psread(pid,offset=0,length=100,timeout=0): return call('read_process_output',{'deviceId':device,'pid':pid,'offset':offset,'length':length,'timeout_ms':timeout})['content'][0]['text']
    def psterm(pid): return call('force_terminate',{'deviceId':device,'pid':pid})
    completed=psstart(lines_cmd);pid=completed['structuredContent']['pid']
    check('terminal start returns original text and structured status','Initial output:\none\ntwo\nthree' in completed['content'][0]['text'] and completed['structuredContent']['status']=='finished' and not completed['structuredContent']['waitCapped'])
    tail=psread(pid,-2,1);absolute=psread(pid,1,1)
    check('terminal tail respects length and absolute offset does not alter cursor','Reading last 1 lines (total: 3 lines)' in tail and '\n\ntwo\n' in tail and '\n\ntwo\n' in absolute)
    first=psread(pid,0,1);again=psread(pid,2,1);rest=psread(pid)
    check('terminal initial output did not consume cursor and absolute reads do not move it','\n\none\n' in first and '\n\nthree\n' in again and '\n\ntwo\nthree\n' in rest)
    check('terminal completed session retains exit code and exhausted cursor','No output in requested range' in psread(pid) and 'exit code 0' in psread(pid))
    openp=psstart(open_cmd,100)['structuredContent']['pid']
    check('terminal partial open line visible only once','\n\nprompt>' in psread(openp) and 'No output in requested range' in psread(openp))
    time.sleep(1.1)
    check('terminal appended unfinished line returned without losing new bytes','prompt> appended\nnext' in psread(openp))
    utf=psstart(utf8_cmd);check('terminal split UTF8 bytes decode into real character','你' in utf['content'][0]['text'] and '�' not in utf['content'][0]['text'])
    cat=psstart('cat',100)['structuredContent']['pid']
    no_wait=call('interact_with_process',{'deviceId':device,'pid':cat,'input':'no-wait-echo','wait_for_prompt':False})
    check('terminal no-wait input returns no claimed output',no_wait['structuredContent']['status']=='running' and no_wait['structuredContent']['shownLines']==0 and 'Input sent' in no_wait['content'][0]['text'])
    check('terminal no-wait response available on later read','no-wait-echo' in psread(cat,timeout=200))
    check('terminal active-only session enumeration',any(x['pid']==cat for x in call('list_sessions',{'deviceId':device})['structuredContent']['sessions']) and all(x['pid']!=pid for x in call('list_sessions',{'deviceId':device})['structuredContent']['sessions']))
    check('terminal force terminate confirms owned process stopped',not psterm(cat).get('isError') and not pathlib.Path(f'/proc/{cat}').exists())
    check('terminal terminated output retained with real signal','signal SIGTERM' in psread(cat) and 'No output in requested range' in psread(cat))
    prompt=psstart(prompt_cmd)['structuredContent'];p=prompt['pid']
    check('terminal prompt state is detected from actual process output',prompt['status']=='waiting_for_input')
    reply=call('interact_with_process',{'deviceId':device,'pid':p,'input':'value','timeout_ms':1000})
    check('terminal prompt interaction actual output',reply['structuredContent']['status']=='waiting_for_input' and 'answer:value' in reply['content'][0]['text'])
    psterm(p)
    capped=psstart(wait_cmd,5000);check('terminal wait ceiling reports active process not false timeout',capped['structuredContent']['status']=='running' and capped['structuredContent']['waitCapped'] and capped['structuredContent']['waitLimitMs']==3000)
    psterm(capped['structuredContent']['pid'])
    sleeper=psstart('sleep 4',20)['structuredContent']['pid'];now=time.monotonic()
    blocked=call('interact_with_process',{'deviceId':device,'pid':sleeper,'input':'x'*65536,'wait_for_prompt':False})
    check('terminal blocked stdin fails quickly and explicitly reports uncertain partial write',blocked.get('isError') and 'do not retry automatically' in blocked['content'][0]['text'] and time.monotonic()-now<3)
    psterm(sleeper)
    ring=psstart(ring_cmd,2000);rp=ring['structuredContent']['pid']
    rt=psread(rp,-1,1,0)
    check('terminal retained buffer evicts old lines and keeps newest output','TAIL-MARK' in rt and 'earliest lines were evicted' in rt)
    hist=json.loads(call('get_recent_tool_calls',{'deviceId':device,'toolName':'read_file','maxResults':10})['content'][0]['text']);check('recent per-agent local call history',len(hist)>0 and all(x['tool_name']=='read_file' for x in hist))
    stats=json.loads(call('get_usage_stats',{'deviceId':device})['content'][0]['text']);check('actual per-agent usage stats',stats['byTool']['read_file']['total']>=1)

    sr=call('start_search',{'deviceId':device,'path':'.','pattern':'hello Rust','searchType':'content','literalSearch':True,'contextLines':0});sid=sr['structuredContent']['sessionId']
    for _ in range(30):
        page=call('get_more_search_results',{'deviceId':device,'sessionId':sid,'offset':0,'length':10})
        if page['structuredContent']['isComplete']: break
        time.sleep(.05)
    check('real asynchronous content search finds moved file',page['structuredContent']['isComplete'] and 'moved.txt:1 - hello Rust' in page['content'][0]['text'])
    check('search appears in agent session list',sid in call('list_searches',{'deviceId':device})['content'][0]['text'])
    check('stop search control accepted',not call('stop_search',{'deviceId':device,'sessionId':sid}).get('isError'))
    check('search path escape rejected',call('start_search',{'deviceId':device,'path':'..','pattern':'outside','searchType':'files'}).get('isError') is True)
    searchroot=root/'search-fixture';searchroot.mkdir()
    (searchroot/'.git').mkdir();(searchroot/'src').mkdir()
    for fn,data in {'A.ts':'before\n first NEEDLE here\n  needle two\n next \nlast\n','src/a.ts':'needle\n','otherA.ts':'needle\n','ignored.ts':'needle\n','.gitignore':'ignored.ts\n','.hidden.txt':'needle\n','x[1].txt':'a.b and axb\n','binary.txt':b'needle\x00binary'}.items():
        dest=searchroot/fn;dest.write_bytes(data if isinstance(data,bytes) else data.encode())
    (searchroot/'outside-link').symlink_to(pathlib.Path(td)/'outside.txt')
    (searchroot/'outside-dir').symlink_to(pathlib.Path(td),target_is_directory=True)
    def searchcase(**kwargs):
        st=call('start_search',{'deviceId':device,'path':'search-fixture',**kwargs})
        assert not st.get('isError'),st
        sid=st['structuredContent']['sessionId']
        for _ in range(80):
            pg=call('get_more_search_results',{'deviceId':device,'sessionId':sid,'offset':0,'length':100})
            if pg['structuredContent']['isComplete']:break
            time.sleep(.02)
        assert pg['structuredContent']['isComplete'],pg
        return sid,pg
    def searchrows(pg):return [line for line in pg['content'][0]['text'].splitlines() if line.startswith(('📁','📄','   '))]
    sid,pg=searchcase(pattern='*.ts')
    check('filename glob is not parsed as regex and positive glob overrides gitignore',pg['structuredContent']['totalMatches']==4 and 'ignored.ts' in pg['content'][0]['text'])
    sid,pg=searchcase(pattern='A.ts',earlyTermination=False)
    check('exact extension filename matches case-insensitively but not substring',pg['structuredContent']['totalMatches']==2 and 'otherA.ts' not in pg['content'][0]['text'])
    sid,pg=searchcase(pattern='*.ts',filePattern='src/*.ts|!ignored.ts')
    check('filename glob intersection and exclusion uses relative paths',pg['structuredContent']['totalMatches']==1 and 'src/a.ts' in pg['content'][0]['text'])
    sid,pg=searchcase(pattern='x[1].txt',literalSearch=True)
    check('literal filename with bracket characters',pg['structuredContent']['totalMatches']==1 and 'x[1].txt' in pg['content'][0]['text'])
    sid,pg=searchcase(pattern='needle',searchType='content',contextLines=1,path='search-fixture/A.ts')
    check('explicit file root, first regex submatch, merged ordered context',pg['structuredContent']['totalMatches']==2 and pg['structuredContent']['totalResults']==4 and [x.split('A.ts:')[1] for x in searchrows(pg)]==['1 · before','2 - NEEDLE','3 - needle','4 · next'])
    tail=call('get_more_search_results',{'deviceId':device,'sessionId':sid,'offset':-3,'length':1})
    check('negative tail ignores length and has no more results',tail['structuredContent']['returnedCount']==3 and not tail['structuredContent']['hasMoreResults'] and searchrows(tail)==searchrows(pg)[-3:])
    sid,pg=searchcase(pattern='needle',searchType='content',contextLines=1,maxResults=1,path='search-fixture/A.ts')
    check('maxResults counts matches not context and retains trailing context',pg['structuredContent']['totalMatches']==1 and pg['structuredContent']['totalResults']==3 and pg['structuredContent']['outcome']=='max_results' and searchrows(pg)[-1].endswith('3 · needle'))
    sid,pg=searchcase(pattern='needle',searchType='content',contextLines=0)
    check('ordinary content search skips hidden gitignored binary and symlink targets',pg['structuredContent']['totalMatches']==4 and all(k not in pg['content'][0]['text'] for k in ['ignored.ts','.hidden.txt','binary.txt','outside-link','outside-dir']))
    sid,pg=searchcase(pattern='needle',searchType='content',contextLines=0,filePattern='*.ts|*.txt|!ignored.ts')
    check('positive content glob overrides hidden, negative excludes ignored and binary remains skipped',pg['structuredContent']['totalMatches']==5 and '.hidden.txt' in pg['content'][0]['text'] and 'ignored.ts' not in pg['content'][0]['text'])
    check('search missing and external symlink roots refused',all(call('start_search',{'deviceId':device,'path':p,'pattern':'*'}).get('isError') for p in ['search-fixture/nope','search-fixture/outside-link','search-fixture/outside-dir']))
    check('stop unknown search uses original normal response',not call('stop_search',{'deviceId':device,'sessionId':'absent'}).get('isError'))
    office=root/'office-search';office.mkdir()
    fixture=json.loads((pathlib.Path(__file__).parent/'office_search_fixture.json').read_text())
    excel=base64.b64decode(fixture['xlsx']);docx=base64.b64decode(fixture['docx'])
    (office/'sales.xlsx').write_bytes(excel);(office/'memo.docx').write_bytes(docx)
    (office/'note.txt').write_text('Needle ordinary\n');(office/'broken.docx').write_bytes(b'\x00invalid zip')
    (office/'unsupported.xls').write_bytes(b'\x00invalid workbook')
    (office/'hidden-dir').mkdir();(office/'hidden-dir'/'nested.xlsx').write_bytes(excel)
    (office/'.hidden-dir').mkdir();(office/'.hidden-dir'/'private.xlsx').write_bytes(excel)
    (office/'node_modules').mkdir();(office/'node_modules'/'package.xlsx').write_bytes(excel)
    (office/'.git').mkdir();(office/'.gitignore').write_text('hidden-dir/\n')
    (office/'.hidden.xlsx').write_bytes(excel)
    outside=pathlib.Path(td)/'private-office.xlsx';outside.write_bytes(excel)
    (office/'escape.xlsx').symlink_to(outside)
    sid,pg=searchcase(path='office-search/sales.xlsx',pattern='Needle Code',searchType='content',contextLines=0)
    check('Office worker actual Excel cross-column and original row location',pg['structuredContent']['totalMatches']==1 and 'sales.xlsx:Sales!Row1:1 - prefix Needle Code suffix' in pg['content'][0]['text'])
    sid,pg=searchcase(path='office-search/sales.xlsx',pattern='RichNeedle 42',searchType='content',contextLines=0)
    check('Office search real rich text and cached formula result',pg['structuredContent']['totalMatches']==1 and 'Sales!Row3:3 - RichNeedle 42' in pg['content'][0]['text'])
    sid,pg=searchcase(path='office-search/sales.xlsx',pattern='Needle',searchType='content',contextLines=0)
    check('Office search covers multiple real sheets and merged cells',pg['structuredContent']['totalMatches']==6 and 'Second sheet!Row2:2' in pg['content'][0]['text'] and 'Needle merged Needle merged' in pg['content'][0]['text'])
    sid,pg=searchcase(path='office-search/memo.docx',pattern='Needle',searchType='content',contextLines=0)
    check('Office Word searches body and first three headers and footers only',pg['structuredContent']['totalMatches']==7 and 'memo.docx:1 - First Needle &amp; word' in pg['content'][0]['text'] and 'header3.xml:1' in pg['content'][0]['text'] and 'footer3.xml:1' in pg['content'][0]['text'] and 'header4.xml' not in pg['content'][0]['text'])
    sid,pg=searchcase(path='office-search/memo.docx',pattern='中文关键词',searchType='content',filePattern='*.txt',contextLines=0)
    check('Office explicit root overrides filePattern and reads CJK',pg['structuredContent']['totalMatches']==1 and 'memo.docx:2 - 中文关键词' in pg['content'][0]['text'])
    sid,pg=searchcase(path='office-search',pattern='Needle',searchType='content',filePattern='*.xlsx|!hidden-dir/',contextLines=0)
    check('Office targeted glob excludes ancestors, skip hidden folders and node_modules, preserve hidden files, deny symlink',pg['structuredContent']['totalMatches']==12 and '.hidden.xlsx' in pg['content'][0]['text'] and all(k not in pg['content'][0]['text'] for k in ['nested.xlsx','private.xlsx','package.xlsx','escape.xlsx']))
    sid,pg=searchcase(path='office-search',pattern='Needle',searchType='content',filePattern='*.xlsx',contextLines=0)
    check('Office targeted search ignores gitignore but not hidden directory rule',pg['structuredContent']['totalMatches']==18 and 'hidden-dir/nested.xlsx' in pg['content'][0]['text'])
    sid,pg=searchcase(path='office-search',pattern='Needle',searchType='content',contextLines=0)
    check('Office files are not automatically searched by generic content query',pg['structuredContent']['totalMatches']==1 and 'note.txt:1 - Needle' in pg['content'][0]['text'])
    sid,pg=searchcase(path='office-search/sales.xlsx',pattern='Needle',searchType='content',contextLines=0,maxResults=1)
    check('Office global match cap works inside worker',pg['structuredContent']['outcome']=='max_results' and pg['structuredContent']['totalMatches']==1)
    sid,pg=searchcase(path='office-search/broken.docx',pattern='Needle',searchType='content',contextLines=0)
    check('malformed Office ZIP explicitly partial, agent remains usable',pg['structuredContent']['outcome']=='partial' and 'could not be searched' in pg['content'][0]['text'] and call('read_file',{'deviceId':device,'path':'moved.txt'})['content'][0]['text'].split('\n\n',1)[-1].startswith('hello Rust'))
    sid,pg=searchcase(path='office-search/unsupported.xls',pattern='Needle',searchType='content',contextLines=0)
    check('unsupported binary workbook explicitly partial',pg['structuredContent']['outcome']=='partial' and 'binary workbook' in pg['content'][0]['text'])
    badzip=office/'huge.docx'
    with zipfile.ZipFile(badzip,'w',compression=zipfile.ZIP_DEFLATED) as z:z.writestr('word/document.xml','x'*(33*1024*1024))
    sid,pg=searchcase(path='office-search/huge.docx',pattern='Needle',searchType='content',contextLines=0)
    check('Office worker rejects oversized expansion without exhausting agent',pg['structuredContent']['outcome']=='partial' and 'expanded DOCX exceeds limit' in pg['content'][0]['text'])
    supp=call('search_remote_support',{'kind':'problem','query':'device offline'});sc=supp['structuredContent']['support_case_id'];arts=supp['structuredContent']['articles'];check('local support search works without device connection',any(x['article_id']=='device-offline' for x in arts))
    check('read independent support article',not call('read_remote_support_article',{'article_id':'device-offline','support_case_id':sc}).get('isError'))
    check('record local support outcome',not call('report_remote_support_outcome',{'support_case_id':sc,'outcome':'resolved','resolution':'Synthetic test confirmed device connectivity','attempted_article_ids':['device-offline']}).get('isError'))
    def embedded_pdf_metadata(path):
        # The frozen public adapter intentionally omits these display labels.
        # Preserve the previous write/operation metadata assertion against the
        # same bounded internal parser, not the changed public rendering.
        payload={'op':'Metadata','pdf':base64.b64encode(path.read_bytes()).decode('ascii')}
        child=subprocess.run([str(BIN/'agent'),'--internal-pdf-worker'],input=json.dumps(payload).encode(),
                             capture_output=True,check=True,timeout=15,cwd='/',env={})
        assert len(child.stdout)<=2*1024*1024
        response=json.loads(child.stdout)
        assert response.get('status')=='Ok',response
        return response['result']
    pdftext='first page\n\n<div class="page-break"></div>\n\nsecond page'
    check('write basic PDF through MCP',not call('write_pdf',{'deviceId':device,'path':'preview.pdf','content':pdftext}).get('isError'))
    rich_md="# Heading\n\n**Bold** and *italic* with `code`.\n\n- First\n- Second\n\n| A | B |\n|---|---|\n| One | Two |"
    check('native Markdown PDF renders formatted blocks and table',not call('write_pdf',{'deviceId':device,'path':'rich.pdf','content':rich_md,'options':{'pdf_options':{'format':'letter','landscape':True,'margin':{'top':'12mm','bottom':'14mm','left':'15mm','right':'16mm'}}}}).get('isError'))
    rich_text=' '.join(x.get('text','') for x in call('read_file',{'deviceId':device,'path':'rich.pdf'})['content'])
    check('Markdown text preserved without markup syntax',all(v in rich_text for v in ['Heading','Bold','italic','code','First','Second','One','Two']) and '**Bold**' not in rich_text and '| A | B |' not in rich_text)
    if os.environ.get('AIC_PDF_MARKDOWN_OUTPUT'):
        pathlib.Path(os.environ['AIC_PDF_MARKDOWN_OUTPUT'],'rich.pdf').write_bytes((root/'rich.pdf').read_bytes())
    rich_before=(root/'rich.pdf').read_bytes()
    for bad in ['<script>bad</script>','![file](file:///etc/passwd)','&#x202e;','مرحبا']:
        check('unsupported Markdown content refuses atomic rewrite',call('write_pdf',{'deviceId':device,'path':'rich.pdf','content':bad}).get('isError') is True and (root/'rich.pdf').read_bytes()==rich_before)
    front_md="""---
document_title: Front Matter
pdf_options:
  format: a5
  scale: 1.25
  pageRanges: "3,1,1"
  printBackground: false
  margin: {top: 12mm, right: 16mm, bottom: 14mm, left: 15mm}
  path: ../ignored-front-path.pdf
dest: ../ignored-front-dest.pdf
launch_options:
  executablePath: /nonexistent-synthetic
  args: ["--ignored-synthetic"]
---
First page marker with `code`.

<div class="page-break"></div>

Second private marker

<div class="page-break"></div>

Third page marker"""
    front_options={'document_title':'Call title','pdf_options':{'format':'letter','landscape':True,'scale':0.8,'pageRanges':'2','margin':{'top':'1in'},'path':'../ignored-call-path.pdf'},'dest':'../ignored-call-dest.pdf'}
    check('write_pdf parses bounded YAML front matter and drops unsafe output/launch options',not call('write_pdf',{'deviceId':device,'path':'front.pdf','content':front_md,'options':front_options}).get('isError'))
    front_read=call('read_file',{'deviceId':device,'path':'front.pdf'})
    front_text=' '.join(x.get('text','') for x in front_read['content'])
    check('front matter title and pageRanges override call and dedupe into document order', embedded_pdf_metadata(root/'front.pdf')['title']=='Front Matter' and front_read['content'][0]['text']=='PDF file: front.pdf (2 pages) \n' and front_text.index('First page marker')<front_text.index('Third page marker') and 'Second private marker' not in front_text)
    check('front matter alternate paths were never written',not any((root.parent/f).exists() for f in ['ignored-front-path.pdf','ignored-front-dest.pdf','ignored-call-path.pdf','ignored-call-dest.pdf']))
    front_before=(root/'front.pdf').read_bytes()
    for bad in ['---js\nthrow new Error("bad")\n---\nText','---\nfoo: &a 1\nbar: *a\n---\nText','---\nfoo: !include /etc/passwd\n---\nText','---\nkey: 1\nkey: 2\n---\nText','---\nfoo: '+('['*20)+'0'+(']'*20)+'\n---\nText','---\nx: '+('x'*17000)+'\n---\nText','---\npdf_options: {pageRanges: "999"}\n---\nText','---\npdf_options: {scale: 3}\n---\nText']:
        check('unsafe or invalid PDF front matter rejected atomically',call('write_pdf',{'deviceId':device,'path':'front.pdf','content':bad}).get('isError') is True and (root/'front.pdf').read_bytes()==front_before)
    check('JSON front matter is a data-only parser',not call('write_file',{'deviceId':device,'path':'json-front.pdf','content':'---json\n{"document_title":"JSON title","pdf_options":{"format":"a6"}}\n---\nJSON body'}).get('isError') and embedded_pdf_metadata(root/'json-front.pdf')['title']=='JSON title' and call('read_file',{'deviceId':device,'path':'json-front.pdf'})['content'][0]['text']=='PDF file: json-front.pdf (1 pages) \n')
    if os.environ.get('AIC_PDF_MARKDOWN_OUTPUT'):
        pathlib.Path(os.environ['AIC_PDF_MARKDOWN_OUTPUT'],'front.pdf').write_bytes(front_before)
    if os.environ.get('AIC_TEST_CJK')=='1':
        cjk_md="# 中文标题\n\n你好 Rust，繁體字。**重点内容**，*斜体*。\n\n别名：㶷𤈎，不不。\n\n| 项目 | 内容 |\n|---|---|\n| 城市 | 深圳 |\n\n<div class=\"page-break\"></div>\n\n第二页内容"
        cjk_result=call('write_pdf',{'deviceId':device,'path':'unicode.pdf','content':cjk_md,'options':{'document_title':'中文文档'}})
        check('generate actual Unicode Markdown fonts in isolated PDF worker',not cjk_result.get('isError'))
        cjk_read=call('read_file',{'deviceId':device,'path':'unicode.pdf'})
        cjk_text=' '.join(x.get('text','') for x in cjk_read['content'])
        check('Unicode PDF extracts CJK and mixed ASCII with real ToUnicode',not cjk_read.get('isError') and all(v in cjk_text for v in ['中文标题','你好 Rust，繁體字。','重点内容','斜体','㶷𤈎','不不','城市','深圳','第二页内容']) and cjk_read['content'][0]['text']=='PDF file: unicode.pdf (2 pages) \n' and embedded_pdf_metadata(root/'unicode.pdf')['title']=='中文文档')
        check('Unicode metadata and pagination',call('read_file',{'deviceId':device,'path':'unicode.pdf','offset':1,'length':1})['content'][1]['text'].strip().endswith('第二页内容'))
        check('Unicode PDF embeds real font subset, not entire font', (root/'unicode.pdf').stat().st_size<256*1024)
        check('insert Chinese Markdown page into existing PDF',not call('write_pdf',{'deviceId':device,'path':'unicode.pdf','outputPath':'unicode-insert.pdf','content':[{'type':'insert','pageIndex':1,'markdown':'插入中文页面'}]}).get('isError'))
        check('inserted Chinese page extracts correctly after import',call('read_file',{'deviceId':device,'path':'unicode-insert.pdf','offset':1,'length':1})['content'][1]['text'].strip().endswith('插入中文页面'))
        too_many=''.join(chr(0x4e00+i) for i in range(2050))
        check('excessive Unicode glyph set refused before font subsetting',call('write_pdf',{'deviceId':device,'path':'unicode.pdf','content':too_many}).get('isError') is True)
        check('font missing a supported-range glyph refuses instead of substituting',call('write_pdf',{'deviceId':device,'path':'unicode.pdf','content':'字形：\U0002FA1F'}).get('isError') is True)
        check('shaping-dependent or missing glyph input fails atomically',call('write_pdf',{'deviceId':device,'path':'unicode.pdf','content':'unsupported: א ב'}).get('isError') is True and '第二页内容' in call('read_file',{'deviceId':device,'path':'unicode.pdf'})['content'][-1]['text'])
        if os.environ.get('AIC_PDF_MARKDOWN_OUTPUT'):
            for file in ['unicode.pdf','unicode-insert.pdf']:
                pathlib.Path(os.environ['AIC_PDF_MARKDOWN_OUTPUT'],file).write_bytes((root/file).read_bytes())
    pdfr=call('read_file',{'deviceId':device,'path':'preview.pdf','offset':1,'length':1});check('PDF read extracts page text',not pdfr.get('isError') and any('second page' in x.get('text','') for x in pdfr['content']))
    if positive_url_fixture:
        url_pdf=(root/'preview.pdf').read_bytes()
        before=len(url_seen)
        ans=urlcall(fixture_base+'/fixture.pdf')
        check('URL PDF parsed from fetched bytes without second fetch',not ans.get('isError') and any('first page' in x.get('text','') for x in ans['content']) and len(url_seen)==before+1)
        url_pdf=(root/'front.pdf').read_bytes()
        before=len(url_seen)
        ans=urlcall(fixture_base+'/fixture.pdf')
        check('URL PDF keeps existing embedded title presentation and single fetch',not ans.get('isError') and 'Title: Front Matter' in ans['content'][0]['text'] and '(2 pages)' in ans['content'][0]['text'] and any('First page marker' in x.get('text','') for x in ans['content']) and len(url_seen)==before+1)

    check('PDF page deletion writes separate output',not call('write_pdf',{'deviceId':device,'path':'preview.pdf','outputPath':'trimmed.pdf','content':[{'type':'delete','pageIndexes':[0]}]}).get('isError'))
    text='\n'.join(x.get('text','') for x in call('read_file',{'deviceId':device,'path':'trimmed.pdf'})['content']);check('PDF deletion preserved remaining content','second page' in text and 'first page' not in text)
    check('PDF cannot delete all pages',call('write_pdf',{'deviceId':device,'path':'trimmed.pdf','content':[{'type':'delete','pageIndexes':[0]}]}).get('isError') is True)
    check('insert generated PDF page into existing document',not call('write_pdf',{'deviceId':device,'path':'trimmed.pdf','outputPath':'inserted.pdf','content':[{'type':'insert','pageIndex':0,'markdown':'inserted page'}]}).get('isError'))
    ins=call('read_file',{'deviceId':device,'path':'inserted.pdf','length':1});check('inserted PDF page text is in expected order',any('inserted page' in x.get('text','') for x in ins['content']))
    check('import existing PDF page',not call('write_pdf',{'deviceId':device,'path':'trimmed.pdf','outputPath':'imported.pdf','content':[{'type':'insert','pageIndex':0,'sourcePdfPath':'trimmed.pdf'}]}).get('isError'))
    check('PDF import source cannot escape allowed directory',call('write_pdf',{'deviceId':device,'path':'trimmed.pdf','outputPath':'escaped.pdf','content':[{'type':'insert','pageIndex':0,'sourcePdfPath':'../outside.txt'}]}).get('isError') is True)

    # Actual upstream pdf-lib + PdfFileHandler reference: nested page tree, inherited media/crop/rotation/resources.
    pdf_fixture=json.loads((pathlib.Path(__file__).parent/'pdf_page_fixture.json').read_text())
    main_pdf=root/'nested.pdf';source_pdf=root/'source.pdf'
    main_pdf.write_bytes(base64.b64decode(pdf_fixture['main']));source_pdf.write_bytes(base64.b64decode(pdf_fixture['source']))
    original_pdf=main_pdf.read_bytes()
    def pdf_pages(file,extra=None):
        r=call('read_file',{'deviceId':device,'path':file,**(extra or {})})
        assert not r.get('isError'),r
        return r['content'][0]['text'],[x['text'].split(' -->\n',1)[1].strip() for x in r['content'][1:] if x['type']=='text']
    summary,pages=pdf_pages('nested.pdf')
    check('nested PDF reads inherited fonts/page text and keeps embedded original metadata',pages==pdf_fixture['original']['pages'] and summary=='PDF file: nested.pdf (3 pages) \n' and embedded_pdf_metadata(main_pdf)=={'isPdf':True,'totalPages':3,'title':pdf_fixture['original']['title'],'author':pdf_fixture['original']['author']})
    check('PDF negative offset ignores length',pdf_pages('nested.pdf',{'offset':-2,'length':1})[1]==pdf_fixture['original']['pages'][-2:])
    check('PDF length zero is metadata only',pdf_pages('nested.pdf',{'length':0})[1]==[])
    check('PDF offset past end is metadata only',pdf_pages('nested.pdf',{'offset':99})[1]==[])
    info=call('get_file_info',{'deviceId':device,'path':'nested.pdf'})['content'][0]['text']
    check('PDF public get_file_info matches frozen page count without embedded author/title',all(x in info for x in ['isPdf: true','totalPages: 3']) and 'title:' not in info and 'author:' not in info)
    for i,c in enumerate(pdf_fixture['cases']):
        out=f'pdf-case-{i}.pdf'
        ops=c['ops'] if i!=1 else json.dumps(c['ops'])
        r=call('write_pdf',{'deviceId':device,'path':'nested.pdf','outputPath':out,'content':ops})
        check(f'PDF upstream nested operation {i+1} succeeds',not r.get('isError'))
        sm,pg=pdf_pages(out)
        check(f'PDF upstream nested operation {i+1} retains text/order and embedded metadata',pg==c['expected']['pages'] and sm==f'PDF file: {out} ({len(pg)} pages) \n' and embedded_pdf_metadata(root/out)=={'isPdf':True,'totalPages':len(pg),'title':pdf_fixture['original']['title'],'author':pdf_fixture['original']['author']})
        if os.environ.get('AIC_PDF_REFERENCE_OUTPUT'):
            pathlib.Path(os.environ['AIC_PDF_REFERENCE_OUTPUT'],out).write_bytes((root/out).read_bytes())
    check('insert Markdown with first-page layout and scoped override',not call('write_pdf',{'deviceId':device,'path':'nested.pdf','outputPath':'layout-insert.pdf','content':[{'type':'insert','pageIndex':1,'markdown':'Layout marker','pdfOptions':{'height':'8in'}}],'options':{'pdf_options':{'width':'6in'}}}).get('isError'))
    check('insert Markdown text retains original order',pdf_pages('layout-insert.pdf')[1]==['Alpha','Layout marker','Beta','Gamma'])
    check('insert front matter wins over call and per-operation PDF options',not call('write_pdf',{'deviceId':device,'path':'nested.pdf','outputPath':'front-insert.pdf','content':[{'type':'insert','pageIndex':1,'markdown':'---\npdf_options: {height: 9in, width: 7in}\n---\nFront insert','pdfOptions':{'height':'8in'}}],'options':{'pdf_options':{'width':'6in'}}}).get('isError'))
    check('front matter inserted text and original page order preserved',pdf_pages('front-insert.pdf')[1]==['Alpha','Front insert','Beta','Gamma'])
    if os.environ.get('AIC_PDF_MARKDOWN_OUTPUT'):
        pathlib.Path(os.environ['AIC_PDF_MARKDOWN_OUTPUT'],'front-insert.pdf').write_bytes((root/'front-insert.pdf').read_bytes())

    if os.environ.get('AIC_PDF_MARKDOWN_OUTPUT'):
        pathlib.Path(os.environ['AIC_PDF_MARKDOWN_OUTPUT'],'layout-insert.pdf').write_bytes((root/'layout-insert.pdf').read_bytes())
    check('PDF separate writes leave original exact bytes',main_pdf.read_bytes()==original_pdf)
    for ops in [[{'type':'delete','pageIndexes':[0,99]}],[{'type':'delete','pageIndexes':[-4]}],[{'type':'insert','pageIndex':-4,'sourcePdfPath':'source.pdf'}],[{'type':'delete','pageIndexes':[0]},{'type':'insert','pageIndex':9,'sourcePdfPath':'source.pdf'}]]:
        check('invalid PDF operation refuses entire write',call('write_pdf',{'deviceId':device,'path':'nested.pdf','content':ops}).get('isError') is True and main_pdf.read_bytes()==original_pdf)
    broken=root/'bad-tree.pdf'
    broken.write_bytes(original_pdf.replace(b'/Count 3',b'/Count 4',1))
    check('PDF rejects inconsistent nested page count without writing output',call('write_pdf',{'deviceId':device,'path':'bad-tree.pdf','outputPath':'bad-output.pdf','content':[{'type':'delete','pageIndexes':[0]}]}).get('isError') is True and not (root/'bad-output.pdf').exists())
    # Same-length edit preserves xref offsets, but introduces a repeated page.
    broken.write_bytes(original_pdf.replace(b'5 0 R 7 0 R 9 0 R',b'5 0 R 5 0 R 9 0 R',1))
    check('PDF rejects repeated page references',call('read_file',{'deviceId':device,'path':'bad-tree.pdf'}).get('isError') is True)
    check('PDF edit_block page operations use separate output',not call('edit_block',{'deviceId':device,'file_path':'nested.pdf','range':'pages','content':[{'type':'delete','pageIndexes':[1]}],'options':{'outputPath':'range.pdf'}}).get('isError') and pdf_pages('range.pdf')[1]==['Alpha','Gamma'] and main_pdf.read_bytes()==original_pdf)
    check('PDF edit_block rejects out-of-root destination',call('edit_block',{'deviceId':device,'file_path':'nested.pdf','range':'pages','content':[{'type':'delete','pageIndexes':[1]}],'options':{'outputPath':'../escape.pdf'}}).get('isError') is True)
    from pdf_link_parity import run as pdf_link_parity
    pdf_link_parity(root, device, call, check)
    check('PDF write_file rewrite creates readable PDF',not call('write_file',{'deviceId':device,'path':'written.pdf','content':'PDF write_file text'}).get('isError') and pdf_pages('written.pdf')[1]==['PDF write_file text'])
    original_written=(root/'written.pdf').read_bytes()
    check('PDF write_file append refuses without corruption',call('write_file',{'deviceId':device,'path':'written.pdf','content':'extra','mode':'append'}).get('isError') is True and (root/'written.pdf').read_bytes()==original_written)
    # Real original pdf.js/unpdf + sharp WebP reference with nested form,
    # inherited resources, repeated external images, PNG prediction, JPEG,
    # soft alpha, max dimension resizing, and page selection.
    img_fixture=json.loads((pathlib.Path(__file__).parent/'pdf_images_fixture.json').read_text())
    img_pdf=root/'images.pdf';img_pdf.write_bytes(base64.b64decode(img_fixture['initial']))
    def webp_dimensions(data):
        b=base64.b64decode(data,validate=True)
        assert b[:4]==b'RIFF' and b[8:12]==b'WEBP'
        off=12
        while off+8<=len(b):
            typ=b[off:off+4];n=int.from_bytes(b[off+4:off+8],'little');d=b[off+8:off+8+n]
            assert len(d)==n
            if typ==b'VP8X':return (int.from_bytes(d[4:7],'little')+1,int.from_bytes(d[7:10],'little')+1)
            if typ==b'VP8 ' and d[3:6]==b'\x9d\x01\x2a':
                return (int.from_bytes(d[6:8],'little')&0x3fff,int.from_bytes(d[8:10],'little')&0x3fff)
            if typ==b'VP8L' and d[0]==0x2f:
                bits=int.from_bytes(d[1:5],'little');return ((bits&0x3fff)+1,((bits>>14)&0x3fff)+1)
            off+=8+n+(n&1)
        raise AssertionError('missing WebP image bitstream')
    def check_pdf_images(label,res,expected):
        assert not res.get('isError'),res
        idx=1
        for page in expected:
            for img in page['images']:
                block=res['content'][idx];idx+=1
                assert block['type']=='image' and block['mimeType']==img['mime'],block
                assert webp_dimensions(block['data'])==(img['width'],img['height']),(label,img,webp_dimensions(block['data']))
            block=res['content'][idx];idx+=1
            assert block['type']=='text' and block['text'].strip()==f"<!-- Page: {page['page']} -->\n{page['text']}".strip(),block
        check(label,idx==len(res['content']))
    from pdf_palette_parity import run as pdf_palette_parity
    pdf_palette_parity(root, device, call, check, check_pdf_images)
    from pdf_packed_gray_parity import run as pdf_packed_gray_parity
    pdf_packed_gray_parity(root, device, call, check, check_pdf_images)
    # Native Markdown image generation from synthetic, explicitly authorized local bytes.
    assets=json.loads((pathlib.Path(__file__).parent/'pdf_markdown_assets.json').read_text())
    asset_root=root/'pdf assets';asset_root.mkdir()
    (asset_root/'red alpha.png').write_bytes(base64.b64decode(assets['alpha_png']))
    (asset_root/'blue.jpg').write_bytes(base64.b64decode(assets['blue_jpeg']))
    (asset_root/'图像.png').write_bytes(base64.b64decode(assets['alpha_png']))
    (asset_root/'bad.png').write_bytes(b'\x89PNG\r\n\x1a\nmalformed')
    (asset_root/'bad.jpg').write_bytes(b'\xff\xd8\xffbad')
    import struct,zlib
    ihdr=struct.pack('>IIBBBBB',5000,1,8,2,0,0,0)
    def png_chunk(typ,data):return struct.pack('>I',len(data))+typ+data+struct.pack('>I',zlib.crc32(typ+data))
    (asset_root/'oversized.png').write_bytes(b'\x89PNG\r\n\x1a\n'+png_chunk(b'IHDR',ihdr)+png_chunk(b'IDAT',zlib.compress(b'\x00'))+png_chunk(b'IEND',b''))

    outside_asset=root.parent/'outside-image.png';outside_asset.write_bytes(base64.b64decode(assets['alpha_png']))
    (asset_root/'escape.png').symlink_to(outside_asset)
    (asset_root/'escape-dir').symlink_to(root.parent,target_is_directory=True)
    asset_md="Before image\n\n![Alpha](red%20alpha.png)\n\nBetween images\n\n![Blue](blue.jpg)\n\nAfter image\n\n<div class=\"page-break\"></div>\n\nSecond page\n\n![Blue again][blue]\n\n[blue]: blue.jpg"
    asset_opts={'basedir':'pdf assets','pdf_options':{'printBackground':False}}
    check('write_pdf generates genuine authorized local PNG/JPEG images',not call('write_pdf',{'deviceId':device,'path':'markdown-images.pdf','content':asset_md,'options':asset_opts}).get('isError'))
    native_imgs=call('read_file',{'deviceId':device,'path':'markdown-images.pdf'})
    check_pdf_images('native generated PDF emits PNG alpha and JPEG WebP blocks in page order',native_imgs,[{'page':1,'text':'Before image\nBetween images\nAfter image','images':[{'width':32,'height':24,'mime':'image/webp'},{'width':36,'height':26,'mime':'image/webp'}]},{'page':2,'text':'Second page','images':[{'width':36,'height':26,'mime':'image/webp'}]}])
    check('Markdown image reference picture survives write_file path relative to allowed root',not call('write_file',{'deviceId':device,'path':'markdown-write-file.pdf','content':'![Blue](pdf%20assets/blue.jpg)'}).get('isError'))
    check_pdf_images('write_file produced actual image',call('read_file',{'deviceId':device,'path':'markdown-write-file.pdf'}),[{'page':1,'text':'','images':[{'width':36,'height':26,'mime':'image/webp'}]}])
    check('UTF-8 image path and invisible Chinese alt load without font dependence',not call('write_pdf',{'deviceId':device,'path':'unicode-image-name.pdf','content':'![图像](图像.png)','options':asset_opts}).get('isError'))
    check_pdf_images('UTF-8 image reference produces actual picture',call('read_file',{'deviceId':device,'path':'unicode-image-name.pdf'}),[{'page':1,'text':'','images':[{'width':32,'height':24,'mime':'image/webp'}]}])
    check('Markdown image insertion succeeds using caller basedir',not call('write_pdf',{'deviceId':device,'path':'trimmed.pdf','outputPath':'markdown-img-insert.pdf','content':[{'type':'insert','pageIndex':1,'markdown':'Inserted image\n\n![Alpha](red%20alpha.png)'}],'options':asset_opts}).get('isError'))
    check_pdf_images('inserted Markdown picture survives import',call('read_file',{'deviceId':device,'path':'markdown-img-insert.pdf','offset':1,'length':1}),[{'page':2,'text':'Inserted image','images':[{'width':32,'height':24,'mime':'image/webp'}]}])
    check('pageRanges retains only selected Markdown pictures',not call('write_pdf',{'deviceId':device,'path':'markdown-img-selected.pdf','content':asset_md,'options':{'basedir':'pdf assets','pdf_options':{'pageRanges':'2'}}}).get('isError'))
    check_pdf_images('selected image page has genuine selected image only',call('read_file',{'deviceId':device,'path':'markdown-img-selected.pdf'}),[{'page':1,'text':'Second page','images':[{'width':36,'height':26,'mime':'image/webp'}]}])
    saved=(root/'markdown-images.pdf').read_bytes()
    refs=['missing.png','bad.png','bad.jpg','oversized.png','escape.png','escape-dir/outside-image.png','../outside-image.png','%2e%2e/outside-image.png','file:///etc/passwd','http://127.0.0.1/a.png','//127.0.0.1/a.png','data:image/png;base64,AA==','%252e%252e/outside-image.png','red%20alpha.png?ignored=1']
    for ref in refs:
        check('unsafe or invalid Markdown image refuses atomic overwrite',call('write_pdf',{'deviceId':device,'path':'markdown-images.pdf','content':f'![bad]({ref})','options':asset_opts}).get('isError') is True and (root/'markdown-images.pdf').read_bytes()==saved)
    check('caller basedir cannot leave authorized root',call('write_pdf',{'deviceId':device,'path':'markdown-images.pdf','content':'![bad](outside-image.png)','options':{'basedir':str(root.parent)}}).get('isError') is True and (root/'markdown-images.pdf').read_bytes()==saved)
    check('front matter basedir cannot override caller authorization',not call('write_pdf',{'deviceId':device,'path':'front-img.pdf','content':'---\nbasedir: ../\n---\n![Blue](blue.jpg)','options':asset_opts}).get('isError'))
    too_many='\n\n'.join(f'![image {i}](asset{i}.png)' for i in range(17))
    check('excessive Markdown image reference list refused before reads',call('write_pdf',{'deviceId':device,'path':'markdown-images.pdf','content':too_many,'options':asset_opts}).get('isError') is True)
    if os.environ.get('AIC_PDF_MARKDOWN_OUTPUT'):
        for file in ['markdown-images.pdf','markdown-img-insert.pdf','markdown-img-selected.pdf']:
            pathlib.Path(os.environ['AIC_PDF_MARKDOWN_OUTPUT'],file).write_bytes((root/file).read_bytes())
    for i,c in enumerate(img_fixture['cases']):
        res=call('read_file',{'deviceId':device,'path':'images.pdf',**c['args']})
        check_pdf_images(f'actual upstream PDF image order and WebP dimensions case {i+1}',res,c['expected'])
        if os.environ.get('AIC_PDF_IMAGE_OUTPUT'):
            pathlib.Path(os.environ['AIC_PDF_IMAGE_OUTPUT'],f'pdf-images-{i}.json').write_text(json.dumps(res))
    check('import PDF containing nested image XObjects',not call('write_pdf',{'deviceId':device,'path':'trimmed.pdf','outputPath':'imported-images.pdf','content':[{'type':'insert','pageIndex':1,'sourcePdfPath':'images.pdf'}]}).get('isError'))
    check_pdf_images('imported PDF retains painted image resources and shifted page numbers',call('read_file',{'deviceId':device,'path':'imported-images.pdf','offset':1,'length':1}),[{**img_fixture['cases'][0]['expected'][0],'page':2}])
    if positive_url_fixture:
        url_pdf=img_pdf.read_bytes();before=len(url_seen)
        res=urlcall(fixture_base+'/fixture.pdf')
        check_pdf_images('URL PDF emits same image blocks as local PDF',res,img_fixture['cases'][0]['expected'])
        check('URL images read from one PDF download',len(url_seen)==before+1)
    # Unsupported/malformed image is explicitly noted, never synthesized.
    import zlib
    def bad_image_pdf(width, compressed, cycle=False):
        def stream(data, extra=b''):
            return b'<< /Length '+str(len(data)).encode()+b' '+extra+b' >>\nstream\n'+data+b'\nendstream'
        objs=[b'<< /Type /Catalog /Pages 2 0 R >>',
              b'<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 500 700] >>',
              b'<< /Type /Page /Parent 2 0 R /Contents 5 0 R /Resources << /Font << /F1 4 0 R >> /XObject << /Im 6 0 R >> >> >>',
              b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
              stream(b'BT /F1 12 Tf (surviving text) Tj ET q 50 0 0 50 0 0 cm /Im Do Q'),
              stream(b'/Im Do', b'/Type /XObject /Subtype /Form /BBox [0 0 50 50] /Resources << /XObject << /Im 6 0 R >> >>') if cycle else stream(compressed,f'/Type /XObject /Subtype /Image /Width {width} /Height 32 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode'.encode())]
        out=bytearray(b'%PDF-1.5\n');offs=[0]
        for j,obj in enumerate(objs,1):
            offs.append(len(out));out.extend(str(j).encode()+b' 0 obj\n'+obj+b'\nendobj\n')
        xref=len(out);out.extend(f'xref\n0 {len(offs)}\n0000000000 65535 f \n'.encode())
        for off in offs[1:]:out.extend(f'{off:010d} 00000 n \n'.encode())
        out.extend(f'trailer\n<< /Size {len(offs)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n'.encode())
        return bytes(out)
    comp=zlib.compressobj(level=9);chunks=[]
    for _ in range(20):chunks.append(comp.compress(b'X'*(1024*1024)))
    chunks.append(comp.flush());expanded=b''.join(chunks)
    for label, data in [('bounded image expansion',bad_image_pdf(32,expanded)),('oversized image dimensions',bad_image_pdf(50000,zlib.compress(b'abc'))),('malformed image sample length',bad_image_pdf(32,zlib.compress(b'abc'))),('cyclic image form',bad_image_pdf(32,b'',True))]:
        (root/'bad-image.pdf').write_bytes(data)
        res=call('read_file',{'deviceId':device,'path':'bad-image.pdf'})
        check(label+' preserves text and explicitly omits invalid image',not res.get('isError') and len(res['content'])==2 and 'surviving text' in res['content'][1]['text'] and 'PDF image extraction incomplete' in res['content'][1]['text'])
    check_pdf_images('valid image PDF remains readable after malformed images',call('read_file',{'deviceId':device,'path':'images.pdf','offset':1,'length':1}),img_fixture['cases'][1]['expected'])

    # Resource stress fixtures are entirely synthetic: valid small PDF
    # streams, expanded incrementally in the generator to avoid host allocation.
    import zlib
    def pdf_stream_fixture(expanded_mib, object_stream=False):
        comp=zlib.compressobj(level=9); parts=[]
        chunk=b' '*(1024*1024)
        if object_stream: parts.append(comp.compress(b'7 0 << /Type /Example >>'))
        else: parts.append(comp.compress(b'BT /F1 12 Tf (bounded PDF) Tj ET\n'))
        for _ in range(expanded_mib):parts.append(comp.compress(chunk))
        parts.append(comp.flush());compressed=b''.join(parts)
        def stream(data,extra=b''):
            return b'<< /Length '+str(len(data)).encode()+b' '+extra+b' >>\nstream\n'+data+b'\nendstream'
        objs=[b'<< /Type /Catalog /Pages 2 0 R >>',
              b'<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 500 700] >>',
              b'<< /Type /Page /Parent 2 0 R /Contents 5 0 R /Resources << /Font << /F1 4 0 R >> >> >>',
              b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
              stream(b'BT /F1 12 Tf (bounded PDF) Tj ET') if object_stream else stream(compressed,b'/Filter /FlateDecode')]
        if object_stream: objs.append(stream(compressed,b'/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode'))
        out=bytearray(b'%PDF-1.5\n');offs=[0]
        for j,obj in enumerate(objs,1):
            offs.append(len(out));out.extend(str(j).encode()+b' 0 obj\n'+obj+b'\nendobj\n')
        xref=len(out);out.extend(f'xref\n0 {len(offs)}\n0000000000 65535 f \n'.encode())
        for off in offs[1:]:out.extend(f'{off:010d} 00000 n \n'.encode())
        out.extend(f'trailer\n<< /Size {len(offs)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n'.encode())
        assert len(out)<1024*1024
        return bytes(out)
    (root/'bounded.pdf').write_bytes(pdf_stream_fixture(1))
    check('bounded compressed PDF parses through isolated worker',pdf_pages('bounded.pdf')[1]==['bounded PDF'])
    # A small malformed ObjStm reliably triggers lopdf's recoverable skip
    # independent of host CPU/allocator speed. The complete xref check must
    # refuse this partial object graph rather than rewrite it.
    small_obj=pdf_stream_fixture(1,True)
    assert b'\x78\xda' in small_obj
    malformed=small_obj.replace(b'\x78\xda',b'XX',1)
    (root/'malformed-object.pdf').write_bytes(malformed)
    malformed_info=call('get_file_info',{'deviceId':device,'path':'malformed-object.pdf'})['content'][0]['text']
    check('recoverable parser object-stream skip yields safe metadata fallback','isPdf: true' in malformed_info and 'totalPages: undefined' in malformed_info and 'title:' not in malformed_info)
    check('recoverable parser skip refuses atomic PDF mutation',call('write_pdf',{'deviceId':device,'path':'malformed-object.pdf','content':[{'type':'insert','pageIndex':1,'markdown':'no mutation'}]}).get('isError') is True and (root/'malformed-object.pdf').read_bytes()==malformed)
    (root/'large-stream.pdf').write_bytes(pdf_stream_fixture(300))
    (root/'large-object.pdf').write_bytes(pdf_stream_fixture(300,True))
    started=time.monotonic()
    res=call('read_file',{'deviceId':device,'path':'large-stream.pdf'})
    check('expanded PDF content rejected within worker deadline',res.get('isError') is True and 'PDF worker' in res['content'][0]['text'] and time.monotonic()-started<10)
    check('device still online and readable after worker memory limit',call('read_file',{'deviceId':device,'path':'fixture.txt'}).get('isError') is not True)
    info=call('get_file_info',{'deviceId':device,'path':'large-object.pdf'})['content'][0]['text']
    check('excessive PDF object stream cannot exhaust metadata worker','isPdf: true' in info and 'totalPages: undefined' in info and 'title:' not in info)
    check('PDF oversized object stream import refuses atomically',call('write_pdf',{'deviceId':device,'path':'nested.pdf','content':[{'type':'insert','pageIndex':0,'sourcePdfPath':'large-object.pdf'}]}).get('isError') is True and main_pdf.read_bytes()==original_pdf)
    check('PDF oversized object stream target mutation refuses atomically',call('write_pdf',{'deviceId':device,'path':'large-object.pdf','outputPath':'resource-stress-out.pdf','content':[{'type':'insert','pageIndex':0,'markdown':'test'}]}).get('isError') is True and not (root/'resource-stress-out.pdf').exists())
    if positive_url_fixture:
        url_pdf=(root/'large-stream.pdf').read_bytes();before=len(url_seen)
        res=urlcall(fixture_base+'/fixture.pdf')
        check('URL PDF high expansion fails inside worker after one download',res.get('isError') is True and len(url_seen)==before+1)
    check('valid PDF still readable after worker failures',pdf_pages('nested.pdf')[1]==['Alpha','Beta','Gamma'])
    # Only direct child processes of our synthetic test agent are inspected.
    children=set()
    for task in pathlib.Path(f'/proc/{agent.pid}/task').iterdir():
        try: children.update((task/'children').read_text().split())
        except FileNotFoundError:pass
    worker_children=[]
    for pid in children:
        try:
            if b'--internal-pdf-worker' in pathlib.Path(f'/proc/{pid}/cmdline').read_bytes():worker_children.append(pid)
        except FileNotFoundError:pass
    check('terminated PDF workers are reaped',not worker_children)
    main_pdf.chmod(0o640)
    check('PDF successful in-place edit retains permissions',not call('write_pdf',{'deviceId':device,'path':'nested.pdf','content':[{'type':'delete','pageIndexes':[0]}]}).get('isError') and main_pdf.stat().st_mode&0o777==0o640)

    with zipfile.ZipFile(root/'test.docx','w') as z:z.writestr('word/document.xml','<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>DOCX fixture</w:t></w:r></w:p></w:body></w:document>')
    check('DOCX text read','DOCX fixture' in call('read_file',{'deviceId':device,'path':'test.docx'})['content'][0]['text'])
    # Upstream DOCX editable view and numbered header/footer selection.
    doc=root/'edit.docx'
    ns='http://schemas.openxmlformats.org/wordprocessingml/2006/main'
    main=f'<w:document xmlns:w="{ns}"><w:body><w:p><w:r><w:t>你好 &amp; world</w:t></w:r></w:p><w:p><w:r><w:t>same</w:t></w:r></w:p><w:p><w:r><w:t>same</w:t></w:r></w:p></w:body></w:document>'
    header=lambda v:f'<w:hdr xmlns:w="{ns}"><w:p><w:r><w:t>{v}</w:t></w:r></w:p></w:hdr>'
    footer=f'<w:ftr xmlns:w="{ns}"><w:p><w:r><w:t>footer label</w:t></w:r></w:p></w:ftr>'
    parts={'word/document.xml':main.encode(),'word/header10.xml':header('header label').encode(),'word/header2.xml':header('header label').encode(),'word/footer1.xml':footer.encode(),'word/media/image.bin':b'\x00\xfffixture','word/styles.xml':b'<styles/>'}
    with zipfile.ZipFile(doc,'w',compression=zipfile.ZIP_DEFLATED) as z:
        for n,b in parts.items():z.writestr(n,b)
    doc.chmod(0o640)
    def docedit(old,new,count=1):
        return call('edit_block',{'deviceId':device,'file_path':'edit.docx','old_string':old,'new_string':new,'expected_replacements':count})
    def contents():
        with zipfile.ZipFile(doc) as z:return {n:z.read(n) for n in z.namelist()}
    raw=call('read_file',{'deviceId':device,'path':'edit.docx','offset':1,'length':4})
    check('DOCX raw XML offset shows original editable indentation',raw['content'][0]['text']=='[DOCX XML: lines 1-4 of 19 (14 remaining)]\n  <w:body>\n    <w:p>\n      <w:r>\n        <w:t>你好 &amp; world</w:t>')
    out=docedit('        <w:t>你好 &amp; world</w:t>','        <w:t>你好 Rust</w:t>')
    check('DOCX exact XML edit and localized characters',not out.get('isError') and contents()['word/document.xml']==main.replace('你好 &amp; world','你好 Rust').encode())
    check('DOCX preserves other ZIP part contents and ordinary permission bits',all(contents()[k]==v for k,v in parts.items() if k!='word/document.xml') and doc.stat().st_mode & 0o777==0o640)
    before=doc.read_bytes()
    out=docedit('same','bad')
    check('DOCX ambiguous count refuses without changing archive',out.get('isError') and 'found 2' in out['content'][0]['text'] and doc.read_bytes()==before)
    out=docedit('same','different',2)
    check('DOCX expected multiple occurrences replaced',not out.get('isError') and contents()['word/document.xml'].count(b'different')==2)
    out=docedit('header label','header changed')
    check('DOCX numbered header search chooses header2 before header10',not out.get('isError') and b'header changed' in contents()['word/header2.xml'] and contents()['word/header10.xml']==parts['word/header10.xml'])
    out=docedit('footer label','footer changed')
    check('DOCX footer fallback works',not out.get('isError') and b'footer changed' in contents()['word/footer1.xml'])
    before=doc.read_bytes()
    check('DOCX invalid XML edit refuses without corrupting package',docedit('</w:body>','</w:wrong>').get('isError') and doc.read_bytes()==before)
    check('DOCX malformed entity rejected without writing',docedit('你好 Rust','你好 &oops;').get('isError') and doc.read_bytes()==before)
    check('DOCX missing search refuses without mutation',docedit('missing fixture','bad').get('isError') and doc.read_bytes()==before)
    corrupt=root/'corrupt.docx'
    with zipfile.ZipFile(corrupt,'w') as z:z.writestr('word/document.xml',main);z.writestr('../escape.txt','no extraction')
    before=corrupt.read_bytes()
    check('DOCX unsafe ZIP names refused before editing',call('edit_block',{'deviceId':device,'file_path':'corrupt.docx','old_string':'same','new_string':'bad','expected_replacements':2}).get('isError') and corrupt.read_bytes()==before)
    from docx_metadata_parity import run as docx_metadata_parity
    docx_metadata_parity(root, device, call, check)
    # Exact reference snapshot produced by the frozen upstream DOCX handler.
    ref=json.loads((pathlib.Path(__file__).parent/'docx_outline_fixture.json').read_text())
    outline_file=root/'outline.docx'
    with zipfile.ZipFile(outline_file,'w',compression=zipfile.ZIP_DEFLATED) as z:
        for name,part in ref['parts'].items():z.writestr(name,part)
    output=call('read_file',{'deviceId':device,'path':'outline.docx'})
    check('DOCX outline exactly matches upstream heading/table/drawing/control/footer fixture',output['content'][0]['text']==ref['outline'])
    created=root/'created.docx'
    output=call('write_file',{'deviceId':device,'path':'created.docx','content':ref['createdInput']})
    check('DOCX creation succeeds via original write_file tool',not output.get('isError') and created.is_file())
    with zipfile.ZipFile(created) as z:actual={name:z.read(name).decode('utf-8') for name in z.namelist() if not name.endswith('/')}
    check('DOCX created package content exactly matches five upstream XML files',actual==ref['createdParts'])
    output=call('read_file',{'deviceId':device,'path':'created.docx'})
    check('created DOCX outline exactly matches upstream',output['content'][0]['text']==ref['createdOutline'])
    before=created.read_bytes()
    check('DOCX append refuses without modifying file',call('write_file',{'deviceId':device,'path':'created.docx','content':'extra','mode':'append'}).get('isError') and created.read_bytes()==before)
    check('DOCX invalid XML control input refuses without modifying file',call('write_file',{'deviceId':device,'path':'created.docx','content':'bad\x00text','mode':'rewrite'}).get('isError') and created.read_bytes()==before)
    created.chmod(0o640)
    check('DOCX rewrite retains ordinary permission bits',not call('write_file',{'deviceId':device,'path':'created.docx','content':'replacement','mode':'rewrite'}).get('isError') and created.stat().st_mode & 0o777==0o640)
    blocked=root/'blocked.docx';blocked.symlink_to(pathlib.Path(td)/'outside.txt')
    check('DOCX creation refuses external symlink',call('write_file',{'deviceId':device,'path':'blocked.docx','content':'bad'}).get('isError') and (pathlib.Path(td)/'outside.txt').read_text()=='not authorized')
    check('DOCX append cannot create a file',call('write_file',{'deviceId':device,'path':'missing.docx','content':'bad','mode':'append'}).get('isError') and not (root/'missing.docx').exists())
    with zipfile.ZipFile(root/'test.xlsx','w') as z:
        z.writestr('[Content_Types].xml','<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
        z.writestr('_rels/.rels','<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr('xl/workbook.xml','<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Demo" sheetId="1" r:id="rId1"/></sheets></workbook>')
        z.writestr('xl/_rels/workbook.xml.rels','<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
        z.writestr('xl/worksheets/sheet1.xml','<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Sheet fixture</t></is></c><c r="B1"><v>42</v></c></row></sheetData></worksheet>')
    cell=call('read_file',{'deviceId':device,'path':'test.xlsx','sheet':'Demo'});check('Excel sheet read parses real cells',not cell.get('isError') and 'Sheet fixture' in cell['content'][0]['text'] and '42' in cell['content'][0]['text'])
    selected=call('read_file',{'deviceId':device,'path':'test.xlsx','range':'B1:B1'});check('Excel range preserves numeric cell',json.loads(selected['content'][0]['text'].split('\n\n')[-1])==[[42]])

    from complex_file_parity import run as complex_file_parity
    complex_file_parity(root, device, call, check)
    from xlsx_hyperlink_parity import run as xlsx_hyperlink_parity
    xlsx_hyperlink_parity(root, device, call, check)
    from xlsx_merged_parity import run as xlsx_merged_parity
    xlsx_merged_parity(root, device, call, check)
    from xlsx_date_parity import run as xlsx_date_parity
    xlsx_date_parity(root, device, call, check)

    # Original ExcelJS-produced workbook and expected typed range edits.
    import xml.etree.ElementTree as ET
    xref=json.loads((pathlib.Path(__file__).parent/'excel_range_fixture.json').read_text())
    xfile=root/'range.xlsx';xfile.write_bytes(base64.b64decode(xref['initial']));xfile.chmod(0o640)
    def xedit(spec,content):
        return call('edit_block',{'deviceId':device,'file_path':'range.xlsx','range':spec,'content':content})
    def xparts():
        with zipfile.ZipFile(xfile) as z:return {n:z.read(n) for n in z.namelist()}
    before_parts=xparts()
    for i,e in enumerate(xref['edits']):
        result=xedit(e['range'],e['content'] if i!=1 else json.dumps(e['content']))
        check('XLSX range edit original fixture '+str(i),not result.get('isError'))
    after_parts=xparts()
    check('XLSX edits preserve non-target ZIP members and file permissions',set(before_parts)==set(after_parts) and all(after_parts[k]==v for k,v in before_parts.items() if k!='xl/worksheets/sheet1.xml') and xfile.stat().st_mode & 0o777==0o640)
    rel='{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
    ss=ET.fromstring(after_parts['xl/sharedStrings.xml'])
    shared=[''.join(t.text or '' for t in n.iter(rel+'t')) for n in ss.findall(rel+'si')]
    def cells(xml):
        out={}
        for c in ET.fromstring(xml).iter(rel+'c'):
            t=c.get('t');v=c.find(rel+'v');f=c.find(rel+'f')
            if f is not None:
                val={'formula':f.text}
                if v is not None and v.text is not None:val['result']=float(v.text)
            elif t=='s':val=shared[int(v.text)]
            elif t=='inlineStr':val=''.join(n.text or '' for n in c.iter(rel+'t'))
            elif t=='b':val=v.text=='1'
            elif v is not None and v.text is not None:val=float(v.text)
            else:val=None
            out[c.get('r')]=val
        return out
    vals=cells(after_parts['xl/worksheets/sheet1.xml']);other=cells(after_parts['xl/worksheets/sheet2.xml'])
    check('XLSX typed cells and formulas match actual upstream result',all(vals.get(k)==v for k,v in xref['expected']['cells'].items()))
    check('XLSX other sheet values and formula unchanged',all(other.get(k)==v for k,v in xref['expected']['other'].items()))
    b2=lambda xml:next(c for c in ET.fromstring(xml).iter(rel+'c') if c.get('r')=='B2')
    check('XLSX existing cell style retained',b2(before_parts['xl/worksheets/sheet1.xml']).get('s')==b2(after_parts['xl/worksheets/sheet1.xml']).get('s') and b2(after_parts['xl/worksheets/sheet1.xml']).get('s') is not None)
    if os.environ.get('AIC_EXCEL_TEST_EXPORT'):
        pathlib.Path(os.environ['AIC_EXCEL_TEST_EXPORT']).write_bytes(xfile.read_bytes())
    prev=xfile.read_bytes()
    for spec,content in [('My Sheet!A1:A1',[[1,2]]),('My Sheet!XFE1',[[1]]),('Invalid/Name!A1',[[1]]),('My Sheet!A1',[[{'richText':[]}]]),('My Sheet!A1',[1])]:
        check('unsafe/invalid XLSX range safely refused '+spec,xedit(spec,content).get('isError') and xfile.read_bytes()==prev)
    # A7:B7 is one logical merged cell: changing the master changes its displayed child.
    check('XLSX merged master range edit succeeds',not xedit('My Sheet!A7',[[5]]).get('isError'))
    merged_parts=xparts()
    if os.environ.get('AIC_EXCEL_MERGED_MASTER_EXPORT'):
        pathlib.Path(os.environ['AIC_EXCEL_MERGED_MASTER_EXPORT']).write_bytes(xfile.read_bytes())
    merged_xml=ET.fromstring(merged_parts['xl/worksheets/sheet1.xml'])
    merged_vals=cells(merged_parts['xl/worksheets/sheet1.xml'])
    old_vals=cells(after_parts['xl/worksheets/sheet1.xml'])
    check('XLSX merged master edit preserves merge and unrelated cells/styles/parts',
          [c.get('ref') for c in merged_xml.iter(rel+'mergeCell')]==['A7:B7'] and
          merged_vals.get('A7')==5 and merged_vals.get('B7') is None and
          all(merged_vals.get(k)==v for k,v in old_vals.items() if k not in ('A7','B7')) and
          b2(after_parts['xl/worksheets/sheet1.xml']).get('s')==b2(merged_parts['xl/worksheets/sheet1.xml']).get('s') and
          set(merged_parts)==set(after_parts) and
          all(merged_parts[k]==v for k,v in after_parts.items() if k!='xl/worksheets/sheet1.xml') and xfile.stat().st_mode & 0o777==0o640)
    selected=call('read_file',{'deviceId':device,'path':'range.xlsx','sheet':'My Sheet','range':'A7:B7'})
    check('XLSX merged master edit displays identical value in both coordinates',
          not selected.get('isError') and json.loads(selected['content'][0]['text'].split('\n\n')[-1])==[[5,5]])
    # Whole-sheet edit clears values, not the existing merge geometry or styles.
    check('XLSX whole merged sheet edit succeeds',not xedit('My Sheet',[[1]]).get('isError'))
    cleared=xparts()
    if os.environ.get('AIC_EXCEL_MERGED_WHOLE_EXPORT'):
        pathlib.Path(os.environ['AIC_EXCEL_MERGED_WHOLE_EXPORT']).write_bytes(xfile.read_bytes())
    cleared_xml=ET.fromstring(cleared['xl/worksheets/sheet1.xml'])
    cleared_vals=cells(cleared['xl/worksheets/sheet1.xml'])
    check('XLSX whole merged sheet clears old values and preserves merge/styles/non-target parts',
          cleared_vals.get('A1')==1 and all(v is None for k,v in cleared_vals.items() if k!='A1') and
          [c.get('ref') for c in cleared_xml.iter(rel+'mergeCell')]==['A7:B7'] and
          b2(merged_parts['xl/worksheets/sheet1.xml']).get('s')==b2(cleared['xl/worksheets/sheet1.xml']).get('s') and
          set(cleared)==set(merged_parts) and
          all(cleared[k]==v for k,v in merged_parts.items() if k!='xl/worksheets/sheet1.xml') and xfile.stat().st_mode & 0o777==0o640)
    selected=call('read_file',{'deviceId':device,'path':'range.xlsx','sheet':'My Sheet','range':'A7:B7'})
    check('XLSX whole merged sheet edit clears displayed merged values',
          not selected.get('isError') and json.loads(selected['content'][0]['text'].split('\n\n')[-1])==[[None,None]])
    # Real upstream whole-sheet edits and new worksheet creation.
    sx=json.loads((pathlib.Path(__file__).parent/'excel_sheet_fixture.json').read_text())
    sfile=root/'sheets.xlsx';sfile.write_bytes(base64.b64decode(sx['initial']));sfile.chmod(0o640)
    def sedits(spec,content):
        return call('edit_block',{'deviceId':device,'file_path':'sheets.xlsx','range':spec,'content':content})
    def sparts():
        with zipfile.ZipFile(sfile) as z:return {n:z.read(n) for n in z.namelist()}
    original=sparts()
    for e in sx['edits']:
        check('XLSX whole/new sheet edit '+e['range'],not sedits(e['range'],e['content']).get('isError'))
    edited=sparts()
    check('new worksheet adds two parts without changing other worksheet or styles','xl/worksheets/sheet4.xml' in edited and 'xl/worksheets/sheet5.xml' in edited and edited['xl/worksheets/sheet2.xml']==original['xl/worksheets/sheet2.xml'] and edited['xl/styles.xml']==original['xl/styles.xml'] and sfile.stat().st_mode & 0o777==0o640)
    workbook=ET.fromstring(edited['xl/workbook.xml'])
    sheet_names=[el.get('name') for el in workbook.iter(rel+'sheet')]
    check('new worksheet list matches actual upstream order',sheet_names==sx['expected']['names'])
    shared=[''.join(t.text or '' for t in n.iter(rel+'t')) for n in ET.fromstring(edited['xl/sharedStrings.xml']).findall(rel+'si')]
    for idx,name in enumerate(sheet_names,1):
        vals=cells(edited[f'xl/worksheets/sheet{idx}.xml'])
        check('whole-sheet result matches upstream '+name,all(vals.get(k)==v for k,v in sx['expected']['cells'][name].items()))
    def styled(xml,ref):return next(c.get('s') for c in ET.fromstring(xml).iter(rel+'c') if c.get('r')==ref)
    check('whole-sheet clear preserves existing styled cells',styled(edited['xl/worksheets/sheet1.xml'],'B2')==styled(original['xl/worksheets/sheet1.xml'],'B2') and styled(edited['xl/worksheets/sheet1.xml'],'E5')==styled(original['xl/worksheets/sheet1.xml'],'E5') and styled(edited['xl/worksheets/sheet3.xml'],'C3')==styled(original['xl/worksheets/sheet3.xml'],'C3'))
    prev=sfile.read_bytes()
    check('invalid new sheet name leaves package byte-identical',sedits('Bad/Name',[[1]]).get('isError') and sfile.read_bytes()==prev)
    check('case-insensitive duplicate new sheet refused without mutation',sedits('existing',[[1]]).get('isError') and sfile.read_bytes()==prev)
    # Malformed relationship paths must not be followed or overwritten.
    badrel=root/'badrelation.xlsx'
    relns='{http://schemas.openxmlformats.org/package/2006/relationships}'
    relroot=ET.fromstring(original['xl/_rels/workbook.xml.rels'])
    for node in relroot.findall(relns+'Relationship'):
        if node.get('Type','').endswith('/worksheet'):
            node.set('Target','worksheets/../worksheets/sheet1.xml');break
    # Keep root namespace unprefixed like actual OPC, and leave all other original parts unchanged.
    ET.register_namespace('',relns[1:-1])
    with zipfile.ZipFile(badrel,'w',compression=zipfile.ZIP_DEFLATED) as z:
        for n,v in original.items():z.writestr(n,ET.tostring(relroot) if n=='xl/_rels/workbook.xml.rels' else v)
    bad_before=badrel.read_bytes()
    check('unsafe worksheet relationship rejected during new sheet creation',call('edit_block',{'deviceId':device,'file_path':'badrelation.xlsx','range':'New','content':[[1]]}).get('isError') and badrel.read_bytes()==bad_before)
    check('reserved Excel worksheet name safely refused',sedits('History',[[1]]).get('isError') and sfile.read_bytes()==prev)
    if os.environ.get('AIC_EXCEL_SHEET_EXPORT'):pathlib.Path(os.environ['AIC_EXCEL_SHEET_EXPORT']).write_bytes(sfile.read_bytes())
    # Write-file creation/append fixture generated by real original ExcelJS handler.
    wx=json.loads((pathlib.Path(__file__).parent/'excel_write_fixture.json').read_text())
    wdir=root/'write-fixture';wdir.mkdir()
    for name in ['existing.xlsx','rewrite.xlsx']:
        (wdir/name).write_bytes(base64.b64decode(wx['initial']))
        (wdir/name).chmod(0o640)
    def wparts(name):
        with zipfile.ZipFile(wdir/name) as z:return {n:z.read(n) for n in z.namelist()}
    orig=wparts('existing.xlsx')
    for op in wx['steps']:
        res=call('write_file',{'deviceId':device,'path':'write-fixture/'+op['file'],'mode':op['mode'],'content':op['content']})
        check('XLSX write_file '+op['mode']+' '+op['file'],not res.get('isError'))
    for name,expected in wx['expected'].items():
        parts=wparts(name);book=ET.fromstring(parts['xl/workbook.xml'])
        names=[e.get('name') for e in book.iter(rel+'sheet')]
        check('XLSX write preserves original sheet order '+name,names==expected['names'])
        shared=[''.join(t.text or '' for t in n.iter(rel+'t')) for n in ET.fromstring(parts['xl/sharedStrings.xml']).findall(rel+'si')] if 'xl/sharedStrings.xml' in parts else []
        for idx,sname in enumerate(names,1):
            vals=cells(parts[f'xl/worksheets/sheet{idx}.xml'])
            check('XLSX original write/append cell values '+name+' '+sname,all(vals.get(k)==v for k,v in expected['cells'][sname].items()))
    after=wparts('existing.xlsx')
    check('XLSX append preserves unrelated sheet and styles and file permissions',all(after[n]==v for n,v in orig.items() if n!='xl/worksheets/sheet1.xml') and (wdir/'existing.xlsx').stat().st_mode & 0o777==0o640)
    old=(wdir/'multi.xlsx').read_bytes()
    check('invalid later named sheet does not partially append earlier sheet',call('write_file',{'deviceId':device,'path':'write-fixture/multi.xlsx','content':'{"Zeta":[["not written"]],"Bad/Name":[[1]]}','mode':'append'}).get('isError') and (wdir/'multi.xlsx').read_bytes()==old)
    check('malformed Excel write JSON refuses without mutation',call('write_file',{'deviceId':device,'path':'write-fixture/multi.xlsx','content':'not json','mode':'rewrite'}).get('isError') and (wdir/'multi.xlsx').read_bytes()==old)
    check('duplicate named sheets in Excel JSON refuses without mutation',call('write_file',{'deviceId':device,'path':'write-fixture/multi.xlsx','content':'{"A":[[1]],"A":[[2]]}','mode':'rewrite'}).get('isError') and (wdir/'multi.xlsx').read_bytes()==old)
    (wdir/'external.xlsx').symlink_to(pathlib.Path(td)/'outside.txt')
    check('XLSX write_file external symlink denied',call('write_file',{'deviceId':device,'path':'write-fixture/external.xlsx','content':'[[1]]'}).get('isError') and (pathlib.Path(td)/'outside.txt').read_text()=='not authorized')
    oversized=wdir/'large.xlsx';oversized.write_bytes(b'x'*(1024*1024+1))
    large_before=oversized.read_bytes()
    check('existing oversized XLSX rewrite refused without data loss',call('write_file',{'deviceId':device,'path':'write-fixture/large.xlsx','content':'[[1]]','mode':'rewrite'}).get('isError') and oversized.read_bytes()==large_before)
    if os.environ.get('AIC_EXCEL_WRITE_EXPORT'):
        wd=pathlib.Path(os.environ['AIC_EXCEL_WRITE_EXPORT']);wd.mkdir(exist_ok=True)
        for name in wx['expected']:(wd/name).write_bytes((wdir/name).read_bytes())
    # Exact upstream ExcelJS read pagination, types, sheet selection and metadata.
    rx=json.loads((pathlib.Path(__file__).parent/'excel_read_fixture.json').read_text())
    rfile=root/'read-original.xlsx';rfile.write_bytes(base64.b64decode(rx['initial']));rfile.chmod(0o640)
    for i,case in enumerate(rx['cases']):
        result=call('read_file',{'deviceId':device,'path':'read-original.xlsx',**case['args']})
        actual=result['content'][0]['text'].replace(str(rfile),'<FILE>')
        if actual!=case['expected']:print('DIFFERENTIAL read',i,repr(actual),repr(case['expected']),flush=True)
        check('Excel read exact upstream case '+str(i),not result.get('isError') and actual==case['expected'])
    info=call('get_file_info',{'deviceId':device,'path':'read-original.xlsx'})
    infotext=info['content'][0]['text']
    check('Excel file info matches upstream actual worksheet dimensions',all(f"  [{i}] {{ name: {t['name']}, rowCount: {t['rowCount']}, colCount: {t['colCount']} }}" in infotext for i,t in enumerate(rx['sheets'])) and f'size: {rfile.stat().st_size}' in infotext and 'isExcelFile: true' in infotext)
    check('Excel file info reports actual permission and timestamps','permissions: 640' in infotext and 'modified: "' in infotext and 'fileType: excel' in infotext)
    check('Excel read invalid index denied',call('read_file',{'deviceId':device,'path':'read-original.xlsx','sheet':'99'}).get('isError'))
    check('Excel read excessive requested slice denied',call('read_file',{'deviceId':device,'path':'read-original.xlsx','range':'A1:XFD100'}).get('isError'))
    (root/'pixel.png').write_bytes(base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/b9sAAAAASUVORK5CYII='));img=call('read_file',{'deviceId':device,'path':'pixel.png'});check('image returned as MCP image content',img['content'][0]['text']=='Image file: pixel.png (image/png)\n' and img['content'][1]['type']=='image' and img['content'][1]['mimeType']=='image/png')
    multi=call('read_multiple_files',{'deviceId':device,'paths':['fixture.txt','trimmed.pdf','pixel.png']});check('multiple formats returned in one MCP request',any(x['type']=='image' for x in multi['content']) and any('second page' in x.get('text','') for x in multi['content']))


    check('set non-default preferences before restart',not setcfg('fileReadLineLimit',1).get('isError') and not setcfg('fileWriteLineLimit',7).get('isError'))
    check('agent credential private',(pathlib.Path(statepath)/'credential.json').stat().st_mode & 0o777==0o600)
    check('database private',pathlib.Path(dbpath).stat().st_mode & 0o777==0o600)
    # The bounded 512-call history may have evicted the earlier deferred call
    # by this point. Create a fresh completed deferred result to test persistence,
    # rather than expecting the original call to outlive the retention window.
    late=rpc('tools/call',{'name':'start_process','arguments':{'deviceId':device,'command':slow_cmd,'timeout_ms':1000}})
    persisted_id=late['structuredContent']['call_id']
    for _ in range(100):
        persisted_status=call('get_tool_result',{'call_id':persisted_id})['structuredContent']
        if persisted_status.get('result') is not None:break
        time.sleep(.05)
    check('fresh deferred call completed immediately before relay restart',
          persisted_status['status']=='completed' and persisted_status['result']['structuredContent']['status']=='finished')
    active=call('start_process',{'deviceId':device,'command':'cat','timeout_ms':100});activepid=active['structuredContent']['pid']
    check('shutdown affects only remote agent',not call('shutdown',{'deviceId':device}).get('isError'));agent.wait(timeout=10);check('agent exited cleanly on shutdown',agent.returncode==0)
    check('shutdown cleans its owned running child',not pathlib.Path(f'/proc/{activepid}').exists())
    server.terminate();server.wait(timeout=5)
    interrupted=str(uuid.uuid4());record={'id':interrupted,'device':device,'tool':'write_file','created':int(time.time()),'status':'executing','deferred':True,'result':None}
    with sqlite3.connect(dbpath) as d:d.execute('INSERT INTO remote_calls(id,created,status,record_json) VALUES(?,?,?,?)',(interrupted,record['created'],'executing',json.dumps(record)))
    bind=base.removeprefix('http://');server=subprocess.Popen([str(BIN/'server'),bind,dbpath],env={**os.environ,'AIC_TEST_OWNER_TOKEN':secret},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=server.stdout.readline();assert 'isolated preview' in line,line
    session=None;protocol='2025-11-25'
    check('pairing identity survives relay restart',any(d['id']==device and d['status']=='offline' for d in req('/devices',None,secret)[1]))
    agent=subprocess.Popen(agent_args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=agent.stdout.readline();check('agent reconnects with saved device credential without pairing','Device ready' in line)
    rpc('initialize',{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'smoke-client','version':'1.0'}})
    req('/mcp',{'jsonrpc':'2.0','method':'notifications/initialized'},secret,True)
    check('read and write preferences survive real agent restart',getcfg()['fileReadLineLimit']==1 and getcfg()['fileWriteLineLimit']==7)
    check('persisted read limit is enforced after restart',call('read_file',a)['content'][0]['text']=='[Reading 1 lines from start (total: 2 lines, 1 remaining)]\n\nAI Commander fixture')
    check('reset restored preferences',not setcfg('fileReadLineLimit',None).get('isError') and not setcfg('fileWriteLineLimit',None).get('isError'))
    check('MCP roundtrip works across both process restarts',call('read_file',a)['content'][0]['text']=='[Reading 2 lines from start (total: 2 lines, 0 remaining)]\n\nAI Commander fixture\nsecond line')
    check('completed call result persisted across relay restart',call('get_tool_result',{'call_id':persisted_id})['structuredContent']['result']==persisted_status['result'])
    unknown=call('get_tool_result',{'call_id':interrupted})['structuredContent'];check('interrupted mutating call never gets silently retried',unknown['status']=='interrupted' and unknown['result']['isError'] is True)
    check('local history survived agent restart',len(json.loads(call('get_recent_tool_calls',{'deviceId':device,'toolName':'write_file'})['content'][0]['text']))>=1)
    check('support case survives relay restart',not call('read_remote_support_article',{'article_id':'device-offline','support_case_id':sc}).get('isError'))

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
