"""Actual named i/o tenant isolation; invoked by tenant_account_http only.
Uses two independently authorized accounts on the same actual DCR client,
real installed ordinary-UID native runtime, and synthetic private files.
No production endpoints or credentials."""
import hashlib,json,os,pathlib,re,secrets,select,subprocess,tempfile,time,uuid

BIN=pathlib.Path(__file__).resolve().parents[1]/'target/debug'

def execute(req,issuer,resource,ca_cert,A,Acsrf,B,Bcsrf,A2,Btoken,shared,check,browser_check=None):
    assert os.geteuid()!=0 and issuer.startswith('https://localhost:') and resource==issuer+'/mcp'
    mode='full_current_account_v1'
    Aheaders={'Cookie':A,'Origin':issuer,'X-AIC-CSRF':Acsrf}
    Bheaders={'Cookie':B,'Origin':issuer,'X-AIC-CSRF':Bcsrf}
    native=BIN/'agent'
    binary_hash=hashlib.sha256(native.read_bytes()).hexdigest()
    env={**{k:v for k,v in os.environ.items() if not k.startswith('AIC_')},'AIC_TLS_CA':str(ca_cert)}
    def tool(token,name,args=None):
        st,b,h= req('/mcp',obj={'jsonrpc':'2.0','id':905,'method':'tools/call','params':{'name':name,'arguments':args or {}}},
                   headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        # Report bounded protocol/status only, never raw content or credentials.
        ctype=(h.get('Content-Type') or '').split(';')[0]
        if st==200 and ctype=='text/event-stream' and isinstance(b.get('raw'),str):
            # MCP transport permits SSE as advertised in Accept. A single
            # matching JSON-RPC result event is required; no arbitrary raw output.
            events=[]
            for block in b['raw'].replace('\r\n','\n').split('\n\n'):
                data='\n'.join(line[6:] for line in block.splitlines() if line.startswith('data: '))
                if data:
                    event=json.loads(data)
                    if event.get('id')==905:events.append(event)
            if len(events)==1:b=events[0]
        if not (st==200 and 'result' in b):
            auth_hint=h.get('WWW-Authenticate') or ''
            hint=next((v for v in ('invalid_token','insufficient_scope') if v in auth_hint),'none')
            error=b.get('error')
            allowed_error=error if isinstance(error,str) and error in ('authorization_service_unavailable','authorization storage unavailable','owner authentication required') else ('jsonrpc' if isinstance(error,dict) else 'other')
            rpc_code=error.get('code') if isinstance(error,dict) and isinstance(error.get('code'),int) else None
            raise AssertionError(f'actual MCP request failed: status={st},content-type={ctype},auth={hint},error={allowed_error},rpc_code={rpc_code},has_raw={"raw" in b},has_result={"result" in b}')
        return b['result']
    def listing(token):
        result=tool(token,'list_devices')
        assert not result.get('isError',False)
        return {row['id']:row for row in json.loads(result['content'][0]['text'])}
    def owner_rows(headers):
        st,b,_=req('/devices',headers=headers)
        assert st==200 and isinstance(b,list)
        return {row['id']:row for row in b}
    def complete(token,result):
        deadline=time.monotonic()+20
        while True:
            content=result.get('structuredContent') or {}
            if content.get('status') not in ('pending','executing','deferred'):return result
            cid=content.get('call_id');assert cid and time.monotonic()<deadline
            time.sleep(.1);result=tool(token,'get_tool_result',{'call_id':cid})
    def message(result):
        return result['content'][0]['text']
    def wait_ready(headers,id):
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            row=owner_rows(headers).get(id,{})
            if row.get('status')=='online':return row
            time.sleep(.1)
        raise AssertionError('actual native runtime not online')
    def read_line_code(p):
        buf=b'';deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            ready,_,_=select.select([p.stdout],[],[],max(0,deadline-time.monotonic()))
            assert ready and p.poll() is None
            chunk=os.read(p.stdout.fileno(),4096)
            assert chunk and len(buf)+len(chunk)<=8192
            buf+=chunk
            codes=re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$',buf,re.MULTILINE)
            if codes:
                assert len(codes)==1
                return codes[0].decode('ascii')
        raise AssertionError('native pairing code timeout')
    def call_ok(*args):
        p=subprocess.run(list(map(str,args)),env=env,capture_output=True,timeout=20)
        assert p.returncode==0,'actual native command failed'
    processes=[];devices=[]
    with tempfile.TemporaryDirectory(prefix='aic-tenant-actual-') as td:
        td=pathlib.Path(td).resolve();td.chmod(0o700)
        try:
            def create(label,owner,foreign,token):
                root=td/label;root.mkdir(mode=0o700)
                sentinel='synthetic-tenant-'+label+'-'+secrets.token_hex(16)
                (root/'proof.txt').write_text(sentinel)
                prefix=root/'installed'
                call_ok(native,'install','--prefix',prefix,'--sha256',binary_hash,'--relay',issuer,'--root',root,'--name','tenant-'+label,
                        '--access-mode','os-user','--confirm-os-user-access','--allow-remote-https')
                installed=prefix/'agent'
                p=subprocess.Popen([str(installed),'remote','--pair-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
                processes.append(p)
                code=read_line_code(p)
                st,opts,_=req('/device/verify',obj={'user_code':code},headers=owner)
                check('actual native '+label+' pair immutable account claim',st==200 and opts['requested_access']==mode and 'eligible_clients' not in opts and 'selected_client_id' not in opts)
                unknown='FFFF00000000' if code!='FFFF00000000' else 'EEEE00000000'
                foreign_verify=req('/device/verify',obj={'user_code':code},headers=foreign)[:2]
                check('other account same DCR cannot view claimed '+label+' pair code',foreign_verify==req('/device/verify',obj={'user_code':unknown},headers=foreign)[:2] and foreign_verify[0]==404)
                foreign_approve=req('/device/approve',obj={'user_code':code},headers=foreign)[:2]
                check('other account cannot approve claimed '+label+' pair',foreign_approve==req('/device/approve',obj={'user_code':unknown},headers=foreign)[:2] and foreign_approve[0]==404)
                st,body,_=req('/device/approve',obj={'user_code':code},headers=owner)
                assert st==200 and body=={'approved':True,'requested_access':mode}
                p.communicate(timeout=20);assert p.returncode==0
                receipt=json.loads((prefix/'os-user-pair.json').read_text())
                # Actual receipt is local protected storage; never log token.
                id=receipt['device_id'];uuid.UUID(id)
                devices.append((owner,id))
                check('paired '+label+' is visible only to its verified account',id in owner_rows(owner) and id not in owner_rows(foreign) and id in listing(token))
                launch=(prefix/'launch.json').read_bytes()
                call_ok(installed,'remote','--verify-os-user','--prefix',prefix)
                check('dormant verified '+label+' remains offline',owner_rows(owner)[id]['status']=='offline')
                if os.environ.get('AIC_TEST_SIGNED_UPDATE')=='1':
                    call_ok(installed,'remote','--allow-web-updates','--prefix',prefix)
                runtime=subprocess.Popen([str(installed),'remote','--run-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                processes.append(runtime)
                row=wait_ready(owner,id)
                check('actual same-account '+label+' active native runtime reports platform',row.get('platform')=='linux' and runtime.poll() is None and (prefix/'launch.json').read_bytes()==launch)
                return id,root,sentinel,runtime,receipt
            a,ar,sa,ap,ra=create('A',Aheaders,Bheaders,A2)
            b,br,sb,bp,rb=create('B',Bheaders,Aheaders,Btoken)
            check('two actual native online devices independently scoped despite same DCR',set(listing(A2))=={a} and set(listing(Btoken))=={b} and set(owner_rows(Aheaders))=={a} and set(owner_rows(Bheaders))=={b})
            if os.environ.get('AIC_TEST_SIGNED_UPDATE')=='1':
                offer=owner_rows(Aheaders)[a]['update']
                second=owner_rows(Bheaders)[b]['update']
                # A copy of B's valid private decision cannot authorize A.
                permission=ar/'installed'/'web-update-consent'
                permission.write_bytes((br/'installed'/'web-update-consent').read_bytes())
                # Only B still has consent now. The first offer must be rejected
                # without stopping its otherwise valid device connection.
                payload={'device_id':a,'offer_id':offer['id']}
                denied=req('/device/update',obj=payload,headers=Bheaders)[:2]
                unknown=req('/device/update',obj={**payload,'device_id':str(uuid.uuid4())},headers=Bheaders)[:2]
                check('other tenant with exact offer cannot update or infer device existence',
                      denied[0]==404 and denied==unknown and owner_rows(Aheaders)[a]['update']==offer)
                check('owner update cannot be redirected to another device',
                      req('/device/update',obj={**payload,'device_id':b},headers=Aheaders)[0]==404)
                check('copied permission from another account rejects update without a handoff',
                      req('/device/update',obj=payload,headers=Aheaders)[0]==409 and
                      not (td/'handoff').exists() and owner_rows(Aheaders)[a]['status']=='online')
                payload={'device_id':b,'offer_id':second['id']}
                check('current tenant can claim own offer once',
                      req('/device/update',obj=payload,headers=Bheaders)[:2]==(200,{'status':'requested','version':os.environ.get('AIC_TEST_SIGNED_UPDATE_VERSION','v0.3.1')}))
                deadline=time.monotonic()+5
                while not (td/'handoff').exists() and time.monotonic()<deadline:time.sleep(.05)
                check('local verification is bound to exact tenant offer',
                      (td/'handoff').read_text()==second['id'] and
                      req('/device/update',obj=payload,headers=Bheaders)[0]==409)
            if browser_check:browser_check()
            for token,own,other,root,sentinel in [(A2,a,b,ar,sa),(Btoken,b,a,br,sb)]:
                result=complete(token,tool(token,'read_file',{'path':str(root/'proof.txt')}))
                check('implicit device resolves only own online device',not result.get('isError',False) and sentinel in message(result))
                result=complete(token,tool(token,'read_file',{'deviceId':own,'path':str(root/'proof.txt')}))
                check('explicit same-tenant actual read succeeds',not result.get('isError',False) and sentinel in message(result))
                wrong=tool(token,'read_file',{'deviceId':other,'path':str(root/'proof.txt')})
                missing=tool(token,'read_file',{'deviceId':str(uuid.uuid4()),'path':str(root/'proof.txt')})
                check('foreign device and unknown device exact generic MCP denial',wrong.get('isError') is True and message(wrong)==message(missing))
                usage=tool(token,'who_am_i')['structuredContent']['usage']
                check('usage counts only own device and retained actual calls',usage['paired_devices']==1 and usage['online_devices']==1 and usage['retained_remote_calls']==2)
                unknown=tool(token,'get_tool_result',{'call_id':str(uuid.uuid4())})
                check('unknown retained result is generic denial',unknown.get('isError') is True)
            # A cloud alias is presentation metadata only, never a new grant.
            launch_before=(ar/'installed'/'launch.json').read_bytes()
            pair_before=(ar/'installed'/'os-user-pair.json').read_bytes()
            payload={'device_id':a,'alias':'华为 服务器 A'}
            check('foreign owner cannot rename existing or unknown device',req('/device/rename',obj=payload,headers=Bheaders)[0]==404 and req('/device/rename',obj={**payload,'device_id':str(uuid.uuid4())},headers=Bheaders)[0]==404)
            check('rename requires browser CSRF',req('/device/rename',obj=payload,headers={'Cookie':A,'Origin':issuer})[0] in (401,403))
            check('rename rejects UUID-shaped aliases',req('/device/rename',obj={**payload,'alias':b},headers=Aheaders)[0]==400)
            check('rename exact owner device',req('/device/rename',obj=payload,headers=Aheaders)[:2]==(200,{'renamed':True,'device_id':a}))
            row=owner_rows(Aheaders)[a]
            mcp=listing(A2)[a]
            check('owner dashboard and MCP aliases are identical with original preserved',all(x['device_name']=='华为 服务器 A' and x['device_alias']=='华为 服务器 A' and x['original_device_name']=='tenant-A' for x in (row,mcp)))
            result=complete(A2,tool(A2,'read_file',{'deviceId':'华为 服务器 a','path':str(ar/'proof.txt')}))
            check('actual MCP by case-insensitive Chinese alias reads only the exact owned device',not result.get('isError',False) and sa in message(result))
            wrong=tool(Btoken,'read_file',{'deviceId':'华为 服务器 A','path':str(br/'proof.txt')})
            missing=tool(Btoken,'read_file',{'deviceId':'nonexistent-alias','path':str(br/'proof.txt')})
            check('foreign alias generic MCP denial',wrong.get('isError') is True and message(wrong)==message(missing))
            check('same display alias allowed in independent account',req('/device/rename',obj={'device_id':b,'alias':'华为 服务器 A'},headers=Bheaders)[0]==200)
            result=complete(Btoken,tool(Btoken,'read_file',{'deviceId':'华为 服务器 A','path':str(br/'proof.txt')}))
            check('same alias resolves to B account only',not result.get('isError',False) and sb in message(result))
            check('rename never modifies local agent launch or paired credential',launch_before==(ar/'installed'/'launch.json').read_bytes() and pair_before==(ar/'installed'/'os-user-pair.json').read_bytes() and ap.poll() is None)
            check('restore default name and retain id',req('/device/rename',obj={'device_id':a,'alias':None},headers=Aheaders)[0]==200 and listing(A2)[a]['device_name']=='tenant-A' and 'device_alias' not in listing(A2)[a])
            check('restore B original name',req('/device/rename',obj={'device_id':b,'alias':None},headers=Bheaders)[0]==200 and listing(Btoken)[b]['device_name']=='tenant-B')
            # Actual owned one-second process crosses the fixed 500ms relay
            # boundary; result id is real, not fabricated or guessed.
            late=tool(A2,'start_process',{'deviceId':a,'command':'sleep 1','timeout_ms':2000})
            cid=(late.get('structuredContent') or {}).get('call_id')
            check('actual owned process produces deferred call identifier',bool(cid))
            missing=tool(Btoken,'get_tool_result',{'call_id':str(uuid.uuid4())})
            foreign=tool(Btoken,'get_tool_result',{'call_id':cid})
            check('foreign live deferred result exact unknown',foreign.get('isError') is True and message(foreign)==message(missing))
            done=complete(A2,late)
            check('actual same-owner deferred result completes',not done.get('isError',False))
            foreign=tool(Btoken,'get_tool_result',{'call_id':cid})
            check('foreign completed retained result exact unknown',foreign.get('isError') is True and message(foreign)==message(missing))
            check('deferred call list is account-scoped',cid in message(tool(A2,'list_remote_tool_calls')) and cid not in message(tool(Btoken,'list_remote_tool_calls')))
            case=tool(A2,'search_remote_support',{'query':'native device offline','kind':'problem'})['structuredContent']['support_case_id']
            foreign=tool(Btoken,'search_remote_support',{'query':'native device offline','kind':'problem','support_case_id':case})
            missing=tool(Btoken,'search_remote_support',{'query':'native device offline','kind':'problem','support_case_id':str(uuid.uuid4())})
            check('foreign support case exact unknown and original owner still allowed',foreign.get('isError') is True and message(foreign)==message(missing) and not tool(A2,'search_remote_support',{'query':'native device offline','kind':'problem','support_case_id':case}).get('isError',False))
            for owner,foreign,own,other in [(Aheaders,Bheaders,a,b),(Bheaders,Aheaders,b,a)]:
                for path in ('/device/disconnect','/device/revoke'):
                    f=req(path,obj={'device_id':own},headers=foreign)[:2]
                    check('foreign management action indistinguishable from unknown',f[0]==404 and f==req(path,obj={'device_id':str(uuid.uuid4())},headers=foreign)[:2])
                st,rows,_=req('/audit',headers=owner)
                check('durable browser audit contains only own device',st==200 and isinstance(rows,list) and all(row.get('device') in (None,own) for row in rows) and any(row.get('device')==own for row in rows))
            # Explicit owner-only revoke terminates actual A session, never B
            # despite the identical selected OAuth client ID.
            assert req('/device/revoke',obj={'device_id':a},headers=Aheaders)[0]==200
            ap.wait(timeout=15)
            check('exact revoked A runtime stops and disappears; B unaffected',a not in listing(A2) and b in listing(Btoken) and bp.poll() is None and sb in message(complete(Btoken,tool(Btoken,'read_file',{'path':str(br/'proof.txt')}))))
            assert req('/device/revoke',obj={'device_id':b},headers=Bheaders)[0]==200
            bp.wait(timeout=15)
            check('both actual revoked runtimes stop',not listing(A2) and not listing(Btoken))
        finally:
            for owner,id in devices:
                req('/device/revoke',obj={'device_id':id},headers=owner)
            for p in processes:
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=15)
