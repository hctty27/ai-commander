#!/usr/bin/env python3
"""Actual installed ordinary-account Agent, synthetic authenticated TLS relay.
No production credentials or paths. Binary file traffic is never JSON/base64.
"""
import argparse, base64, hashlib, http.server, json, os, pathlib, secrets, socket, ssl, struct, subprocess, sys, tempfile, threading, time, uuid
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from tls_fixture import ca,leaf
CHUNK=1024*1024
MAGIC=b'AICFTB1\0'
def new_id():return str(uuid.uuid4())
def secret():return secrets.token_urlsafe(32)
def digest(data):return hashlib.sha256(data).hexdigest()
def check(value,label):
    assert value,label
    print('PASS '+label,flush=True)
def tls(path):
    path.mkdir(parents=True,exist_ok=True)
    c,k=ca(path,'transfer-ca');cert,key=leaf(path,c,k,'transfer-leaf');return c,cert,key
def encode(ctx,kind,offset,payload):
    g=ctx['access_grant'];mode=1 if g['mode']=='full_current_account_v1' else 2
    return MAGIC+bytes((kind,mode,0,0))+b''.join(uuid.UUID(v).bytes for v in (ctx['device_id'],ctx['session_generation'],ctx['transfer_id'],ctx['request_id'],g['grant_id']))+struct.pack('!Q',g['epoch'])+bytes.fromhex(g['client_id_digest'])+struct.pack('!QI',offset,len(payload))+payload
def decode(frame,ctx,kind,offset):
    assert len(frame)>144 and len(frame)<=144+CHUNK
    assert frame[:144]==encode(ctx,kind,offset,frame[144:])[:144],'raw binary header stamp mismatch'
    return frame[144:]

class HeldProcess:
    """Exact OS process identity, never a best-effort PID reuse guess."""
    def __init__(self,pid):
        self.pid=pid;self.handle=None
        if os.name=='nt':
            import ctypes
            from ctypes import wintypes
            self.kernel=ctypes.WinDLL('kernel32',use_last_error=True)
            self.kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
            self.kernel.OpenProcess.restype=wintypes.HANDLE
            self.kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
            self.kernel.WaitForSingleObject.restype=wintypes.DWORD
            self.kernel.CloseHandle.argtypes=[wintypes.HANDLE]
            self.handle=self.kernel.OpenProcess(0x00100000,False,pid)
            assert self.handle,'could not hold exact ordinary process'
        else:
            import select
            self.fd=os.pidfd_open(pid)
            self.poll=select.poll();self.poll.register(self.fd,select.POLLIN)
        assert self.alive()
    def alive(self):
        if os.name=='nt':
            state=self.kernel.WaitForSingleObject(self.handle,0)
            assert state in (0,258)
            return state==258
        return not self.poll.poll(0)
    def stopped(self,seconds=5):
        until=time.monotonic()+seconds
        while time.monotonic()<until:
            if not self.alive():return True
            time.sleep(.035)
        return not self.alive()
    def close(self):
        if os.name=='nt':
            if self.handle:self.kernel.CloseHandle(self.handle);self.handle=None
        elif self.fd is not None:os.close(self.fd);self.fd=None

def family_session(handler,proof,stamp):
    # Exact synthetic TLS owner transport. Actual OS process/cursor operations
    # use installed native Agent, not a model of kernel state.
    phase=proof.family_phase
    offer=handler.recv_json()
    assert offer['type']=='runtime_family_resume_offer_v1' and offer['stamp']==stamp and offer['batch_sequence']==1 and offer['last'] is True
    offers=offer['offers'];accepted=[]
    if phase==1:
        assert len(offers)==1,offers
        entry=offers[0];old=proof.family_leases['B']
        assert entry['previous']==old and entry['last_job_sequence']==proof.family_sequences['B'] and entry['last_renewal_sequence']==proof.family_last_renewal['B']
        assert entry['next_nonce']!=old['retention_nonce']
        accepted=[entry]
        proof.family_leases['B']=dict(old,stamp=stamp,retention_nonce=entry['next_nonce'])
    else:assert not offers,offers
    decision=dict(type='runtime_family_resume_decision_v1',stamp=stamp,batch_sequence=1,last=True,accepted=accepted)
    handler.send(decision);assert handler.recv_json()==dict(decision,type='runtime_family_resume_ready_v1')
    def open_family(name,sequence):
        authority=dict(account_id=proof.family_account,client_id_digest=list(hashlib.sha256(b'aic-runtime-family-client-v1\0'+name.encode()).digest()),oauth_family_id=new_id())
        op=dict(type='runtime_family_open_v1',stamp=stamp,authority=authority,lease_id=new_id(),open_sequence=sequence)
        handler.send(op);reply=handler.recv_json();assert reply['type']=='runtime_family_opened_v1' and reply['open_sequence']==sequence,reply
        l=reply['lease'];assert all(l[k]==op[k] for k in ('stamp','authority','lease_id'))
        assert len(base64.urlsafe_b64decode(l['retention_nonce']+'='))==32
        proof.family_leases[name]=l;proof.family_sequences[name]=0;proof.family_last_renewal[name]=0
        return l
    def call(name,tool,args,success=True,sequence=None,unavailable=False):
        l=proof.family_leases[name]
        if sequence is None:
            proof.family_sequences[name]+=1;sequence=proof.family_sequences[name]
        j=dict(stamp,id=new_id(),tool=tool,args=args)
        handler.send(dict(type='runtime_family_job_v1',lease=l,job_sequence=sequence,job=j))
        reply=handler.recv_json()
        if unavailable:
            assert reply==dict(type='runtime_family_unavailable_v1',lease=l,operation='job',sequence=sequence),reply
            return
        assert reply['type']=='runtime_family_reply_v1' and reply['lease']==l and reply['job_sequence']==sequence,reply
        r=reply['reply'];assert r['id']==j['id'] and all(r[k]==v for k,v in stamp.items())
        assert (not r['result'].get('isError'))==success,(tool,r['result'])
        return r['result']
    def renew(name,sequence):
        l=proof.family_leases[name]
        renew=dict(type='runtime_family_renew_v1',lease=l,renewal_sequence=sequence)
        handler.send(renew);assert handler.recv_json()==dict(renew,type='runtime_family_renewed_v1')
        proof.family_last_renewal[name]=sequence
    def withdraw(name):
        op=dict(type='runtime_family_withdraw_v1',lease=proof.family_leases[name])
        handler.send(op);assert handler.recv_json()==dict(op,type='runtime_family_withdrawn_v1')
    def start(name):
        command='Start-Sleep -Seconds 240' if os.name=='nt' else 'sleep 240'
        p=call(name,'start_process',{'command':command,'timeout_ms':1000})['structuredContent']['pid']
        held=HeldProcess(p);proof.family_held.append(held);return held
    def sessions(name):return {v['pid'] for v in call(name,'list_sessions',{})['structuredContent']['sessions']}
    def long_hash(name):
        tid=str(uuid.UUID(int=1));ctx=dict(stamp,transfer_id=tid,request_id=str(uuid.UUID(int=1)))
        handler.send(dict(type='file_transfer_request_v1',context=ctx,operation=dict(kind='open_read',path=str(proof.path))))
        started=time.monotonic();last_progress=0;total=len(proof.data);pending=None;acks=0;next_renew=9.0
        while True:
            reply=handler.recv_json();elapsed=time.monotonic()-started
            if reply['type']=='file_transfer_progress_v2':
                assert reply['context']==ctx and reply['total_bytes']==total and last_progress<reply['processed_bytes']<=total
                last_progress=reply['processed_bytes']
                if elapsed>=next_renew and elapsed<30.0 and pending is None:
                    sequence=proof.family_last_renewal[name]+1
                    pending=dict(type='runtime_family_renew_v1',lease=proof.family_leases[name],renewal_sequence=sequence)
                    handler.send(pending);next_renew+=9.0
            elif reply['type']=='runtime_family_renewed_v1':
                assert pending is not None and reply==dict(pending,type='runtime_family_renewed_v1')
                proof.family_last_renewal[name]=pending['renewal_sequence'];pending=None;acks+=1
            else:
                assert reply['type']=='file_transfer_response_v1' and reply['context']==ctx
                assert reply['result']['kind']=='opened' and reply['result']['size']==total and reply['result']['sha256']==digest(proof.data)
                assert elapsed>=30 and last_progress>0 and pending is None and acks>=2,(elapsed,acks,last_progress)
                break
        cancel=dict(ctx,request_id=str(uuid.UUID(int=2)))
        handler.send(dict(type='file_transfer_request_v1',context=cancel,operation=dict(kind='cancel')))
        reply=handler.recv_json();assert reply['context']==cancel and reply['result']['kind']=='cancelled'
        proof.results.append(f'healthy real OpenRead hash {elapsed:.2f}s, {acks} exact family renewals during actual progress')

    if phase==0:
        open_family('A',1);open_family('B',2)
        call('A','set_config_value',{'key':'fileReadLineLimit','value':37})
        assert call('B','get_config',{})['structuredContent']['config']['fileReadLineLimit']==37
        private=proof.root/'cwd'/'family-A-history-only.txt';private.write_text('synthetic family A history')
        call('A','read_file',{'path':str(private)})
        assert private.name in str(call('A','get_recent_tool_calls',{'toolName':'read_file'}))
        assert private.name not in str(call('B','get_recent_tool_calls',{}))
        proof.results.append('same-device line-limit preference shared, native family call history remains separate')
        a=start('A');b=start('B')
        assert sessions('A')=={a.pid} and sessions('B')=={b.pid}
        # Neither a family-scoped native handle nor automatic revoke may
        # terminate the sibling process by claiming its native PID.
        call('A','force_terminate',{'pid':b.pid});assert b.alive()
        renew('A',1);renew('B',1)
        withdraw('A');assert a.stopped() and b.alive() and sessions('B')=={b.pid}
        call('A','list_sessions',{},unavailable=True)
        path=proof.root/'cwd'/'family-text.txt';path.write_text('family cursor content '*10000)
        page=call('B','read_file',{'path':str(path),'streaming':True,'byteLength':32})['structuredContent']
        proof.family_cursor=page['nextCursor'];assert proof.family_cursor
        proof.family_b=b
        long_hash('B');assert b.alive() and sessions('B')=={b.pid}
        renew('B',proof.family_last_renewal['B']+1)
        proof.family_phase=1
        proof.results.append('two exact family cores: own PID only, revoked A cleaned, sibling B and cursor remain')
        handler.connection.shutdown(socket.SHUT_RDWR);return
    if phase==1:
        b=proof.family_b;assert b.alive() and sessions('B')=={b.pid}
        assert call('B','get_config',{})['structuredContent']['config']['fileReadLineLimit']==37
        path=proof.root/'cwd'/'family-text.txt'
        page=call('B','read_file',{'path':str(path),'streaming':True,'cursor':proof.family_cursor,'byteLength':32})['structuredContent']
        assert page['nextCursor'] and page['nextCursor']!=proof.family_cursor
        replay=proof.root/'cwd'/'family-replayed.txt'
        call('B','write_file',{'path':str(replay),'content':'not allowed'},success=False,sequence=1)
        assert not replay.exists() and b.alive()
        renew('B',proof.family_last_renewal['B']+1)
        proof.results.append('actual transport loss/resume: exact same PID and cursor, nonce rotated, replay refused')
        proof.family_phase=2;proof.family_block_until=time.monotonic()+31.5
        handler.connection.shutdown(socket.SHUT_RDWR);return
    assert phase==2 and proof.family_b.stopped(1),'offline lease failed to terminate exact retained child'
    # Restored old lease was not accepted merely because pairing remained;
    # a fresh owner-approved synthetic family can act normally.
    open_family('C',1)
    assert call('C','get_config',{})['structuredContent']['config']['fileReadLineLimit']==1000
    c=start('C')
    assert sessions('C')=={c.pid}
    proof.family_c=c
    wrong=dict(proof.family_leases['C'],retention_nonce=secret())
    handler.send(dict(type='runtime_family_renew_v1',lease=wrong,renewal_sequence=1))
    opcode,_=handler.recv();assert opcode in (None,8),'mismatched family nonce did not close generation'
    proof.results.append('offline lease expired and exact child stopped; stale family absent; wrong nonce fails closed')
    proof.family_phase=3

class Proof:
    def __init__(self,root,cert,key,denied_source=None,update_manifest=None,root_access=False):
        self.root=root;self.denied_source=denied_source;self.update_manifest=update_manifest;self.device=new_id();self.token=secret();self.code=secret();self.challenge=None
        self.grant={'mode':'full_linux_root_v1' if root_access else 'full_current_account_v1','grant_id':new_id(),'epoch':1,'client_id_digest':digest(b'*')}
        self.scenario=None;self.errors=[];self.results=[];self.pairs=0;self.sockets=0
        self.shared_handler=None
        self.family_phase=0;self.family_block_until=0;self.family_account=new_id();self.family_leases={};self.family_sequences={};self.family_last_renewal={};self.family_held=[]
        self.data=(bytes(range(256))*4096)*2+b'\x00\xff\x80\x00tail'
        self.path=root/'cwd'/'source.bin';self.path.write_bytes(self.data)
        proof=self
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*args):pass
            def post_reply(self,status,body):
                data=json.dumps(body).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)));self.send_header('Connection','close');self.end_headers();self.wfile.write(data);self.close_connection=True
            def do_POST(self):
                try:
                    n=int(self.headers['Content-Length']);assert 0<n<4096
                    body=json.loads(self.rfile.read(n))
                    if self.path=='/device/start':
                        assert set(body)=={'name','code_challenge','requested_access'} and body['requested_access']==proof.grant['mode']
                        proof.challenge=body['code_challenge'];self.post_reply(200,{'device_code':proof.code,'user_code':'A0123456789B','expires_in':300,'interval':2,'requested_access':proof.grant['mode']})
                    elif self.path=='/device/poll':
                        assert body['device_code']==proof.code and body['requested_access']==proof.grant['mode']
                        assert base64.urlsafe_b64encode(hashlib.sha256(body['code_verifier'].encode()).digest()).decode().rstrip('=')==proof.challenge
                        proof.pairs+=1;self.post_reply(200,{'device_id':proof.device,'device_token':proof.token,'access_grant':proof.grant})
                    else:raise AssertionError('unrecognized fixture route')
                except Exception as e:proof.errors.append(str(e));self.post_reply(400,{'error':'fixture refused'})
            def send_frame(self,opcode,raw):
                n=len(raw);head=bytes([128|opcode,n]) if n<126 else bytes([128|opcode,126])+struct.pack('!H',n) if n<=65535 else bytes([128|opcode,127])+struct.pack('!Q',n)
                self.wfile.write(head+raw);self.wfile.flush()
            def send(self,value):self.send_frame(1,json.dumps(value,separators=(',',':')).encode())
            def recv(self):
                h=self.rfile.read(2)
                if not h:return None,None
                assert len(h)==2 and h[0]&128 and h[1]&128
                n=h[1]&127
                if n==126:n=struct.unpack('!H',self.rfile.read(2))[0]
                if n==127:n=struct.unpack('!Q',self.rfile.read(8))[0]
                assert n<=2*1024*1024
                mask=self.rfile.read(4);raw=self.rfile.read(n);assert len(raw)==n
                return h[0]&15,bytes(b^mask[i%4] for i,b in enumerate(raw))
            def recv_json(self):
                op,data=self.recv();assert op==1;return json.loads(data)
            def do_GET(self):
                try:
                    assert self.path=='/agent' and self.headers.get_all('Authorization')==['Bearer '+proof.token]
                    assert self.headers.get_all('x-aic-handshake')==['full_grant_runtime_v1']
                    assert self.headers.get_all('x-aic-file-transfer')==['file_transfer_v1']
                    assert self.headers.get_all('x-aic-file-transfer-binary')==['file_transfer_binary_v1']
                    assert self.headers.get_all('x-aic-file-transfer-capacity')==['file_transfer_capacity_v2']
                    assert self.headers.get_all('x-aic-file-transfer-direct')==['file_transfer_direct_v1']
                    assert self.headers.get_all('x-aic-file-transfer-public-direct')==['file_transfer_public_direct_v1']
                    if proof.update_manifest is not None:
                        assert self.headers.get_all('x-aic-update-protocol')==['signed_update_v1']
                        assert self.headers.get_all('x-aic-official-update-busy')==['official_update_busy_v1']
                    if proof.scenario=='families' and time.monotonic()<proof.family_block_until:
                        self.post_reply(503,{'error':'synthetic transient network outage'});return
                    proof.sockets+=1
                    accept=base64.b64encode(hashlib.sha1((self.headers['Sec-WebSocket-Key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
                    self.send_response(101);self.send_header('Upgrade','websocket');self.send_header('Connection','Upgrade');self.send_header('Sec-WebSocket-Accept',accept)
                    if proof.scenario!='old':
                        self.send_header('x-aic-file-transfer','file_transfer_v1');self.send_header('x-aic-file-transfer-binary','file_transfer_binary_v1')
                        if proof.scenario in ('capacity','families','shared-heartbeat'):self.send_header('x-aic-file-transfer-capacity','file_transfer_capacity_v2')
                        if proof.scenario in ('direct-old','public-denied'):
                            self.send_header('x-aic-file-transfer-direct','file_transfer_direct_v1')
                        if proof.scenario=='public-denied':
                            self.send_header('x-aic-file-transfer-public-direct','file_transfer_public_direct_v1')
                        if proof.update_manifest is not None:
                            self.send_header('x-aic-resource-streaming','resource_streaming_v1')
                        if proof.scenario in ('families','local-idle','shared-space','shared-space-owner-managed','shared-space-handoff','shared-space-legacy-cloud','shared-space-corrupt-local','shared-heartbeat'):
                            assert self.headers.get_all('x-aic-runtime-family-lease')==['runtime_family_lease_v1']
                            self.send_header('x-aic-runtime-family-lease','runtime_family_lease_v1')
                            self.send_header('x-aic-resource-streaming','resource_streaming_v1')
                        if proof.scenario in ('shared-space','shared-space-owner-managed','shared-space-handoff','shared-heartbeat'):
                            assert proof.shared_handler is not None
                            assert self.headers.get_all('x-aic-shared-space')==['shared_space_v1']
                            assert self.headers.get_all('x-aic-shared-file-transfer')==['shared_file_transfer_v1']
                            self.send_header('x-aic-shared-space','shared_space_v1')
                            if proof.scenario=='shared-space-owner-managed':
                                assert self.headers.get_all('x-aic-owner-managed-sharing')==['owner_managed_sharing_v1']
                                self.send_header('x-aic-owner-managed-sharing','owner_managed_sharing_v1/'+proof.owner_managed_owner)
                            if proof.scenario=='shared-heartbeat':self.send_header('x-aic-shared-file-transfer','shared_file_transfer_v1')
                            if proof.scenario=='shared-space-handoff':
                                assert self.headers.get_all('x-aic-idle-handoff')==['1']
                                self.send_header('x-aic-idle-handoff','1')
                        if proof.scenario=='shared-space-legacy-cloud':
                            assert self.headers.get_all('x-aic-shared-space')==['shared_space_v1']
                            assert self.headers.get_all('x-aic-shared-file-transfer')==['shared_file_transfer_v1']
                            # Deliberately do not echo new sharing capabilities.
                        if proof.scenario=='shared-space-corrupt-local':
                            assert not self.headers.get_all('x-aic-shared-space')
                            assert not self.headers.get_all('x-aic-shared-file-transfer')
                        if proof.scenario=='update-busy-negotiated':
                            self.send_header('x-aic-official-update-busy','official_update_busy_v1')
                    self.end_headers();self.close_connection=True;self.connection.settimeout(40)
                    hello=self.recv_json();assert hello['type']=='full_runtime_hello_v1' and hello['device_id']==proof.device and hello['access_grant']==proof.grant
                    generation=new_id();challenge=dict(hello,type='full_runtime_challenge_v1',server_nonce=secret(),session_generation=generation)
                    self.send(challenge);assert self.recv_json()==dict(challenge,type='full_runtime_ready_v1')
                    self.send(dict(challenge,type='full_runtime_activated_v1'));assert self.recv_json()==dict(challenge,type='full_runtime_confirm_active_v1')
                    self.send(dict(challenge,type='full_runtime_ready_ack_v1'))
                    stamp={'device_id':proof.device,'access_grant':proof.grant,'session_generation':generation}
                    if proof.scenario=='families':family_session(self,proof,stamp);return
                    if proof.scenario in ('shared-space','shared-space-owner-managed','shared-space-handoff','shared-space-legacy-cloud','shared-space-corrupt-local','shared-heartbeat'):proof.shared_handler(self,proof,stamp);return
                    local_idle_lease=None;local_idle_job_seq=0
                    if proof.scenario=='local-idle':
                        offer=self.recv_json()
                        assert offer==dict(type='runtime_family_resume_offer_v1',stamp=stamp,batch_sequence=1,last=True,offers=[])
                        decision=dict(type='runtime_family_resume_decision_v1',stamp=stamp,batch_sequence=1,last=True,accepted=[])
                        self.send(decision);assert self.recv_json()==dict(decision,type='runtime_family_resume_ready_v1')
                        authority=dict(account_id=new_id(),client_id_digest=list(hashlib.sha256(b'aic-runtime-family-client-v1\0local-idle-fixture').digest()),oauth_family_id=new_id())
                        op=dict(type='runtime_family_open_v1',stamp=stamp,authority=authority,lease_id=new_id(),open_sequence=1)
                        self.send(op);opened=self.recv_json()
                        assert opened['type']=='runtime_family_opened_v1' and opened['open_sequence']==1
                        local_idle_lease=opened['lease'];assert all(local_idle_lease[k]==op[k] for k in ('stamp','authority','lease_id'))
                    def local_family_job(tool,args):
                        nonlocal local_idle_job_seq
                        local_idle_job_seq+=1;j=dict(stamp,id=new_id(),tool=tool,args=args)
                        self.send(dict(type='runtime_family_job_v1',lease=local_idle_lease,job_sequence=local_idle_job_seq,job=j))
                        r=self.recv_json();assert r['type']=='runtime_family_reply_v1' and r['lease']==local_idle_lease and r['job_sequence']==local_idle_job_seq
                        rr=r['reply'];assert rr['id']==j['id'] and all(rr[k]==v for k,v in stamp.items())
                        assert not rr['result'].get('isError')
                        return rr['result']
                    request_n=0;transfer_n=0
                    def next_transfer():
                        nonlocal transfer_n
                        transfer_n+=1
                        return str(uuid.UUID(int=transfer_n)) if proof.scenario=='capacity' else new_id()
                    def ctx(tid,rid=None):
                        nonlocal request_n
                        if rid is None:
                            request_n+=1
                            rid=str(uuid.UUID(int=request_n)) if proof.scenario=='capacity' else new_id()
                        return dict(stamp,transfer_id=tid,request_id=rid)
                    def reply(c,kind,allow_progress=False):
                        last=0;total=None;envelope=self.recv_json()
                        while envelope['type']=='file_transfer_progress_v2':
                            assert proof.scenario=='capacity' and allow_progress and envelope['context']==c
                            assert set(envelope)=={'type','context','processed_bytes','total_bytes'}
                            processed,current=envelope['processed_bytes'],envelope['total_bytes']
                            assert type(processed)==type(current)==int and 0<processed<=current
                            assert processed>last and (total is None or total==current)
                            last,total=processed,current;envelope=self.recv_json()
                        assert envelope['type']=='file_transfer_response_v1' and envelope['context']==c
                        r=envelope['result'];assert r['kind']==kind,(r,kind);return r
                    def control(tid,op,kind='status',**args):
                        c=ctx(tid);self.send({'type':'file_transfer_request_v1','context':c,'operation':{'kind':op,**args}});return reply(c,kind,op in ('open_read','finish'))
                    def raw_read(tid,offset,limit):
                        c=ctx(tid);self.send({'type':'file_transfer_request_v1','context':c,'operation':{'kind':'read','offset':offset,'limit':limit}})
                        op,data=self.recv();assert op==2,'source data must be raw binary WSS, not JSON';return decode(data,c,1,offset)
                    def raw_write(tid,offset,payload,kind='ack',rid=None):
                        c=ctx(tid,rid);self.send_frame(2,encode(c,2,offset,payload));return reply(c,kind)
                    def personal():
                        if local_idle_lease is not None:
                            r=local_family_job('read_file',{'path':str(proof.root/'cwd'/'sentinel.txt')})
                            assert 'PERSONAL SENTINEL' in str(r);return
                        j=dict(stamp,id=new_id(),tool='read_file',args={'path':str(proof.root/'cwd'/'sentinel.txt')});self.send(j);r=self.recv_json();assert r['id']==j['id'] and 'PERSONAL SENTINEL' in str(r['result'])
                    personal()
                    if proof.scenario=='old':proof.results.append('old Cloud without transfer negotiation personal unchanged');self.send_frame(8,struct.pack('!H',1000));return
                    if proof.scenario=='local-idle':
                        import signal
                        runtime=proof.runtime;pid=runtime.pid
                        proc=pathlib.Path('/proc')/str(pid)
                        start=proc.joinpath('stat').read_text().rsplit(')',1)[1].split()[19]
                        agent=proof.root/'install'/'agent'
                        def stop():
                            return subprocess.run([str(agent),'remote','--stop-if-idle','--prefix',str(agent.parent),'--pid',str(pid),'--start-ticks',start],capture_output=True,text=True,timeout=8)
                        def job(tool,args):
                            assert local_idle_lease is not None
                            return local_family_job(tool,args)
                        owned=job('start_process',{'command':'sleep 120','timeout_ms':1000})['structuredContent']['pid']
                        result=stop()
                        assert result.returncode!=0 and 'is busy' in result.stderr,(result.returncode,result.stderr)
                        assert runtime.poll() is None
                        assert any(x['pid']==owned for x in job('list_sessions',{})['structuredContent']['sessions'])
                        # Pause ONLY this disposable runtime process, not the
                        # machine or service. A request waiting in the actual
                        # socket backlog must expire and never stop it later.
                        os.kill(pid,signal.SIGSTOP)
                        try:
                            until=time.monotonic()+2
                            while proc.joinpath('stat').read_text().rsplit(')',1)[1].split()[0]!='T':
                                assert time.monotonic()<until
                                time.sleep(.01)
                            started=time.monotonic();expired=stop()
                            assert expired.returncode!=0 and time.monotonic()-started>=3.5,(expired.returncode,expired.stderr)
                        finally:os.kill(pid,signal.SIGCONT)
                        personal()
                        assert runtime.poll() is None
                        assert any(x['pid']==owned for x in job('list_sessions',{})['structuredContent']['sessions'])
                        job('force_terminate',{'pid':owned})
                        until=time.monotonic()+10
                        while time.monotonic()<until:
                            if not job('list_sessions',{})['structuredContent']['sessions']:break
                            time.sleep(.03)
                        else:raise AssertionError('owned process did not terminate')
                        result=stop()
                        assert result.returncode==0 and 'Verified local runtime idle stop accepted.' in result.stdout,(result.returncode,result.stderr)
                        self.connection.settimeout(10)
                        try:
                            op,_=self.recv();assert op in (None,8),'runtime admitted a frame after accepting idle stop'
                        except (ssl.SSLEOFError,ConnectionResetError):pass
                        proof.results.append('actual WSS active owned process Busy, expired queued local stop never runs, idle exact same-account stop accepted')
                        proof.results.append('actual leased-family background process makes local idle-stop Busy; exact idle acceptance after termination')
                        return
                    payload=proof.data;size=len(payload);sha=digest(payload)
                    if proof.update_manifest is not None:
                        def job(tool,args,success=True,identifier=None):
                            j=dict(stamp,id=identifier or new_id(),tool=tool,args=args);self.send(j);r=self.recv_json()
                            assert r['id']==j['id'] and all(r[k]==v for k,v in stamp.items())
                            assert (not r['result'].get('isError'))==success,(tool,r['result'])
                            return r['result']
                        def intent():
                            return dict(stamp,request_id=new_id(),deadline_unix=int(time.time())+100,**proof.update_manifest)
                        def busy():
                            v=intent();self.send({'type':'official_update_prepare_v1','intent':v})
                            expected='busy' if proof.scenario=='update-busy-negotiated' else 'rejected'
                            assert self.recv_json()=={'type':'official_update_final_v1','intent':v,'outcome':expected}
                            assert not (proof.root/'handoff').exists()
                        p=job('start_process',{'command':'sleep 120','timeout_ms':1000})['structuredContent']['pid']
                        busy();assert any(x['pid']==p for x in job('list_sessions',{})['structuredContent']['sessions'])
                        job('force_terminate',{'pid':p})
                        until=time.monotonic()+10
                        while time.monotonic()<until:
                            if not job('list_sessions',{})['structuredContent']['sessions']:break
                            time.sleep(.03)
                        else:raise AssertionError('owned process did not terminate')
                        if proof.scenario=='update-busy-legacy':
                            proof.results.append('legacy update peer receives Rejected while exact owned process stays running')
                            self.send_frame(8,struct.pack('!H',1000));return
                        # A streaming search is deterministically held by
                        # its bounded unacknowledged result queue.
                        search_dir=proof.root/'cwd'/'busy-search';search_dir.mkdir()
                        with (search_dir/'many.txt').open('wb') as f:
                            for _ in range(60000):f.write(b'busyfixture-match '+b'x'*120+b'\n')
                        s=job('start_search',{'path':str(search_dir),'pattern':'busyfixture-match','searchType':'content','streaming':True,'literalSearch':True,'earlyTermination':False,'contextLines':0})['structuredContent']['sessionId']
                        busy()
                        page=job('get_more_search_results',{'sessionId':s,'offset':0,'length':1})['structuredContent']
                        assert not page['isComplete'],page
                        job('stop_search',{'sessionId':s})
                        until=time.monotonic()+10
                        while time.monotonic()<until:
                            page=job('get_more_search_results',{'sessionId':s,'offset':0,'length':1})['structuredContent']
                            if page['isComplete']:break
                            time.sleep(.03)
                        assert page['isComplete']
                        # Held text cursor would otherwise lose its identity
                        # and progress on update; explicit cancellation frees it.
                        f=proof.root/'cwd'/'busy-cursor.txt';f.write_text('ordinary text '*10000)
                        page=job('read_file',{'path':str(f),'streaming':True,'byteLength':32})
                        cursor=page['structuredContent']['nextCursor'];assert cursor
                        busy();job('read_file',{'path':str(f),'streaming':True,'cursor':cursor,'cancel':True})
                        t=next_transfer();target=proof.root/'cwd'/'busy-stage.bin'
                        control(t,'open_write','opened',path=str(target),size=0,sha256=digest(b''),overwrite=False)
                        busy();assert control(t,'status')['state']=='active' and not target.exists()
                        control(t,'cancel','cancelled')
                        # Idle: exact signed synthetic archive preparation and
                        # commit. Job received during staging is refused and
                        # its exact ID may not be replayed after commit.
                        v=intent();self.send({'type':'official_update_prepare_v1','intent':v});prepared=self.recv_json()
                        assert prepared['type']=='official_update_prepared_v1' and prepared['intent']==v
                        blocked=new_id()
                        job('start_process',{'command':'sleep 120','timeout_ms':1000},False,blocked)
                        self.send({'type':'official_update_commit_v1','intent':v,'archive_sha256':prepared['archive_sha256']})
                        result=job('list_sessions',{})
                        assert not result['structuredContent']['sessions']
                        job('start_process',{'command':'sleep 120','timeout_ms':1000},False,blocked)
                        marker=proof.root/'handoff'
                        assert marker.read_text()==v['request_id']
                        personal();proof.results.append('active process/search/held cursor/transfer Busy without termination, old rejection, idle signed update exact commit, no admission or replay during stage')
                        self.send_frame(8,struct.pack('!H',1000));return
                    if proof.scenario in ('direct-old','public-denied'):
                        # Actual native WSS, isolated loopback TLS debug fixture.
                        # Global-shaped addresses in these negative tests are
                        # never bound or dialled: native local_addr is loopback.
                        peer=new_id();attest=dict(peer_device_id=peer,source_address='11.11.1.2',destination_address='12.12.2.2',secret=secret())
                        t=next_transfer();control(t,'open_read','opened',path=str(proof.path))
                        if proof.scenario=='direct-old':
                            assert control(t,'public_direct_listen','error',**attest)['code']=='unsupported'
                            # Old negotiated private transfer remains usable.
                            control(t,'direct_listen','direct_offered',peer_device_id=peer,secret=secret())
                            assert control(t,'direct_abort','direct_state')['state']=='cancelled'
                        else:
                            # Previously attached private worker must be
                            # explicitly aborted before a public attempt.
                            control(t,'direct_listen','direct_offered',peer_device_id=peer,secret=secret())
                            assert control(t,'public_direct_listen','error',**attest)['code']=='permission_denied'
                            assert control(t,'direct_abort','direct_state')['state']=='cancelled'
                            assert control(t,'public_direct_listen','error',**attest)['code']=='unsupported'
                            assert control(t,'public_direct_listen','error',**attest)['code']=='unsupported'
                        offset=0
                        while offset<size:
                            block=raw_read(t,offset,CHUNK);assert block==payload[offset:offset+len(block)];offset+=len(block)
                        control(t,'finish','finished')
                        if proof.scenario=='public-denied':
                            t=next_transfer();target=proof.root/'cwd'/'public-negative.bin'
                            control(t,'open_write','opened',path=str(target),size=0,sha256=digest(b''),overwrite=False)
                            forged=dict(address='13.13.3.3',port=40000,certificate_der_base64='AQID')
                            assert control(t,'public_direct_connect','error',**attest,endpoint=forged)['code']=='invalid_request'
                            endpoint=dict(forged,address=attest['source_address'])
                            assert control(t,'public_direct_connect','error',**attest,endpoint=endpoint)['code']=='unsupported'
                            assert control(t,'public_direct_connect','error',**attest,endpoint=endpoint)['code']=='unsupported'
                            assert not target.exists()
                            assert control(t,'finish','finished')['committed'] and target.read_bytes()==b''
                            target.unlink()
                        personal();proof.results.append('old direct negotiation or public attestation mismatch refuses exact public bind/dial, private abort and relay fallback unchanged');self.send_frame(8,struct.pack('!H',1000));return
                    if proof.scenario in ('binary','capacity'):
                        missing=proof.root/'cwd'/'absent-parent'
                        for path in (proof.root/'cwd'/'absent-source.bin',missing/'source.bin'):
                            assert control(next_transfer(),'open_read','error',path=str(path))['code']=='not_found'
                        assert control(next_transfer(),'open_write','error',path=str(missing/'dest.bin'),size=0,sha256=digest(b''),overwrite=False)['code']=='not_found'
                        assert not missing.exists(),'missing parent must not be created'
                        protected=proof.root/'install'/'os-user-pair.json'
                        assert control(next_transfer(),'open_read','error',path=str(protected))['code']=='permission_denied'
                        if proof.denied_source is not None:
                            assert control(next_transfer(),'open_read','error',path=str(proof.denied_source))['code']=='permission_denied'
                        old=proof.path.read_bytes()
                        result=control(next_transfer(),'open_write','error',path=str(proof.path),size=0,sha256=digest(b''),overwrite=False)
                        assert result['code']=='pending_conflict' and proof.path.read_bytes()==old
                    if proof.scenario=='capacity':
                        # Same installed native entry point, exact opt-in: size
                        # above old 1GiB, old offset replay rejected, bounded
                        # retired cache eviction cannot restore an old ID.
                        large_size=1024*CHUNK+31
                        large=proof.root/'cwd'/'large-source.bin'
                        with large.open('wb') as f:f.truncate(large_size)
                        zero=bytes(CHUNK);h=hashlib.sha256()
                        for _ in range(1024):h.update(zero)
                        h.update(bytes(31));large_hash=h.hexdigest()
                        tid=next_transfer()
                        opened=control(tid,'open_read','opened',path=str(large))
                        assert opened['size']==large_size and opened['sha256']==large_hash
                        assert raw_read(tid,0,CHUNK)==zero
                        control(tid,'cancel','cancelled');large.unlink()
                        tid=next_transfer();target=proof.root/'cwd'/'v2-large-destination.bin'
                        opened=control(tid,'open_write','opened',path=str(target),size=large_size,sha256=large_hash,overwrite=False)
                        assert opened['size']==large_size and not target.exists()
                        assert raw_write(tid,0,zero)['offset']==CHUNK
                        # Above legacy offset bound passes v2 wire validation;
                        # native sink still refuses the missing contiguous prefix.
                        assert raw_write(tid,1024*CHUNK,bytes(31),kind='error')['code']=='offset_mismatch'
                        control(tid,'cancel','cancelled');assert not target.exists()
                        first=tid
                        # Exercise more than the old 256-retired limit. Use a
                        # zero-byte staged destination with cancel, reusing the
                        # unoccupied filename rather than creating 260 files.
                        for i in range(260):
                            t=next_transfer()
                            control(t,'open_write','opened',path=str(target),size=0,sha256=digest(b''),overwrite=False)
                            control(t,'cancel','cancelled');assert not target.exists()
                        # Exceed v1 request counter numerically without allocating
                        # a request ID set; an old sequence cannot replay.
                        request_n+=100000
                        assert control(t,'status')['state']=='cancelled'
                        old_request=str(uuid.UUID(int=1))
                        c=ctx(t,old_request);self.send({'type':'file_transfer_request_v1','context':c,'operation':{'kind':'status'}})
                        assert reply(c,'error')['code']=='stale'
                        assert control(first,'status','error')['code']=='stale'
                        assert control(first,'open_write','error',path=str(target),size=0,sha256=digest(b''),overwrite=False)['code']=='stale'
                        assert control(next_transfer(),'open_write','error',path=str(target),size=2**63,sha256=digest(b''),overwrite=False)['code']=='invalid_request'
                        personal();proof.results.append('v2 typed missing source/parent and actual denial/no-clobber; >1GiB open/hash, exact offset, bounded replay/retired eviction, original identity');self.send_frame(8,struct.pack('!H',1000));return
                    if proof.scenario=='bad-stamp':
                        tid=new_id();target=proof.root/'cwd'/'bad-stamp.bin';control(tid,'open_write','opened',path=str(target),size=size,sha256=sha,overwrite=False)
                        c=ctx(tid);c['session_generation']=new_id();self.send_frame(2,encode(c,2,0,payload[:100]));op,_=self.recv();assert op is None or op==8;assert not target.exists();proof.results.append('wrong binary session stamp refused and no published file');return
                    tid=new_id();target=proof.root/'cwd'/'v1-oversized.bin';assert control(tid,'open_write','error',path=str(target),size=1024*CHUNK+1,sha256=digest(b''),overwrite=False)['code']=='invalid_request';assert not target.exists()
                    tid=new_id();opened=control(tid,'open_read','opened',path=str(proof.path));assert opened=={'kind':'opened','role':'source','size':size,'sha256':sha,'offset':0}
                    offset=0
                    while offset<size:
                        block=raw_read(tid,offset,CHUNK);assert block==payload[offset:offset+len(block)] and 0<len(block)<=CHUNK;offset+=len(block)
                    assert raw_read(tid,0,31)==payload[:31]
                    done=control(tid,'finish','finished');assert done=={'kind':'finished','size':size,'sha256':sha,'committed':False}
                    tid=new_id();target=proof.root/'cwd'/'dest.bin';opened=control(tid,'open_write','opened',path=str(target),size=size,sha256=sha,overwrite=False);assert opened['offset']==0 and not target.exists()
                    rid=new_id();assert raw_write(tid,0,payload[:CHUNK],rid=rid)['offset']==CHUNK
                    assert raw_write(tid,0,payload[:CHUNK],kind='error',rid=rid)['code']=='stale'
                    assert raw_write(tid,0,payload[:CHUNK])['offset']==CHUNK
                    assert raw_write(tid,0,b'wrong',kind='error')['code'] in ('offset_mismatch','io_failure','permission_denied')
                    assert control(tid,'status')['offset']==CHUNK and not target.exists()
                    assert control(tid,'direct_status','error')['code']=='unsupported'
                    offset=CHUNK
                    while offset<size:
                        block=payload[offset:offset+CHUNK];offset=raw_write(tid,offset,block)['offset'];assert not target.exists()
                    done=control(tid,'finish','finished');assert done['committed'] and done['sha256']==sha and target.read_bytes()==payload
                    assert control(tid,'finish','finished')==done
                    tid=new_id();assert control(tid,'open_write','error',path=str(target),size=size,sha256=sha,overwrite=True)['code']=='unsupported'
                    tid=new_id();assert control(tid,'open_write','error',path=str(target),size=size,sha256=sha,overwrite=False)['code']=='pending_conflict';assert target.read_bytes()==payload
                    tid=new_id();partial=proof.root/'cwd'/'cancel.bin';control(tid,'open_write','opened',path=str(partial),size=size,sha256=sha,overwrite=False);raw_write(tid,0,payload[:CHUNK]);control(tid,'cancel','cancelled');assert not partial.exists()
                    tid=new_id();bad=proof.root/'cwd'/'bad-hash.bin';control(tid,'open_write','opened',path=str(bad),size=3,sha256=digest(b'yes'),overwrite=False);raw_write(tid,0,b'bad');control(tid,'finish','error');assert not bad.exists();control(tid,'cancel','cancelled')
                    tid=new_id();empty=proof.root/'cwd'/'empty.bin';control(tid,'open_write','opened',path=str(empty),size=0,sha256=digest(b''),overwrite=False);assert control(tid,'finish','finished')['committed'] and empty.read_bytes()==b''
                    tid=new_id();control(tid,'open_read','error',path=str(proof.root/'install'/'os-user-pair.json'))
                    personal();proof.results.append('typed missing source/parent; actual permission and no-clobber; binary 1MiB chunks, exact retry/offset, SHA, cancel/zero, protected path and legacy tool unchanged');self.send_frame(8,struct.pack('!H',1000))
                except Exception as e:proof.errors.append(f'{proof.scenario}: {e or type(e).__name__}')
        self.server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key);self.server.socket=context.wrap_socket(self.server.socket,server_side=True)
        self.origin=f'https://{"localhost" if update_manifest is not None else "127.0.0.1"}:{self.server.server_address[1]}';self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def close(self):self.server.shutdown();self.server.server_close();self.thread.join(5)
def main():
    p=argparse.ArgumentParser();p.add_argument('agent',type=pathlib.Path);p.add_argument('--tls-dir',type=pathlib.Path);p.add_argument('--generate-tls',action='store_true');p.add_argument('--denied-source',type=pathlib.Path);p.add_argument('--busy-update-manifest',type=pathlib.Path);p.add_argument('--busy-update-cert',type=pathlib.Path);p.add_argument('--busy-update-key',type=pathlib.Path);p.add_argument('--local-idle',action='store_true');a=p.parse_args()
    if a.generate_tls:assert a.tls_dir is not None;tls(a.tls_dir);return
    root_access=os.name!='nt' and os.geteuid()==0
    if root_access:
        # Explicit UID0 testing is allowed only in the existing disposable
        # CI container, never on a real machine or host service.
        marker=pathlib.Path('/run/aic-disposable-root-proof')
        assert a.local_idle and pathlib.Path('/.dockerenv').is_file() and marker.is_file()
        assert marker.stat().st_uid==0 and len(marker.read_text().strip())==32
    if a.local_idle:assert os.name!='nt' and a.busy_update_manifest is None and a.denied_source is None
    binary=a.agent.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='aic-file-transfer-test-',dir='/root' if root_access else None) as temp:
        root=pathlib.Path(temp).resolve();cwd=root/'cwd';cwd.mkdir();(cwd/'sentinel.txt').write_text('PERSONAL SENTINEL\n',encoding='utf-8')
        update_manifest=None
        if a.busy_update_manifest is not None:
            assert os.environ.get('GITHUB_ACTIONS')=='true' and os.name!='nt'
            base=pathlib.Path(os.environ['RUNNER_TEMP']).resolve()
            for value in (a.busy_update_manifest,a.busy_update_cert,a.busy_update_key):
                assert value is not None and value.resolve(strict=True).is_relative_to(base)
            envelope=json.loads(a.busy_update_manifest.read_text())
            raw=base64.urlsafe_b64decode(envelope['payload']+'='*(-len(envelope['payload'])%4))
            manifest=json.loads(raw)
            update_manifest=dict(version=manifest['version'],sequence=manifest['sequence'],platform='linux',manifest_sha256=digest(raw))
            c=cert=a.busy_update_cert;key=a.busy_update_key
        elif a.tls_dir:c,cert,key=(a.tls_dir/'transfer-ca.pem',a.tls_dir/'transfer-leaf.pem',a.tls_dir/'transfer-leaf.key')
        else:c,cert,key=tls(root/'tls')
        denied=a.denied_source
        if os.name!='nt' and not a.local_idle:
            assert denied is None
            denied=cwd/'acl-denied.bin';denied.write_bytes(b'SYNTHETIC PRIVATE DENIED');denied.chmod(0)
        if denied is not None:
            try:denied.read_bytes()
            except PermissionError:pass
            else:raise AssertionError('denied fixture actually readable')
        proof=Proof(root,cert,key,denied,update_manifest,root_access)
        try:
            prefix=root/'install';env=dict(os.environ,AIC_TLS_CA=str(c.resolve()))
            def run(args,success=True):
                result=subprocess.run(list(map(str,args)),env=env,capture_output=True,text=True,timeout=240)
                assert (result.returncode==0)==success,(args[1],result.returncode,result.stderr[:200]);return result
            run([binary,'install','--prefix',prefix,'--sha256',digest(binary.read_bytes()),'--relay',proof.origin,'--root',cwd,'--name','transfer-native','--access-mode','linux-root' if root_access else 'os-user','--confirm-linux-root-access' if root_access else '--confirm-os-user-access']+(['--allow-remote-https'] if update_manifest is not None else []))
            agent=prefix/('agent.exe' if os.name=='nt' else 'agent');run([agent,'remote','--pair-os-user','--prefix',prefix]);pair=prefix/'os-user-pair.json'
            if update_manifest is not None:run([agent,'remote','--allow-web-updates','--prefix',prefix])
            original=pair.read_bytes()
            scenarios=('local-idle',) if a.local_idle else ('update-busy-legacy','update-busy-negotiated') if update_manifest is not None else ('old','binary','capacity','direct-old','public-denied','bad-stamp')
            for scenario in scenarios:
                proof.scenario=scenario
                if a.local_idle:
                    import fcntl
                    proc=subprocess.Popen(list(map(str,[agent,'remote','--run-os-user','--prefix',prefix])),env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                    proof.runtime=proc
                    try:
                        output,error=proc.communicate(timeout=60)
                        assert proc.returncode==0,(proc.returncode,output,error,proof.errors)
                        lock=os.open(prefix,os.O_RDONLY|os.O_DIRECTORY)
                        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        finally:os.close(lock)
                    finally:
                        if proc.poll() is None:proc.kill();proc.wait(timeout=5)
                else:run([agent,'remote','--run-os-user','--prefix',prefix],scenario!='bad-stamp')
                assert not proof.errors,proof.errors;assert pair.read_bytes()==original
                check(bool(proof.results),proof.results.pop(0))
            if a.local_idle:
                for result in proof.results:check(True,result)
                proof.results.clear()
            if update_manifest is None and not a.local_idle:
                proof.scenario='families'
                # The final exact wrong-nonce frame intentionally terminates
                # this native session; original pairing must be unchanged.
                env['AIC_TEST_FAMILY_SLOW_HASH']='1'
                run([agent,'remote','--resume-os-user','--prefix',prefix],False)
                env.pop('AIC_TEST_FAMILY_SLOW_HASH',None)
                assert not proof.errors,proof.errors
                assert proof.family_phase==3 and proof.family_c.stopped() and pair.read_bytes()==original
                for result in proof.results:check(True,result)
                proof.results.clear()
                check(proof.sockets==len(scenarios)+3,'actual native exact OAuth-family lease/reconnect/expiry and mismatch refusal')
            check(proof.pairs==1 and proof.sockets==len(scenarios)+(3 if update_manifest is None and not a.local_idle else 0),'exact original pairing retained and stopped prefix lock available' if a.local_idle else 'original pairing retained, exact signed busy legacy/negotiated TLS sessions' if update_manifest is not None else 'original pairing retained, exact legacy and v2 native TLS sessions')
        finally:
            proof.close()
            for held in proof.family_held:held.close()
    print(f'PASS actual installed UID {os.geteuid()} local idle-stop WSS proof' if a.local_idle else 'PASS actual installed ordinary-account binary file transfer proof',flush=True)
if __name__=='__main__':main()
