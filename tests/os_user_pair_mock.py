#!/usr/bin/env python3
"""Synthetic full-mode owner-pair relay responses, no live service or real credentials."""
import base64, hashlib, http.server, json, pathlib, struct, sys, uuid
MODE='full_current_account_v1'
NAMES=['good','old-start','old-poll','bad-grant','bad-mode','bad-start-code','unexpected-409','reject-poll','oversize-start','redirect-start']
LAB=pathlib.Path(sys.argv[1]);LAB.mkdir(exist_ok=True)
def secret(label):return base64.urlsafe_b64encode(hashlib.sha256(label.encode()).digest()).decode().rstrip('=')
def digest(s):return hashlib.sha256(s.encode()).hexdigest()
def uid(label):return str(uuid.uuid5(uuid.NAMESPACE_URL,'synthetic-aic:'+label))
def grant(name):return {'mode':MODE,'grant_id':uid(name+'/grant'),'epoch':7,'client_id_digest':digest('synthetic-client')}
def token(name):return secret(name+'/token')
pairs={};stats={'start':{},'poll':{},'unexpected':0}
VERIFY=len(sys.argv)==3 and sys.argv[2]=='verify'
VERIFY_CASES=['good','legacy-ready','wrong-grant','wrong-client-nonce','invalid-server-nonce',
              'extra-field','wrong-final-nonce','wrong-final-status','close-before-final',
              'forbidden-upgrade','binary-challenge','oversize-challenge']
if VERIFY:stats['verify']=[]
def canonical_nonce(value):
    return isinstance(value,str) and len(value)==43 and base64.urlsafe_b64encode(base64.urlsafe_b64decode(value+'=')).decode().rstrip('=')==value
def write_stats():
    temp=LAB/'stats.tmp';temp.write_text(json.dumps(stats));temp.replace(LAB/'stats.json')
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def reply(self,status,payload,extra=None):
        body=json.dumps(payload,separators=(',',':')).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)))
        if extra:
            for k,v in extra.items():self.send_header(k,v)
        self.end_headers();self.wfile.write(body)
    def do_POST(self):
        try:
            n=int(self.headers['Content-Length']);assert 0<n<=4096
            args=json.loads(self.rfile.read(n))
            if self.path=='/device/start':
                assert set(args)=={'name','code_challenge','requested_access'} and args['requested_access']==MODE
                name=args['name'];assert name in NAMES
                challenge=args['code_challenge'];assert len(challenge)==43
                stats['start'][name]=stats['start'].get(name,0)+1;write_stats()
                dc=secret(name+'/code');pairs[dc]=(name,challenge)
                response={'device_code':dc,'user_code':'A0123456789B','expires_in':300,'interval':2,'requested_access':MODE}
                if name=='old-start':response.pop('requested_access')
                if name=='bad-mode':response['requested_access']='restricted'
                if name=='bad-start-code':response['user_code']='invalid'
                if name=='oversize-start':response['excess']='x'*9000
                if name=='redirect-start':return self.reply(302,{'error':'redirect'},{'Location':self.server.origin+'/unexpected'})
                return self.reply(200,response)
            if self.path=='/device/poll':
                assert set(args)=={'device_code','code_verifier','requested_access'} and args['requested_access']==MODE
                name,challenge=pairs[args['device_code']]
                verifier=args['code_verifier'];assert len(verifier)==43
                actual=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
                assert actual==challenge
                stats['poll'][name]=stats['poll'].get(name,0)+1;write_stats()
                if name=='good' and stats['poll'][name]==1:return self.reply(409,{'error':'authorization_pending'})
                if name=='unexpected-409':return self.reply(409,{'error':'unexpected'})
                if name=='reject-poll':return self.reply(403,{'error':'rejected'})
                response={'device_id':uid(name+'/device'),'device_token':token(name),'access_grant':grant(name)}
                if name=='old-poll':response.pop('access_grant')
                if name=='bad-grant':response['access_grant']['client_id_digest']='A'*64
                return self.reply(200,response)
            raise AssertionError('unexpected path')
        except (AssertionError,KeyError,ValueError,TypeError):
            stats['unexpected']+=1;write_stats();self.reply(400,{'error':'unexpected synthetic request'})
    def do_GET(self):
        if not VERIFY:
            stats['unexpected']+=1;write_stats();return self.reply(400,{'error':'unexpected synthetic request'})
        try:
            assert self.path=='/agent' and self.headers.get_all('Authorization')==['Bearer '+token('good')]
            assert self.headers.get_all('x-aic-handshake')==['full_grant_handshake_v1']
            assert self.headers['Upgrade'].lower()=='websocket'
            assert self.headers['Sec-WebSocket-Version']=='13'
            name=VERIFY_CASES[len(stats['verify'])];stats['verify'].append({'name':name,'hello':0,'confirm':0});write_stats()
            item=stats['verify'][-1]
            if name=='forbidden-upgrade':return self.reply(403,{'error':'refused'})
            accept=base64.b64encode(hashlib.sha1((self.headers['Sec-WebSocket-Key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
            self.protocol_version='HTTP/1.1'
            self.send_response(101);self.send_header('Upgrade','websocket');self.send_header('Connection','Upgrade');self.send_header('Sec-WebSocket-Accept',accept);self.end_headers()
            self.close_connection=True
            self.connection.settimeout(6)
            def recv():
                h=self.rfile.read(2);assert len(h)==2 and h[0]==0x81 and h[1]&0x80
                n=h[1]&127
                if n==126:n=struct.unpack('!H',self.rfile.read(2))[0]
                if n==127:n=struct.unpack('!Q',self.rfile.read(8))[0]
                assert 0<n<=8192
                mask=self.rfile.read(4);raw=self.rfile.read(n);assert len(raw)==n
                return json.loads(bytes(b^mask[i%4] for i,b in enumerate(raw)))
            def send(v,opcode=1):
                raw=json.dumps(v,separators=(',',':')).encode()
                n=len(raw);head=bytes([0x80|opcode,n]) if n<126 else bytes([0x80|opcode,126])+struct.pack('!H',n)
                self.wfile.write(head+raw);self.wfile.flush()
            hello=recv();assert set(hello)=={'type','device_id','access_grant','client_nonce'}
            assert hello['type']=='full_grant_hello_v1' and hello['device_id']==uid('good/device') and hello['access_grant']==grant('good') and canonical_nonce(hello['client_nonce'])
            item['hello']=1;write_stats()
            if name=='legacy-ready':
                send({'status':'ready','device_id':hello['device_id']})
                assert self.rfile.read(1)==b''
                return
            challenge=dict(hello,type='full_grant_challenge_v1',server_nonce=secret('verify/'+name))
            assert challenge['server_nonce']!=hello['client_nonce']
            if name=='wrong-grant':challenge['access_grant']=dict(challenge['access_grant'],epoch=8)
            if name=='wrong-client-nonce':challenge['client_nonce']=secret('wrong')
            if name=='invalid-server-nonce':challenge['server_nonce']='not-a-nonce'
            if name=='extra-field':challenge['extra']=True
            if name=='oversize-challenge':challenge['extra']='x'*9000
            send(challenge,2 if name=='binary-challenge' else 1)
            if name in {'wrong-grant','wrong-client-nonce','invalid-server-nonce','extra-field','binary-challenge','oversize-challenge'}:
                assert self.rfile.read(1)==b''
                return
            confirm=recv();assert confirm==dict(challenge,type='full_grant_confirm_v1')
            item['confirm']=1;write_stats()
            if name=='close-before-final':return
            final=dict(confirm,type='full_grant_verified_v1',status='pending_activation')
            if name=='wrong-final-nonce':final['server_nonce']=secret('wrong-final')
            if name=='wrong-final-status':final['status']='ready'
            send(final)
        except (AssertionError,KeyError,ValueError,TypeError,IndexError,TimeoutError,OSError):
            stats['unexpected']+=1;write_stats()

server=http.server.HTTPServer(('127.0.0.1',0),Handler)
server.origin='http://127.0.0.1:'+str(server.server_port)
write_stats()
ready=LAB/'ready.tmp'
ready.write_text(json.dumps({'origin':server.origin+'/',
    'device_id':uid('good/device'),'token_sha256':digest(token('good')),'grant':grant('good')}))
ready.replace(LAB/'ready.json')
server.serve_forever()
