#!/usr/bin/env python3
"""Synthetic full-mode owner-pair relay responses, no live service or real credentials."""
import base64, hashlib, http.server, json, pathlib, sys, uuid
MODE='full_current_account_v1'
NAMES=['good','old-start','old-poll','bad-grant','bad-mode','bad-start-code','unexpected-409','reject-poll','oversize-start','redirect-start']
LAB=pathlib.Path(sys.argv[1]);LAB.mkdir(exist_ok=True)
def secret(label):return base64.urlsafe_b64encode(hashlib.sha256(label.encode()).digest()).decode().rstrip('=')
def digest(s):return hashlib.sha256(s.encode()).hexdigest()
def uid(label):return str(uuid.uuid5(uuid.NAMESPACE_URL,'synthetic-aic:'+label))
def grant(name):return {'mode':MODE,'grant_id':uid(name+'/grant'),'epoch':7,'client_id_digest':digest('synthetic-client')}
def token(name):return secret(name+'/token')
pairs={};stats={'start':{},'poll':{},'unexpected':0}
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
        stats['unexpected']+=1;write_stats();self.reply(400,{'error':'unexpected synthetic request'})
server=http.server.HTTPServer(('127.0.0.1',0),Handler)
server.origin='http://127.0.0.1:'+str(server.server_port)
write_stats()
ready=LAB/'ready.tmp'
ready.write_text(json.dumps({'origin':server.origin+'/',
    'device_id':uid('good/device'),'token_sha256':digest(token('good')),'grant':grant('good')}))
ready.replace(LAB/'ready.json')
server.serve_forever()
