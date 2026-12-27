#!/usr/bin/env python3
"""Synthetic loopback pair/dormant/ready-stop/resume; no production or real credentials."""
import base64, hashlib, http.server, json, pathlib, struct, sys, time, uuid

LAB=pathlib.Path(sys.argv[1]).resolve(); LAB.mkdir(exist_ok=True)
ROOT=LAB.parent
MODE="full_current_account_v1"
def secret(x): return base64.urlsafe_b64encode(hashlib.sha256(x.encode()).digest()).decode().rstrip("=")
def uid(x): return str(uuid.uuid5(uuid.NAMESPACE_URL,"synthetic-win-os-user-boot:"+x))
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
DEVICE=uid("device"); TOKEN=secret("token"); CODE=secret("pair-code")
GRANT={"mode":MODE,"grant_id":uid("grant"),"epoch":7,"client_id_digest":digest("synthetic-loopback-client")}
stats={"start":0,"poll":0,"unexpected":0,"dormant":[],"runtime":[],"jobs":0}
challenge=None
def save():
    p=LAB/"stats.tmp"; p.write_text(json.dumps(stats)); p.replace(LAB/"stats.json")
def nonce(v):
    return isinstance(v,str) and len(v)==43 and base64.urlsafe_b64encode(base64.urlsafe_b64decode(v+"=")).decode().rstrip("=")==v
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def reply(self,status,payload):
        raw=json.dumps(payload,separators=(",",":")).encode()
        self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
    def do_POST(self):
        global challenge
        try:
            n=int(self.headers["Content-Length"]);assert 0<n<=4096
            a=json.loads(self.rfile.read(n))
            if self.path=="/device/start":
                assert a["name"]=="good" and a["requested_access"]==MODE and set(a)=={"name","code_challenge","requested_access"} and nonce(a["code_challenge"])
                stats["start"]+=1;assert stats["start"]==1;challenge=a["code_challenge"];save()
                return self.reply(200,{"device_code":CODE,"user_code":"A0123456789B","expires_in":300,"interval":2,"requested_access":MODE})
            if self.path=="/device/poll":
                assert set(a)=={"device_code","code_verifier","requested_access"} and a["device_code"]==CODE and a["requested_access"]==MODE and nonce(a["code_verifier"])
                actual=base64.urlsafe_b64encode(hashlib.sha256(a["code_verifier"].encode()).digest()).decode().rstrip("=")
                assert actual==challenge
                stats["poll"]+=1;save()
                if stats["poll"]==1:return self.reply(409,{"error":"authorization_pending"})
                assert stats["poll"]==2
                return self.reply(200,{"device_id":DEVICE,"device_token":TOKEN,"access_grant":GRANT})
            raise AssertionError("unexpected pairing route")
        except Exception as e:
            stats["unexpected"]+=1;save();print("MOCK pair failure",type(e).__name__,str(e),flush=True);self.reply(400,{"error":"synthetic failure"})
    def do_GET(self):
        try:
            assert self.path=="/agent" and self.headers.get_all("Authorization")==["Bearer "+TOKEN]
            mode=self.headers.get_all("x-aic-handshake")
            assert mode in (["full_grant_handshake_v1"],["full_grant_runtime_v1"])
            assert self.headers["Upgrade"].lower()=="websocket" and self.headers["Sec-WebSocket-Version"]=="13"
            key=self.headers["Sec-WebSocket-Key"]
            accept=base64.b64encode(hashlib.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.protocol_version="HTTP/1.1";self.send_response(101);self.send_header("Upgrade","websocket");self.send_header("Connection","Upgrade");self.send_header("Sec-WebSocket-Accept",accept);self.end_headers()
            self.close_connection=True;self.connection.settimeout(45)
            def read_exact(n):
                data=self.rfile.read(n)
                assert len(data)==n
                return data
            def frame():
                h=self.rfile.read(2)
                if not h:return None,None
                assert len(h)==2 and h[0]&128 and h[1]&128
                op=h[0]&15;n=h[1]&127
                if n==126:n=struct.unpack("!H",read_exact(2))[0]
                if n==127:n=struct.unpack("!Q",read_exact(8))[0]
                assert n<=2*1024*1024
                mask=read_exact(4);raw=read_exact(n)
                return op,bytes(b^mask[i%4] for i,b in enumerate(raw))
            def recv():
                op,raw=frame();assert op==1
                return json.loads(raw)
            def send(v,op=1):
                raw=v if isinstance(v,bytes) else json.dumps(v,separators=(",",":")).encode()
                n=len(raw);head=bytes([0x80|op,n]) if n<126 else bytes([0x80|op,126])+struct.pack("!H",n) if n<65536 else bytes([0x80|op,127])+struct.pack("!Q",n)
                self.wfile.write(head+raw);self.wfile.flush()
            if mode==["full_grant_handshake_v1"]:
                assert not stats["dormant"] and not stats["runtime"]
                hello=recv();assert set(hello)=={"type","device_id","access_grant","client_nonce"}
                assert hello["type"]=="full_grant_hello_v1" and hello["device_id"]==DEVICE and hello["access_grant"]==GRANT and nonce(hello["client_nonce"])
                ch=dict(hello,type="full_grant_challenge_v1",server_nonce=secret("dormant-server"))
                send(ch);confirm=recv();assert confirm==dict(ch,type="full_grant_confirm_v1")
                send(dict(confirm,type="full_grant_verified_v1",status="pending_activation"))
                stats["dormant"]=["hello","challenge","confirm","pending_activation"];save();return
            name=["probe","resume"][len(stats["runtime"])]
            assert stats["dormant"] and not (name=="resume" and stats["runtime"][0]["frames"][-1]!="probe_close")
            phase={"name":name,"frames":[],"jobs":0};stats["runtime"].append(phase);save()
            hello=recv();assert set(hello)=={"type","device_id","access_grant","client_nonce","execution_contract"}
            assert hello["type"]=="full_runtime_hello_v1" and hello["device_id"]==DEVICE and hello["access_grant"]==GRANT and nonce(hello["client_nonce"]) and hello["execution_contract"]=="os_user_native_v1"
            generation=uid(name+"/generation")
            ch=dict(hello,type="full_runtime_challenge_v1",server_nonce=secret(name+"/server"),session_generation=generation)
            send(ch);ready=recv();assert ready==dict(ch,type="full_runtime_ready_v1")
            send(dict(ch,type="full_runtime_activated_v1"));confirm=recv();assert confirm==dict(ch,type="full_runtime_confirm_active_v1")
            send(dict(ch,type="full_runtime_ready_ack_v1"))
            phase["frames"]=["hello","challenge","ready","activated","confirm_active","ready_ack"];save()
            if name=="probe":
                op,payload=frame();assert op==9 and payload
                send(payload,10);phase["frames"].append("pong");save()
                op,payload=frame();assert op==8
                send(payload or struct.pack("!H",1000),8)
                phase["frames"].append("probe_close");save();return
            stamp={"device_id":DEVICE,"access_grant":GRANT,"session_generation":generation}
            job=dict(stamp,id=uid("boot/read"),tool="read_file",args={"path":str(ROOT/"standard-sentinel.txt")})
            send(job);reply=recv()
            assert reply is not None and set(reply)==set(stamp)|{"id","result"} and all(reply[k]==v for k,v in stamp.items()) and reply["id"]==job["id"]
            result=reply["result"]
            assert not result.get("isError") and "SYNTHETIC BOOT READ" in result["content"][0]["text"]
            phase["jobs"]=1;stats["jobs"]=1;phase["frames"].append("actual_job_reply");save()
            (LAB/"resume-ready").write_text("actual authenticated resume read completed")
            deadline=time.monotonic()+60
            while not (LAB/"owner-revoke").exists():
                assert time.monotonic()<deadline
                time.sleep(.1)
            send(struct.pack("!H",4001)+b"synthetic owner revoke",8)
            phase["frames"].append("owner_revoke");save()
            # Native may acknowledge with Close or stop after terminal control.
            try: op,_=frame()
            except ConnectionResetError: op=None
            assert op in (None,8)
            phase["frames"].append("resume_closed");save()
        except Exception as e:
            stats["unexpected"]+=1;save();print("MOCK runtime failure",type(e).__name__,str(e),flush=True)
server=http.server.HTTPServer(("127.0.0.1",0),Handler)
save()
ready=LAB/"ready.tmp"
ready.write_text(json.dumps({"origin":"http://127.0.0.1:"+str(server.server_port)+"/","device_id":DEVICE,"token_sha256":digest(TOKEN),"grant":GRANT}))
ready.replace(LAB/"ready.json")
server.serve_forever()
