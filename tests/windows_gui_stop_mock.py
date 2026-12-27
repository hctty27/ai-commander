#!/usr/bin/env python3
"""Synthetic loopback relay for the actual installed Windows standard-account native client.
No real OAuth login, production service, or user credentials. All jobs target disposable fixture.
"""
import base64, hashlib, http.server, json, pathlib, struct, sys, time, uuid

LAB = pathlib.Path(sys.argv[1]).resolve()
LAB.mkdir(exist_ok=True)
ROOT = LAB.parent / "WorkingDirectory"
SIBLING = LAB.parent / "Sibling"
PREFIX = ROOT / "good"
MODE = "full_current_account_v1"
SCENARIOS = ["stdin-stop", "stdin-eof", "stdin-revoke-open"]
def secret(label): return base64.urlsafe_b64encode(hashlib.sha256(label.encode()).digest()).decode().rstrip("=")
def uid(label): return str(uuid.uuid5(uuid.NAMESPACE_URL,"synthetic-win-runtime:"+label))
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
GRANT = {"mode": MODE, "grant_id": uid("grant"), "epoch": 7, "client_id_digest": digest("synthetic-loopback-client")}
DEVICE = uid("device")
TOKEN = secret("token")
CODE = secret("pair-code")
stats = {"start":0,"poll":0,"unexpected":0,"initial_unavailable":0,"scenarios":[],"tools":[],"pids_cleanup":[]}
challenge = None

def save():
    temp = LAB/"stats.tmp"
    temp.write_text(json.dumps(stats))
    temp.replace(LAB/"stats.json")

def check(condition, marker):
    if not condition:
        raise AssertionError(marker)
    print("PASS", marker, flush=True)

def nonce(value):
    return isinstance(value,str) and len(value)==43 and base64.urlsafe_b64encode(base64.urlsafe_b64decode(value+"=")).decode().rstrip("=")==value

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def reply(self,status,payload):
        body=json.dumps(payload,separators=(",",":")).encode()
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        global challenge
        try:
            n=int(self.headers["Content-Length"]);assert 0<n<=4096
            args=json.loads(self.rfile.read(n))
            if self.path=="/device/start":
                assert args["name"]=="good" and args["requested_access"]==MODE and set(args)=={"name","code_challenge","requested_access"} and nonce(args["code_challenge"])
                stats["start"]+=1; assert stats["start"]==1
                challenge=args["code_challenge"];save()
                return self.reply(200,{"device_code":CODE,"user_code":"A0123456789B","expires_in":300,"interval":2,"requested_access":MODE})
            if self.path=="/device/poll":
                assert set(args)=={"device_code","code_verifier","requested_access"} and args["device_code"]==CODE and args["requested_access"]==MODE and nonce(args["code_verifier"])
                actual=base64.urlsafe_b64encode(hashlib.sha256(args["code_verifier"].encode()).digest()).decode().rstrip("=")
                assert actual==challenge
                stats["poll"]+=1;save()
                if stats["poll"]==1:return self.reply(409,{"error":"authorization_pending"})
                assert stats["poll"]==2
                return self.reply(200,{"device_id":DEVICE,"device_token":TOKEN,"access_grant":GRANT})
            raise AssertionError("unexpected pair path")
        except Exception as e:
            stats["unexpected"]+=1;save();print("MOCK pair failure",type(e).__name__,str(e),flush=True);self.reply(400,{"error":"synthetic failure"})
    def do_GET(self):
        try:
            assert self.path=="/agent"
            assert self.headers.get_all("Authorization")==["Bearer "+TOKEN]
            assert self.headers.get_all("x-aic-handshake")==["full_grant_runtime_v1"]
            assert self.headers.get_all("x-aic-platform")==["windows"]
            assert self.headers["Upgrade"].lower()=="websocket" and self.headers["Sec-WebSocket-Version"]=="13"
            self.protocol_version="HTTP/1.1"
            # First authenticated connection receives a real HTTP 503
            # before any websocket session. Native resume must retry without
            # pairing, then enter a fresh exact ReadyAck session.
            if stats["initial_unavailable"]==0:
                stats["initial_unavailable"]=1;save()
                self.close_connection=True
                return self.reply(503,{"error":"synthetic initial unavailable"})
            name=SCENARIOS[len(stats["scenarios"])]
            phase={"name":name,"frames":[],"jobs":0}
            stats["scenarios"].append(phase);save()
            key=self.headers["Sec-WebSocket-Key"]
            accept=base64.b64encode(hashlib.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.protocol_version="HTTP/1.1"
            self.send_response(101);self.send_header("Upgrade","websocket");self.send_header("Connection","Upgrade");self.send_header("Sec-WebSocket-Accept",accept);self.end_headers()
            self.close_connection=True;self.connection.settimeout(30)
            def read_exact(n):
                data=self.rfile.read(n)
                if len(data)!=n: raise EOFError("native closed")
                return data
            def recv():
                h=self.rfile.read(2)
                if not h: return None
                assert len(h)==2 and h[0]&128 and h[1]&128
                opcode=h[0]&15;n=h[1]&127
                if n==126:n=struct.unpack("!H",read_exact(2))[0]
                if n==127:n=struct.unpack("!Q",read_exact(8))[0]
                assert n<=2*1024*1024
                mask=read_exact(4);raw=read_exact(n)
                payload=bytes(b^mask[i%4] for i,b in enumerate(raw))
                if opcode==8:return None
                assert opcode==1
                return json.loads(payload)
            def send(v,opcode=1):
                raw=v if isinstance(v,bytes) else json.dumps(v,separators=(",",":")).encode()
                n=len(raw)
                head=bytes([0x80|opcode,n]) if n<126 else bytes([0x80|opcode,126])+struct.pack("!H",n) if n<65536 else bytes([0x80|opcode,127])+struct.pack("!Q",n)
                self.wfile.write(head+raw);self.wfile.flush()
            hello=recv()
            assert hello is not None and set(hello)=={"type","device_id","access_grant","client_nonce","execution_contract"}
            assert hello["type"]=="full_runtime_hello_v1" and hello["device_id"]==DEVICE and hello["access_grant"]==GRANT and nonce(hello["client_nonce"]) and hello["execution_contract"]=="os_user_native_v1"
            phase["frames"].append("hello");save()
            generation=uid(name+"/generation")
            ch=dict(hello,type="full_runtime_challenge_v1",server_nonce=secret(name+"/server"),session_generation=generation)
            phase["frames"].append("challenge");save()
            if name=="wrong-challenge":
                send(dict(ch,access_grant=dict(GRANT,epoch=8)))
                assert recv() is None
                check(True,"wrong handshake grant closed before Ready")
                return
            send(ch)
            ready=recv();check(ready==dict(ch,type="full_runtime_ready_v1"),"exact native Ready actual kernel initialized")
            phase["frames"].append("ready");save()
            send(dict(ch,type="full_runtime_activated_v1"));phase["frames"].append("activated");save()
            confirm=recv();check(confirm==dict(ch,type="full_runtime_confirm_active_v1"),"exact native ConfirmActive")
            phase["frames"].append("confirm_active");save()
            send(dict(ch,type="full_runtime_ready_ack_v1"));phase["frames"].append("ready_ack");save()
            stamp={"device_id":DEVICE,"access_grant":GRANT,"session_generation":generation}
            sequence=0
            def job(tool,args,success=True,job_id=None):
                nonlocal sequence
                sequence+=1
                identifier=job_id or uid(name+"/job/"+str(sequence))
                request=dict(stamp,id=identifier,tool=tool,args=args)
                send(request);reply=recv()
                assert reply is not None and set(reply)==set(stamp)|{"id","result"} and all(reply[k]==v for k,v in stamp.items()) and reply["id"]==identifier, "wrong reply binding "+tool
                result=reply["result"]
                if success:
                    assert result.get("isError") is not True, "native "+tool+" refused: "+str(result.get("content",[{}])[0].get("text",""))[:500]
                else:
                    assert result.get("isError") is True, "native "+tool+" unexpectedly succeeded"
                phase["jobs"]+=1;stats["tools"].append(tool);save()
                return result,identifier
            def contents(result):
                return "\n".join(x.get("text","") for x in result.get("content",[]))
            def call(tool,args,success=True):
                return job(tool,args,success)[0]
            def start(command):
                result=call("start_process",{"command":command,"timeout_ms":1000})
                pid=result["structuredContent"]["pid"]
                assert isinstance(pid,int) and pid>0
                return pid,result
            def read_until(pid,expected,timeout=20):
                end=time.monotonic()+timeout
                while time.monotonic()<end:
                    result=call("read_process_output",{"pid":pid,"offset":0,"length":100})
                    text=contents(result)
                    if expected in text:return text
                    time.sleep(.1)
                raise AssertionError("owned output missing "+expected)
            check("PRIMARY" in contents(call("read_file",{"path":"sentinel.txt"})),"native GUI pipe mode actual typed read")
            pid,_=start("Start-Sleep -Seconds 60")
            stats["pids_cleanup"].append(pid);save()
            (LAB/(name+".marker")).write_text("actual owned process ready")
            if name=="stdin-revoke-open":
                send(struct.pack("!H",4001)+b"synthetic revoked",8)
            assert recv() is None
            phase["closed"]=True;save()
            check(True,name+" actual native runtime closed")
        except Exception as e:
            stats["unexpected"]+=1;save()
            print("MOCK runtime failure",type(e).__name__,str(e),flush=True)

server=http.server.HTTPServer(("127.0.0.1",0),Handler)
save()
ready=LAB/"ready.tmp"
ready.write_text(json.dumps({"origin":"http://127.0.0.1:"+str(server.server_port)+"/","device_id":DEVICE,"token_sha256":digest(TOKEN),"grant":GRANT}))
ready.replace(LAB/"ready.json")
server.serve_forever()
