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
SCENARIOS = ["wrong-challenge", "core-wrong-generation", "revoke"]
def secret(label): return base64.urlsafe_b64encode(hashlib.sha256(label.encode()).digest()).decode().rstrip("=")
def uid(label): return str(uuid.uuid5(uuid.NAMESPACE_URL,"synthetic-win-runtime:"+label))
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
GRANT = {"mode": MODE, "grant_id": uid("grant"), "epoch": 7, "client_id_digest": digest("synthetic-loopback-client")}
DEVICE = uid("device")
TOKEN = secret("token")
CODE = secret("pair-code")
stats = {"start":0,"poll":0,"unexpected":0,"scenarios":[],"tools":[],"pids_cleanup":[]}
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
            assert self.headers["Upgrade"].lower()=="websocket" and self.headers["Sec-WebSocket-Version"]=="13"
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
            if name=="core-wrong-generation":
                # Standard account launches a concurrent installed operation
                # while this native kernel holds the actual operation lock.
                (LAB/"runtime-active.marker").write_text("native ready ack")
                until=time.monotonic()+25
                while not (LAB/"lock-exclusion.ok").is_file():
                    if time.monotonic()>=until:raise AssertionError("concurrent installed operation exclusion not confirmed")
                    time.sleep(.05)
                check(True,"actual concurrent local operation exclusion observed")
                check("PRIMARY" in contents(call("read_file",{"path":"sentinel.txt"})),"primary relative read")
                outside=SIBLING/"outside.txt"
                check("SIBLING" in contents(call("read_file",{"path":str(outside)})),"ordinary disjoint absolute read")
                batch=contents(call("read_multiple_files",{"paths":["sentinel.txt",str(outside)]}))
                check("PRIMARY" in batch and "SIBLING" in batch,"individually held batch")
                check("size:" in contents(call("get_file_info",{"path":str(outside)})),"native metadata")
                check("outside.txt" in contents(call("list_directory",{"path":str(SIBLING),"depth":2})),"native list")
                p=SIBLING/"written.txt"
                call("write_file",{"path":str(p),"content":"alpha","mode":"rewrite"})
                _,dup=job("write_file",{"path":str(p),"content":" beta","mode":"append"})
                job("write_file",{"path":str(p),"content":" beta","mode":"append"},False,dup)
                call("edit_block",{"file_path":str(p),"old_string":"beta","new_string":"gamma","expected_replacements":1})
                check(p.read_text()=="alpha gamma","native write append duplicate refusal and edit exact bytes")
                dest=SIBLING/"deep"/"nested"
                call("create_directory",{"path":str(dest)})
                moved=dest/"moved.txt"
                call("move_file",{"source":str(p),"destination":str(moved)})
                check(not p.exists() and moved.read_text()=="alpha gamma","native held same-volume cross-parent move")
                call("move_file",{"source":str(outside),"destination":str(moved)},False)
                check(outside.read_text()=="SIBLING","native no clobber source preserved")
                call("read_file",{"path":str(PREFIX/"os-user-pair.json")},False)
                call("write_file",{"path":str(PREFIX/"os-user-pair.json"),"content":"unexpected","mode":"rewrite"},False)
                call("read_file",{"path":str(ROOT/"denied-junction"/"sentinel.txt")},False)
                call("read_file",{"path":str(LAB.parent/"Denied"/"sentinel.txt")},False)
                call("write_file",{"path":str(LAB.parent/"Denied"/"sentinel.txt"),"content":"unexpected","mode":"rewrite"},False)
                check(True,"native protected control and real denied ACL refusals")
                def search_page(args):
                    result=call("start_search",args)
                    session=result["structuredContent"]["sessionId"]
                    check(session in contents(call("list_searches",{})),"actual native owned search list")
                    until=time.monotonic()+20
                    while time.monotonic()<until:
                        page=call("get_more_search_results",{"sessionId":session,"offset":0,"length":100})
                        if page["structuredContent"]["isComplete"]:
                            call("stop_search",{"sessionId":session})
                            return session,contents(page)
                        time.sleep(.05)
                    raise AssertionError("actual native guarded search deadline")
                _,search_text=search_page({"path":str(SIBLING),"pattern":"native-search-visible-marker","searchType":"content","literalSearch":True,"contextLines":0})
                check("visible-search.txt" in search_text and "ignored-search.txt" not in search_text,"actual guarded content search ignore rule")
                _,file_text=search_page({"path":str(SIBLING),"pattern":"*.txt","searchType":"files","earlyTermination":False})
                check("outside.txt" in file_text and "moved.txt" in file_text,"actual disjoint guarded filename search")
                call("start_search",{"path":str(PREFIX),"pattern":"*","searchType":"files"},False)
                previous_search,private_text=search_page({"path":str(ROOT),"pattern":"*.json","searchType":"files","includeHidden":True,"earlyTermination":False})
                check("os-user-pair.json" not in private_text and "launch.json" not in private_text,"actual guarded search never reveals private control filenames")
                stats["search_cleanup"]=previous_search;save()
                pid,result=start("Set-Content -LiteralPath 'runtime-terminal.txt' -Value 'terminal'; Get-Content -LiteralPath 'runtime-terminal.txt'")
                check("terminal" in read_until(pid,"terminal") and (ROOT/"runtime-terminal.txt").read_text().strip()=="terminal","actual product PowerShell parser and owned command")
                pid,_=start("Read-Host")
                check(str(pid) in contents(call("list_sessions",{})),"actual owned session list")
                call("interact_with_process",{"pid":pid,"input":"net.exe help","wait_for_prompt":False},False)
                call("interact_with_process",{"pid":pid,"input":"hello fixture","wait_for_prompt":False})
                reply=read_until(pid,"hello fixture")
                check("net.exe help" not in reply,"actual owned ordinary input and blocked input refusal")
                pid,_=start("Start-Sleep -Seconds 30")
                call("kill_process",{"pid":pid})
                pid,_=start("Start-Sleep -Seconds 30")
                call("force_terminate",{"pid":pid})
                call("kill_process",{"pid":4294967295},False)
                call("start_process",{"command":"net.exe help > BLOCKED_MUST_NOT_EXIST"},False)
                check(not (ROOT/"BLOCKED_MUST_NOT_EXIST").exists(),"actual parsed blocked command no spawn")
                pid,res=start("& .\\unseen.ps1")
                check("blocklist could not check" in contents(res) and res["structuredContent"]["unseenPrograms"][0]["inFile"] is True,"native unseen warning")
                check("unseen-ok" in read_until(pid,"unseen-ok"),"actual unseen script ran after typed binding")
                pid,_=start("Start-Sleep -Seconds 60")
                stats["pids_cleanup"].append(pid);save()
                wrong=dict(stamp,session_generation=uid("wrong-generation"),id=uid("wrong-job"),tool="write_file",args={"path":str(ROOT/"WRONG_JOB_MUST_NOT_EXIST"),"content":"unexpected","mode":"rewrite"})
                send(wrong)
                assert recv() is None
                check(not (ROOT/"WRONG_JOB_MUST_NOT_EXIST").exists(),"wrong generation closed before job mutation")
            elif name=="revoke":
                check(stats["pids_cleanup"],"previous native process id recorded")
                for old in stats["pids_cleanup"]:
                    call("read_process_output",{"pid":old,"offset":0,"length":100},False)
                check(True,"fresh native generation cannot use old session ids")
                call("get_more_search_results",{"sessionId":stats["search_cleanup"],"offset":0,"length":100},False)
                check(True,"fresh native generation cannot use old guarded search session")
                pid,_=start("Start-Sleep -Seconds 60")
                stats["pids_cleanup"].append(pid);save()
                send(struct.pack("!H",4001)+b"synthetic revoked",8)
                assert recv() is None
                check(True,"actual native owner revocation close")
        except Exception as e:
            stats["unexpected"]+=1;save()
            print("MOCK runtime failure",type(e).__name__,str(e),flush=True)

server=http.server.HTTPServer(("127.0.0.1",0),Handler)
save()
ready=LAB/"ready.tmp"
ready.write_text(json.dumps({"origin":"http://127.0.0.1:"+str(server.server_port)+"/","device_id":DEVICE,"token_sha256":digest(TOKEN),"grant":GRANT}))
ready.replace(LAB/"ready.json")
server.serve_forever()
