#!/usr/bin/env python3
"""Synthetic loopback relay for the actual installed Windows standard-account native client.
No real OAuth login, production service, or user credentials. All jobs target disposable fixture.
"""
import base64, hashlib, http.server, json, pathlib, struct, sys, time, uuid, threading

LAB = pathlib.Path(sys.argv[1]).resolve()
LAB.mkdir(exist_ok=True)
ROOT = LAB.parent / "WorkingDirectory"
SIBLING = LAB.parent / "Sibling"
PREFIX = ROOT / "good"
MODE = "full_current_account_v1"
SCENARIOS = ["old", "new"]
GRACEFUL_STOP = len(sys.argv)==3 and sys.argv[2]=="--tray-graceful-stop"
if GRACEFUL_STOP: SCENARIOS=["old","idle","new"]
TRAY_CONTROLLER = GRACEFUL_STOP or (len(sys.argv)==3 and sys.argv[2]=="--tray-controller")
COMPONENT_UPDATE = len(sys.argv)==3 and sys.argv[2]=="--component-update"
assert len(sys.argv)==2 or TRAY_CONTROLLER or COMPONENT_UPDATE
def secret(label): return base64.urlsafe_b64encode(hashlib.sha256(label.encode()).digest()).decode().rstrip("=")
def uid(label): return str(uuid.uuid5(uuid.NAMESPACE_URL,"synthetic-win-runtime:"+label))
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def grant(n):
    return {"mode": MODE, "grant_id": uid("grant/"+str(n)), "epoch": 7, "client_id_digest": digest("synthetic-loopback-client")}
def credential(n):
    return {"device_id":uid("device/"+str(n)), "device_token":secret("token/"+str(n)), "access_grant":grant(n)}
stats = {"start":0,"poll":0,"unexpected":0,"scenarios":[],"tools":[],"status":0,"self_revoke":0,"approved":[]}
attempts={}
devices={}
save_lock=threading.Lock()

def save():
    with save_lock:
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
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        try:
            n=int(self.headers["Content-Length"]);assert 0<n<=4096
            args=json.loads(self.rfile.read(n))
            if self.path=="/device/start":
                assert args["name"]=="good" and args["requested_access"]==MODE and set(args)=={"name","code_challenge","requested_access"} and nonce(args["code_challenge"])
                stats["start"]+=1
                attempt=stats["start"];code=secret("pair-code/"+str(attempt))
                attempts[code]={"n":attempt,"challenge":args["code_challenge"],"poll":0}
                save()
                return self.reply(200,{"device_code":code,"user_code":"A0123456789B","expires_in":300,"interval":2,"requested_access":MODE})
            if self.path=="/device/poll":
                assert set(args)=={"device_code","code_verifier","requested_access"} and args["requested_access"]==MODE and nonce(args["code_verifier"])
                attempt=attempts[args["device_code"]]
                actual=base64.urlsafe_b64encode(hashlib.sha256(args["code_verifier"].encode()).digest()).decode().rstrip("=")
                assert actual==attempt["challenge"]
                stats["poll"]+=1;attempt["poll"]+=1;save()
                if attempt["poll"]==1 or attempt["n"]==2:return self.reply(409,{"error":"authorization_pending"})
                assert attempt["poll"]==2
                record=credential(attempt["n"])
                devices[record["device_id"]]=dict(record,revoked=False)
                stats["approved"].append(record["device_id"]);save()
                return self.reply(200,record)
            if self.path in ("/device/status","/device/self-revoke"):
                assert set(args)=={"device_id","request_id"}
                request_id=str(uuid.UUID(args["request_id"]));assert request_id==args["request_id"] and uuid.UUID(request_id).int!=0
                device=devices.get(args["device_id"])
                if device is None or self.headers.get_all("Authorization")!=["Bearer "+device["device_token"]]:
                    return self.reply(401,{"error":"device credential required"})
                if (LAB/("owner-revoke-"+device["device_id"])).is_file():device["revoked"]=True
                if self.path=="/device/status":
                    stats["status"]+=1;save()
                    fault=(LAB/"status-fault").read_text().strip() if (LAB/"status-fault").is_file() else ""
                    if fault in ("401","403","503"):return self.reply(int(fault),{"error":"synthetic status unavailable"})
                    if fault=="nonce":request_id=uid("wrong-status-nonce")
                    return self.reply(200,{"device_id":device["device_id"],"request_id":request_id,"revoked":device["revoked"]})
                stats["self_revoke"]+=1;save()
                fault=(LAB/"logout-fault").read_text().strip() if (LAB/"logout-fault").is_file() else ""
                if fault=="503":return self.reply(503,{"error":"synthetic storage unavailable"})
                device["revoked"]=True
                if fault=="nonce":request_id=uid("wrong-logout-nonce")
                return self.reply(200,{"device_id":device["device_id"],"request_id":request_id,"revoked":True})
            raise AssertionError("unexpected pair path")
        except Exception as e:
            stats["unexpected"]+=1;save();print("MOCK pair failure",type(e).__name__,flush=True);self.reply(400,{"error":"synthetic failure"})
    def do_GET(self):
        try:
            assert self.path=="/agent"
            device=next((d for d in devices.values() if self.headers.get_all("Authorization")==["Bearer "+d["device_token"]]),None)
            assert device is not None and not device["revoked"]
            DEVICE=device["device_id"];GRANT=device["access_grant"]
            assert self.headers.get_all("x-aic-handshake")==["full_grant_runtime_v1"]
            if GRACEFUL_STOP and (LAB/"native-update-refuse").is_file():
                stats["native_update_refused"]=stats.get("native_update_refused",0)+1;save()
                return self.reply(403,{"error":"synthetic readiness refusal"})
            assert self.headers["Upgrade"].lower()=="websocket" and self.headers["Sec-WebSocket-Version"]=="13"
            name=SCENARIOS[len(stats["scenarios"])]
            phase={"name":name,"frames":[],"jobs":0}
            stats["scenarios"].append(phase);save()
            key=self.headers["Sec-WebSocket-Key"]
            accept=base64.b64encode(hashlib.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.protocol_version="HTTP/1.1"
            self.send_response(101);self.send_header("Upgrade","websocket");self.send_header("Connection","Upgrade");self.send_header("Sec-WebSocket-Accept",accept)
            if COMPONENT_UPDATE:
                assert self.headers.get_all("x-aic-official-update-busy")==["official_update_busy_v1"]
                self.send_header("x-aic-official-update-busy","official_update_busy_v1")
            self.end_headers()
            self.close_connection=True;self.connection.settimeout(30)
            def read_exact(n):
                data=self.rfile.read(n)
                if len(data)!=n: raise EOFError("native closed")
                return data
            def recv(return_control=False):
                h=self.rfile.read(2)
                if not h: return None
                assert len(h)==2 and h[0]&128 and h[1]&128
                opcode=h[0]&15;n=h[1]&127
                if n==126:n=struct.unpack("!H",read_exact(2))[0]
                if n==127:n=struct.unpack("!Q",read_exact(8))[0]
                assert n<=2*1024*1024
                mask=read_exact(4);raw=read_exact(n)
                payload=bytes(b^mask[i%4] for i,b in enumerate(raw))
                if return_control:return opcode,payload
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
            send(ch)
            ready=recv();check(ready==dict(ch,type="full_runtime_ready_v1"),"exact native Ready actual kernel initialized")
            phase["frames"].append("ready");save()
            send(dict(ch,type="full_runtime_activated_v1"));phase["frames"].append("activated");save()
            confirm=recv();check(confirm==dict(ch,type="full_runtime_confirm_active_v1"),"exact native ConfirmActive")
            phase["frames"].append("confirm_active");save()
            send(dict(ch,type="full_runtime_ready_ack_v1"));phase["frames"].append("ready_ack");save()
            if GRACEFUL_STOP and (LAB/"native-update-probe").is_file():
                assert name=="new"
                opcode,payload=recv(True)
                assert opcode==9 and len(payload)==43
                send(payload,10)
                opcode,payload=recv(True)
                assert opcode==8
                send(payload,8)
                phase["native_update_probe"]=True;save()
                check(True,"actual swapped executable authenticated native probe and closed")
                return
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
                    assert result.get("isError") is not True, "native tool refused"
                else:
                    assert result.get("isError") is True, "native "+tool+" unexpectedly succeeded"
                phase["jobs"]+=1;stats["tools"].append(tool);save()
                return result,identifier
            result,_=job("read_file",{"path":"sentinel.txt"})
            assert "UPGRADE-SENTINEL" in "\n".join(x.get("text","") for x in result.get("content",[]))
            if GRACEFUL_STOP and name=="old":
                owned,_=job("start_process",{"command":"Start-Sleep -Seconds 60","timeout_ms":1000})
                pid=owned["structuredContent"]["pid"]
                assert isinstance(pid,int) and pid>0
                (LAB/"owned-process.pid").write_text(str(pid))
            (LAB/(name+"-active.marker")).write_text("authenticated native read succeeded")
            if COMPONENT_UPDATE:
                assert name=="old" and self.headers.get_all("x-aic-update-protocol")==["signed_update_v1"]
                assert self.headers.get_all("x-aic-release-version")==["v0.3.10"]
                offer=json.loads((LAB/"offer.json").read_text())
                archive_sha=offer.pop("archive_sha256")
                owned,_=job("start_process",{"command":"Start-Sleep -Seconds 60","timeout_ms":1000})
                pid=owned["structuredContent"]["pid"]
                busy=dict(stamp,**offer,request_id=uid("windows-component-busy"),deadline_unix=int(time.time())+60)
                send({"type":"official_update_prepare_v1","intent":busy})
                check(recv()=={"type":"official_update_final_v1","intent":busy,"outcome":"busy"},
                      "actual signed update refuses while owned Windows process remains active")
                sessions,_=job("list_sessions",{})
                assert any(s["pid"]==pid for s in sessions["structuredContent"]["sessions"])
                job("force_terminate",{"pid":pid})
                phase["component_busy"]=True;save()
                intent=dict(stamp,**offer,request_id=uid("windows-component-update"),deadline_unix=int(time.time())+60)
                send({"type":"official_update_prepare_v1","intent":intent})
                prepared=recv()
                check(prepared=={"type":"official_update_prepared_v1","intent":intent,"archive_sha256":archive_sha},
                      "actual Windows runtime prepares exact independently signed Windows archive")
                blocked=uid("blocked-during-preparation")
                job("start_process",{"command":"Start-Sleep -Seconds 60","timeout_ms":1000},success=False,job_id=blocked)
                phase["blocked_during_prepare"]=True;save()
                send({"type":"official_update_commit_v1","intent":intent,"archive_sha256":archive_sha})
                marker=LAB.parent/"component-handoff"
                deadline=time.monotonic()+10
                while not marker.is_file():
                    if time.monotonic()>=deadline:raise AssertionError("Windows component handoff missing")
                    time.sleep(.05)
                check(marker.read_text()==intent["request_id"],"actual Windows signed commit and current grant reach exact handoff")
                result,_=job("read_file",{"path":"sentinel.txt"})
                assert "UPGRADE-SENTINEL" in "\n".join(x.get("text","") for x in result.get("content",[]))
                sessions,_=job("list_sessions",{})
                assert not sessions["structuredContent"]["sessions"]
                job("start_process",{"command":"Start-Sleep -Seconds 60","timeout_ms":1000},success=False,job_id=blocked)
                send(struct.pack("!H",4002)+b"synthetic owner disconnect",8)
                assert recv() is None
                phase["component_handoff"]=True;save()
                check(True,"actual Windows runtime remains functional after inert exact signed handoff")
            elif GRACEFUL_STOP:
                assert recv() is None
                if name=="idle":
                    phase["idle_stop"]=True;save()
                    check(True,"actual idle-only private control closed the idle native session")
                else:
                    assert name=="old"
                    phase["local_stop"]=True;save()
                    check(True,"actual exact named-stop helper closed the native runtime")
            elif TRAY_CONTROLLER:
                if name=="old":
                    until=time.monotonic()+20
                    while not (LAB/("owner-revoke-"+DEVICE)).is_file():
                        if time.monotonic()>=until:raise AssertionError("controller did not request synthetic owner revoke")
                        time.sleep(.05)
                    device["revoked"]=True
                    send(struct.pack("!H",4001)+b"synthetic owner revoke",8)
                    assert recv() is None
                    phase["owner_revoke"]=True
                else:
                    # The actual tray controller sends STOP through its own
                    # private agent stdin pipe before requesting self-revoke.
                    assert recv() is None
                    phase["local_stop"]=True
                save()
                check(True,"actual tray-owned "+name+" authenticated runtime closed")
            else:
                until=time.monotonic()+20
                while not (LAB/(name+"-stop.ok")).is_file():
                    if time.monotonic()>=until:raise AssertionError("standard worker did not release runtime")
                    time.sleep(.05)
                # Explicit owner-style disconnect (not revocation); same exact
                # grant remains usable when upgraded executable reconnects.
                send(struct.pack("!H",4002)+b"synthetic owner disconnect",8)
                assert recv() is None
                phase["owner_disconnect"]=True;save()
                check(True,"actual native "+name+" authenticated runtime disconnected")
        except Exception as e:
            stats["unexpected"]+=1;save()
            # Never log raw peer data or bearer bytes.
            print("MOCK runtime failure",type(e).__name__,flush=True)

server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
save()
ready=LAB/"ready.tmp"
ready.write_text(json.dumps({"origin":"http://127.0.0.1:"+str(server.server_port)+"/","first_id":credential(1)["device_id"],"replacement_id":credential(3)["device_id"],"fresh_id":credential(4)["device_id"]}))
ready.replace(LAB/"ready.json")
server.serve_forever()
