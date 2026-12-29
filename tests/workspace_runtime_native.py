#!/usr/bin/env python3
"""Disposable native installed-Agent enterprise WSS proof. No production auth.
Existing pairing and real explicit local standing-policy enrollment use only
a disposable authenticated synthetic owner endpoint; no production credentials.
"""
import argparse
import base64
import hashlib
import http.server
import json
import os
import pathlib
import secrets
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import uuid
import sys
# -I isolates the standard-account worker; only this exact sibling fixture is imported.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from tls_fixture import ca, leaf

def ident(): return str(uuid.uuid4())
def nonce(): return secrets.token_urlsafe(32)
def check(ok,label):
    assert ok,label
    print("PASS "+label,flush=True)

def make_tls(path):
    path.mkdir(parents=True,exist_ok=True)
    ca_cert,ca_key=ca(path,"workspace-native-ca")
    cert,key=leaf(path,ca_cert,ca_key,"workspace-native-leaf")
    return ca_cert,cert,key

def protect(path):
    if os.name!="nt":
        path.chmod(0o600)
        return
    # Exact same-account private metadata rights expected by native Windows
    # install guard; the synthetic account owns this newly created file.
    ps=r"""
param([string]$Path)
$ErrorActionPreference='Stop'
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=Get-Acl -LiteralPath $Path
if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value) {throw 'wrong fixture owner'}
$acl.SetAccessRuleProtection($true,$false)
foreach ($rule in @($acl.Access)) {$acl.RemoveAccessRuleSpecific($rule)}
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]0x13019f,'Allow'))
Set-Acl -LiteralPath $Path -AclObject $acl
"""
    helper=path.parent.parent/"fixture-acl.ps1"
    helper.write_text(ps,encoding="utf-8")
    try:
        powershell=pathlib.Path(os.environ["SystemRoot"])/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
        subprocess.run([str(powershell),"-NoProfile","-NonInteractive","-File",str(helper),str(path)],check=True,capture_output=True,timeout=20)
    finally:helper.unlink(missing_ok=True)

class Proof:
    def __init__(self,root,ca_cert,cert,key):
        self.root=root
        self.token=nonce();self.device=ident();self.device_code=nonce()
        self.grant={"mode":"full_current_account_v1","grant_id":ident(),"epoch":1,"client_id_digest":hashlib.sha256(b"*").hexdigest()}
        self.workspace=ident();self.owner=ident();self.device_epoch=ident();self.consent_id=ident()
        self.errors=[];self.scenario=None;self.result=[]
        self.chall=None;self.pair_count=0;self.socket_count=0;self.owner_queries=0;self.policy=None
        self.actor_a=ident();self.actor_b=ident();self.family_a=ident();self.family_b=ident()
        self.member_a=ident();self.member_b=ident();self.grant_a=ident();self.grant_b=ident()
        self.ca=ca_cert
        proof=self
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version="HTTP/1.1"
            def log_message(self,*args): pass
            def post_reply(self,status,body):
                data=json.dumps(body).encode()
                self.send_response(status);self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(data)));self.send_header("Connection","close")
                self.end_headers();self.wfile.write(data);self.close_connection=True
            def do_POST(self):
                try:
                    n=int(self.headers["Content-Length"]);assert 0<n<=4096
                    body=json.loads(self.rfile.read(n))
                    if self.path=="/device/start":
                        assert set(body)=={"name","code_challenge","requested_access"} and body["requested_access"]=="full_current_account_v1"
                        proof.chall=body["code_challenge"]
                        self.post_reply(200,{"device_code":proof.device_code,"user_code":"A123456789AB","expires_in":300,"interval":2,"requested_access":"full_current_account_v1"})
                    elif self.path=="/device/poll":
                        assert set(body)=={"device_code","code_verifier","requested_access"}
                        assert body["device_code"]==proof.device_code
                        calculated=base64.urlsafe_b64encode(hashlib.sha256(body["code_verifier"].encode()).digest()).decode().rstrip("=")
                        assert calculated==proof.chall and body["requested_access"]=="full_current_account_v1"
                        proof.pair_count+=1
                        self.post_reply(200,{"device_id":proof.device,"device_token":proof.token,"access_grant":proof.grant})
                    elif self.path=="/device/sharing-policy/owner":
                        assert self.headers.get_all("Authorization")==["Bearer "+proof.token]
                        assert body=={"device_id":proof.device,"access_grant":proof.grant}
                        proof.owner_queries+=1
                        if proof.scenario=="old": self.post_reply(404,{"error":"legacy relay no capability"})
                        else: self.post_reply(200,dict(body,physical_owner_account_id=proof.owner,relay_origin=proof.origin))
                    else: raise AssertionError("unexpected fixture HTTP POST")
                except Exception as e:
                    proof.errors.append(str(e) or type(e).__name__)
                    self.post_reply(400,{"error":"fixture refused"})
            def frame(self,opcode,raw):
                n=len(raw)
                header=bytes([0x80|opcode,n]) if n<126 else bytes([0x80|opcode,126])+struct.pack("!H",n) if n<=65535 else bytes([0x80|opcode,127])+struct.pack("!Q",n)
                self.wfile.write(header+raw);self.wfile.flush()
            def send(self,v):self.frame(1,json.dumps(v,separators=(",",":")).encode())
            def recv(self):
                h=self.rfile.read(2)
                if not h:return None
                assert len(h)==2 and h[0]&128 and h[1]&128
                n=h[1]&127
                if n==126:n=struct.unpack("!H",self.rfile.read(2))[0]
                if n==127:n=struct.unpack("!Q",self.rfile.read(8))[0]
                assert n<=2*1024*1024
                m=self.rfile.read(4);payload=self.rfile.read(n)
                assert len(m)==4 and len(payload)==n
                data=bytes(x^m[i%4] for i,x in enumerate(payload))
                if h[0]&15==8:return None
                assert h[0]&15==1
                return json.loads(data)
            def do_GET(self):
                try:
                    assert self.path=="/agent" and self.headers.get_all("Authorization")==["Bearer "+proof.token]
                    assert self.headers.get_all("x-aic-handshake")==["full_grant_runtime_v1"]
                    assert self.headers.get_all("x-aic-workspace-runtime")==["owner_managed_workspace_runtime_v2"]
                    scenario=proof.scenario
                    assert scenario in ("old","none","shared","wrong-withdraw-mask","old-with-policy","denied","revoked","expired","active-revoked")
                    proof.socket_count+=1
                    accept=base64.b64encode(hashlib.sha1((self.headers["Sec-WebSocket-Key"]+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                    self.send_response(101);self.send_header("Upgrade","websocket");self.send_header("Connection","Upgrade");self.send_header("Sec-WebSocket-Accept",accept)
                    if scenario not in ("old","old-with-policy"):self.send_header("x-aic-workspace-runtime","owner_managed_workspace_runtime_v2")
                    self.end_headers();self.close_connection=True;self.connection.settimeout(12)
                    hello=self.recv()
                    assert hello["type"]=="full_runtime_hello_v1" and hello["device_id"]==proof.device and hello["access_grant"]==proof.grant
                    generation=ident()
                    ch=dict(hello,type="full_runtime_challenge_v1",server_nonce=nonce(),session_generation=generation)
                    self.send(ch);assert self.recv()==dict(ch,type="full_runtime_ready_v1")
                    self.send(dict(ch,type="full_runtime_activated_v1"));assert self.recv()==dict(ch,type="full_runtime_confirm_active_v1")
                    self.send(dict(ch,type="full_runtime_ready_ack_v1"))
                    stamp={"device_id":proof.device,"access_grant":proof.grant,"session_generation":generation}
                    def offer(consent,expected=True):
                        self.send(dict(stamp,type="workspace_consent_offer_v1",consent=consent))
                        response=self.recv()
                        assert response==dict(stamp,type="workspace_consent_ack_v1",consent=consent,accepted=expected),"projection ACK mismatch"
                    if scenario in ("none","revoked","expired"):
                        f=self.recv();assert f==dict(stamp,type="owner_sharing_policy_none_v2")
                        self.send(dict(stamp,type="owner_sharing_policy_none_ack_v2"))
                        offer(proof.consent,False)
                    elif scenario in ("shared","denied","active-revoked","wrong-withdraw-mask"):
                        f=self.recv();assert f==dict(stamp,type="owner_sharing_policy_offer_v2",policy=proof.policy)
                        self.send(dict(f,type="owner_sharing_policy_ack_v2",accepted=scenario in ("shared","active-revoked","wrong-withdraw-mask")))
                        offer(proof.consent,scenario in ("shared","active-revoked","wrong-withdraw-mask"))
                    def actor_key(authority):return {k:v for k,v in authority.items() if k!="expires_at"}
                    def withdraw(kind,**fields):
                        packet=dict(stamp,type=f"workspace_{kind}_withdraw_v2",withdrawal_id=ident(),**fields)
                        self.send(packet)
                        assert self.recv()==dict(packet,type=f"workspace_{kind}_withdraw_ack_v2"),"withdrawal ACK mismatch"
                    def native(tool,args,authority=None,job_id=None):
                        j=dict(stamp,id=job_id or ident(),tool=tool,args=args)
                        message=j if authority is None else {"type":"workspace_job_v1","job":j,"authority":authority}
                        self.send(message);reply=self.recv()
                        assert reply is not None
                        if authority is not None:
                            assert reply["type"]=="workspace_reply_v1" and reply["authority"]==authority
                            reply=reply["reply"]
                        assert reply["id"]==j["id"] and all(reply[k]==stamp[k] for k in stamp)
                        return reply["result"]
                    def auth(actor="A",perm=2,**kwargs):
                        a={
                            "workspace_id":proof.workspace,"physical_owner_account_id":proof.owner,
                            "relay_origin":proof.origin,"consent_id":proof.consent_id,"consent_epoch":1,
                            "actor_account_id":proof.actor_a if actor=="A" else proof.actor_b,
                            "oauth_client_id":"fixture-client-"+actor,
                            "oauth_family_id":proof.family_a if actor=="A" else proof.family_b,
                            "membership_epoch":proof.member_a if actor=="A" else proof.member_b,
                            "device_epoch":proof.device_epoch,
                            "grant_epoch":proof.grant_a if actor=="A" else proof.grant_b,
                            "permission_mask":perm,"expires_at":int(time.time())+50,
                        }
                        a.update(kwargs);return a
                    def ok(tool,args,authority=None,expected=True,job_id=None):
                        result=native(tool,args,authority,job_id)
                        assert (result.get("isError") is not True)==expected,(scenario,tool,expected)
                        return result
                    r=ok("read_file",{"path":str(proof.root/"cwd"/"fixture.txt")})
                    assert "WORKSPACE SENTINEL" in str(r)
                    if scenario in ("old","old-with-policy"):
                        proof.result.append(scenario+" personal WSS unchanged without v2 echo")
                    elif scenario in ("none","revoked","expired","denied"):
                        j=dict(stamp,id=ident(),tool="write_file",args={"path":str(proof.root/"cwd"/"denied.txt"),"mode":"rewrite","content":"bad"})
                        self.send({"type":"workspace_job_v1","job":j,"authority":auth(perm=4)})
                        assert self.recv() is None
                        assert not (proof.root/"cwd"/"denied.txt").exists()
                        proof.result.append(scenario+" cross-workspace dispatch refused")
                        return
                    elif scenario=="wrong-withdraw-mask":
                        rd=auth()
                        assert "WORKSPACE SENTINEL" in str(ok("read_file",{"path":str(proof.root/"cwd"/"fixture.txt")},rd))
                        wrong=actor_key(dict(rd,permission_mask=6))
                        self.send(dict(stamp,type="workspace_actor_withdraw_v2",withdrawal_id=ident(),actor_key=wrong))
                        assert self.recv() is None,"modified actor-key withdrawal must not be acknowledged"
                        proof.result.append("wrong active actor withdrawal mask refused and generation closed")
                        return
                    elif scenario=="active-revoked":
                        rd=auth()
                        assert "WORKSPACE SENTINEL" in str(ok("read_file",{"path":str(proof.root/"cwd"/"fixture.txt")},rd))
                        proof.revoke_live()
                        target=proof.root/"cwd"/"after-revoke.txt"
                        j=dict(stamp,id=ident(),tool="write_file",args={"path":str(target),"mode":"rewrite","content":"bad"})
                        self.send({"type":"workspace_job_v1","job":j,"authority":auth("B",14)})
                        assert self.recv() is None and not target.exists()
                        proof.result.append("active receipt revoke cleans generation before next mutation")
                        return
                    else:
                        rd=auth()
                        assert "WORKSPACE SENTINEL" in str(ok("read_file",{"path":str(proof.root/"cwd"/"fixture.txt")},rd))
                        path=str(proof.root/"cwd"/"shared-write.txt")
                        ok("write_file",{"path":path,"mode":"rewrite","content":"DENIED"},rd,False)
                        assert not pathlib.Path(path).exists()
                        ok("read_file",{"path":path},auth(workspace_id=ident()),False)
                        ok("read_file",{"path":path},auth(device_epoch=ident()),False)
                        ok("read_file",{"path":path},auth(oauth_family_id=str(uuid.UUID(int=0))),False)
                        ok("read_file",{"path":path},auth(expires_at=int(time.time())-1),False)
                        ok("read_file",{"path":path,"isUrl":True},rd,False)
                        ok("get_config",{},rd,False)
                        full=auth("B",14)
                        ok("write_file",{"path":path,"mode":"rewrite","content":"SHARED"},full)
                        assert pathlib.Path(path).read_text()=="SHARED"
                        duplicate=ident()
                        ok("write_file",{"path":path,"mode":"append","content":"!"},full,job_id=duplicate)
                        ok("write_file",{"path":path,"mode":"append","content":"BAD"},full,False,job_id=duplicate)
                        ok("write_file",{"path":path,"mode":"append","content":"LEGACY-REPLAY"},expected=False,job_id=duplicate)
                        assert pathlib.Path(path).read_text()=="SHARED!"
                        personal_id=ident()
                        personal_path=str(proof.root/"cwd"/"personal-replay.txt")
                        ok("write_file",{"path":personal_path,"mode":"rewrite","content":"PERSONAL"},job_id=personal_id)
                        ok("write_file",{"path":personal_path,"mode":"append","content":"WORKSPACE-REPLAY"},full,False,job_id=personal_id)
                        assert pathlib.Path(personal_path).read_text()=="PERSONAL"
                        search=ok("start_search",{"path":str(proof.root/"cwd"),"pattern":"fixture","searchType":"files"},rd)
                        sid=search["structuredContent"]["sessionId"]
                        ok("get_more_search_results",{"sessionId":sid,"offset":0,"length":10},full,False)
                        ok("get_more_search_results",{"sessionId":sid,"offset":0,"length":10},rd)
                        ok("stop_search",{"sessionId":sid},rd)
                        # Same actor/client but different real OAuth token family
                        # cannot acquire the existing search/session handle.
                        search=ok("start_search",{"path":str(proof.root/"cwd"),"pattern":"fixture","searchType":"files"},rd)
                        sid=search["structuredContent"]["sessionId"]
                        ok("get_more_search_results",{"sessionId":sid,"offset":0,"length":10},auth(oauth_family_id=ident()),False)
                        ok("stop_search",{"sessionId":sid},rd)
                        command="Start-Sleep -Seconds 20" if os.name=="nt" else "sleep 20"
                        started=ok("start_process",{"command":command,"timeout_ms":100},full)
                        pid=started["structuredContent"]["pid"]
                        other_terminal=auth("A",14,oauth_family_id=ident())
                        ok("read_process_output",{"pid":pid},other_terminal,False)
                        ok("force_terminate",{"pid":pid},other_terminal,False)
                        ok("kill_process",{"pid":pid},full,False)
                        ok("list_processes",{},full,False)
                        ok("force_terminate",{"pid":pid},full)
                        # Owner and issuer must match the enrolled standing cap.
                        offer(dict(proof.consent,physical_owner_account_id=ident()),False)
                        offer(dict(proof.consent,relay_origin="https://wrong.example"),False)
                        offer(dict(proof.consent,permission_mask=31),False)
                        other_projection=dict(proof.consent,workspace_id=ident(),device_epoch=ident(),consent_id=ident())
                        offer(other_projection)
                        other_auth=auth(workspace_id=other_projection["workspace_id"],device_epoch=other_projection["device_epoch"],consent_id=other_projection["consent_id"])
                        assert "WORKSPACE SENTINEL" in str(ok("read_file",{"path":str(proof.root/"cwd"/"fixture.txt")},other_auth))
                        # Withdrawing one actor leaves the projection and other actor intact.
                        withdraw("actor",actor_key=actor_key(rd))
                        ok("read_file",{"path":str(proof.root/"cwd"/"fixture.txt")},rd,False)
                        renewed=auth(grant_epoch=ident())
                        assert "WORKSPACE SENTINEL" in str(ok("read_file",{"path":str(proof.root/"cwd"/"fixture.txt")},renewed))
                        withdraw("projection",consent=proof.consent)
                        offer(proof.consent,False) # exact retired proposal replay denied
                        ok("read_file",{"path":str(proof.root/"cwd"/"fixture.txt")},renewed,False)
                        assert "WORKSPACE SENTINEL" in str(ok("read_file",{"path":str(proof.root/"cwd"/"fixture.txt")},other_auth))
                        assert "WORKSPACE SENTINEL" in str(ok("read_file",{"path":str(proof.root/"cwd"/"fixture.txt")}))
                        proof.result.append("shared native files, actor/family search/process handles, permission/cap/replay and scoped withdrawal preserving personal + independent projection")
                    self.frame(8,struct.pack("!H",1000))
                except Exception as e:
                    proof.errors.append(f"{proof.scenario}: "+(str(e) or type(e).__name__))
        self.server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
        self.server.socket=ctx.wrap_socket(self.server.socket,server_side=True)
        self.origin=f"https://127.0.0.1:{self.server.server_address[1]}"
        self.consent={"workspace_id":self.workspace,"physical_owner_account_id":self.owner,"device_epoch":self.device_epoch,
            "relay_origin":self.origin,"consent_id":self.consent_id,"consent_epoch":1,"permission_mask":15,"expires_at":int(time.time())+900}
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def stop(self):
        self.server.shutdown();self.server.server_close();self.thread.join(5)

def main():
    p=argparse.ArgumentParser();p.add_argument("agent",type=pathlib.Path);p.add_argument("--tls-dir",type=pathlib.Path)
    p.add_argument("--generate-tls",action="store_true")
    a=p.parse_args()
    if a.generate_tls:
        assert a.tls_dir is not None
        make_tls(a.tls_dir)
        return
    if os.name!="nt":assert os.geteuid()!=0,"ordinary Linux account required"
    binary=a.agent.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aic-workspace-native-") as temp:
        root=pathlib.Path(temp).resolve()
        cwd=root/"cwd";cwd.mkdir();(cwd/"fixture.txt").write_text("WORKSPACE SENTINEL\n",encoding="utf-8")
        if a.tls_dir:
            ca_cert=a.tls_dir/"workspace-native-ca.pem"
            cert=a.tls_dir/"workspace-native-leaf.pem";key=a.tls_dir/"workspace-native-leaf.key"
        else: ca_cert,cert,key=make_tls(root/"tls")
        proof=Proof(root,ca_cert,cert,key)
        try:
            prefix=root/"install"
            env=dict(os.environ,AIC_TLS_CA=str(ca_cert.resolve()))
            digest=hashlib.sha256(binary.read_bytes()).hexdigest()
            proc=subprocess.run([str(binary),"install","--prefix",str(prefix),"--sha256",digest,"--relay",proof.origin,
                "--root",str(cwd),"--name","workspace-native-fixture","--access-mode","os-user","--confirm-os-user-access"],
                env=env,capture_output=True,text=True,timeout=60)
            assert proc.returncode==0,"installed synthetic native Agent failed"
            installed=prefix/("agent.exe" if os.name=="nt" else "agent")
            args=[str(installed),"remote"]
            pair=subprocess.run(args+["--pair-os-user","--prefix",str(prefix)],env=env,capture_output=True,text=True,timeout=30)
            assert pair.returncode==0,"synthetic pairing failed"
            pair_path=prefix/"os-user-pair.json";pair_raw=pair_path.read_bytes()
            policy_path=prefix/"owner-sharing-policy.json"
            enable_args=args+["--enable-owner-sharing","--confirm-owner-managed-sharing","--prefix",str(prefix)]
            disable_args=args+["--disable-owner-sharing","--prefix",str(prefix)]
            def enable():
                enrolled=subprocess.run(enable_args,env=env,capture_output=True,text=True,timeout=30)
                assert enrolled.returncode==0 and policy_path.is_file(),"real local standing enrollment failed"
                record=json.loads(policy_path.read_bytes());proof.policy=record["policy"]
                assert record["version"]==2 and record["bound_owner"]==proof.owner and proof.policy["physical_owner_account_id"]==proof.owner
                assert proof.policy["relay_origin"]==proof.origin and proof.policy["permission_mask"]==15
                assert proof.policy["expires_at"] is None and proof.policy["max_lease_seconds"]==90*24*60*60
                assert pair_path.read_bytes()==pair_raw
                return record
            def disable():
                disabled=subprocess.run(disable_args,env=env,capture_output=True,text=True,timeout=30)
                assert disabled.returncode==0,"real local standing revoke failed"
                assert not policy_path.exists() or json.loads(policy_path.read_bytes())["policy"] is None
                assert pair_path.read_bytes()==pair_raw
            def synthetic_record(record):
                # Negative runtime cases deliberately replace only the isolated
                # disposable test record, never any real device receipt.
                policy_path.write_text(json.dumps(record),encoding="utf-8");protect(policy_path)
            record=None
            for scenario in ("old","none","shared","wrong-withdraw-mask","old-with-policy","denied","revoked","expired","active-revoked"):
                proof.scenario=scenario
                if scenario=="old":
                    unavailable=subprocess.run(enable_args,env=env,capture_output=True,text=True,timeout=30)
                    assert unavailable.returncode!=0 and not policy_path.exists() and proof.owner_queries==1
                elif scenario=="shared":
                    refused=subprocess.run(args+["--enable-owner-sharing","--prefix",str(prefix)],env=env,capture_output=True,text=True,timeout=30)
                    assert refused.returncode!=0 and not policy_path.exists() and proof.owner_queries==1
                    record=enable()
                elif scenario=="revoked":disable()
                elif scenario=="expired":
                    assert record is not None
                    synthetic_record(dict(record,policy=dict(record["policy"],expires_at=int(time.time())-1)))
                elif scenario=="active-revoked":
                    # Explicit local re-enrollment after revoke/expiry obtains a
                    # new policy ID; synthetic owner issues a new projection.
                    prior=record["policy"]["policy_id"]
                    record=enable()
                    assert record["policy"]["policy_id"]!=prior
                    proof.consent_id=ident()
                    proof.consent=dict(proof.consent,consent_id=proof.consent_id)
                    proof.revoke_live=lambda:synthetic_record(dict(record,policy=None))
                result=subprocess.run(args+["--run-os-user","--prefix",str(prefix)],env=env,capture_output=True,text=True,timeout=45)
                assert not proof.errors,proof.errors
                assert (result.returncode==0)==(scenario in ("old","old-with-policy","shared")),(scenario,result.returncode,result.stderr[:200])
                assert pair_path.read_bytes()==pair_raw
                check(bool(proof.result),proof.result.pop(0))
            check(proof.owner_queries==3,"only explicit local enrollment requested; unsupported old Cloud preserved pairing")
            check(proof.pair_count==1 and proof.socket_count==9,"native exact pairing preserved across all enterprise/legacy sessions")
        finally:proof.stop()
    print("PASS ordinary native workspace runtime proof complete",flush=True)

if __name__=="__main__":main()
