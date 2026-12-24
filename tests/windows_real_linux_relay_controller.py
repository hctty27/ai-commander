"""Run the actual signed-kernel Linux relay, owner MCP and guest cleanup.
Windows host only; synthetic local credentials never written to CI artifacts.
"""
import hashlib, http.client, json, os, pathlib, re, secrets, socket, ssl, subprocess, sys, time, urllib.error, urllib.request
from tls_fixture import ca, leaf
from qemu_relay_guest import make_guest
from qemu_verified_windows_launch import qemu_env

lab=pathlib.Path(sys.argv[1])
fixture=pathlib.Path(sys.argv[2]).parent
bundle=pathlib.Path(os.environ["AIC_QEMU_RELAY_BUNDLE"]).resolve()
qemu_path=pathlib.Path(os.environ["AIC_QEMU_EXE"]).resolve()
assert qemu_path.is_file()
lab.mkdir(parents=True,exist_ok=True)
for line in (bundle/"SHA256SUMS").read_text().splitlines():
    digest,name=line.split(None,1)
    name=name.lstrip("*")
    assert re.fullmatch(r"[A-Za-z0-9_.-]+",name)
    assert hashlib.sha256((bundle/name).read_bytes()).hexdigest()==digest
def check(label,condition):
    assert condition,label
    print("PASS "+label,flush=True)
def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]
owner=secrets.token_urlsafe(32)
trusted,ca_key=ca(lab,"synthetic-qemu-ca")
cert,key=leaf(lab,trusted,ca_key,"synthetic-qemu-leaf",san="IP:127.0.0.1")
guest=lab/"guest-private-initramfs.gz"
make_guest(bundle,guest,cert,key,owner)
base="https://127.0.0.1:"+str(port())
addr=base.removeprefix("https://")
ctx=ssl.create_default_context(cafile=str(trusted))
seq=0; session=None; stats=dict(pair=0,read=0,escape=0,usage=0,shutdown=0,revoke=0,errors=0)
def status():
    (lab/"stats.json").write_text(json.dumps(stats))
def req(path,obj=None,token=owner,mcp=False,context=ctx):
    headers={}
    if token:headers["Authorization"]="Bearer "+token
    if mcp:
        headers["Accept"]="application/json, text/event-stream"
        if session:headers["Mcp-Session-Id"]=session
        if obj and obj.get("method")!="initialize":headers["MCP-Protocol-Version"]="2025-11-25"
    if obj is not None:headers["Content-Type"]="application/json"
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
    request=urllib.request.Request(base+path,data=None if obj is None else json.dumps(obj).encode(),headers=headers)
    try:r=opener.open(request,timeout=10)
    except urllib.error.HTTPError as e:r=e
    with r:
        raw=r.read().decode()
        if raw.startswith(("event:","data:")):
            rows=[json.loads(x[5:].strip()) for x in raw.splitlines() if x.startswith("data:")]
            value=next((x for x in reversed(rows) if "result" in x or "error" in x),{})
        else:
            try:value=json.loads(raw)
            except ValueError:value={"text":raw}
        return r.status,value,r.headers
def poll(fn,limit=40):
    end=time.monotonic()+limit
    while time.monotonic()<end:
        if qemu.poll() is not None:
            raise RuntimeError("actual Linux guest stopped before acceptance")
        if (lab/"stop").exists():
            raise RuntimeError("owner harness requested cleanup")
        value=fn()
        if value:return value
        time.sleep(.2)
    raise RuntimeError("actual Linux guest acceptance stage timed out")
def init():
    global session
    session=None
    rpc("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"native-real-relay-fixture","version":"1"}})
    req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
def rpc(method,params):
    global seq,session
    seq+=1
    st,b,h=req("/mcp",{"jsonrpc":"2.0","id":seq,"method":method,"params":params},mcp=True)
    if h.get("Mcp-Session-Id"):session=h["Mcp-Session-Id"]
    assert st==200 and "result" in b,"actual MCP RPC failed"
    return b["result"]
def call(name,args):
    result=rpc("tools/call",{"name":name,"arguments":args})
    cid=result.get("structuredContent",{}).get("call_id")
    return poll(lambda:rpc("tools/call",{"name":"get_tool_result","arguments":{"call_id":cid}}).get("structuredContent",{}).get("result")) if cid else result
def online():
    st,rows,_=req("/devices")
    assert st==200
    return next((x for x in rows if x["status"]=="online" and x["device_name"]=="synthetic-windows-foreground"),None)
def paircode():
    f=fixture/"installed.out"
    try:s=f.read_text(errors="replace")
    except FileNotFoundError:return None
    match=re.search(r"Pairing code: ([A-Z0-9]+)",s)
    return match.group(1) if match else None
def device_round(device):
    init()
    result=call("read_file",{"deviceId":device,"path":"fixture.txt"})
    check("actual relay MCP encrypted Windows read","SYNTHETIC WINDOWS FOREGROUND" in result["content"][0]["text"] and not result.get("isError"))
    stats["read"]+=1
    result=call("read_file",{"deviceId":device,"path":str(fixture/"outside.txt")})
    check("actual relay refuses Windows path escape",result.get("isError") is True and "OUTSIDE SENTINEL" not in str(result))
    stats["escape"]+=1
    result=call("write_file",{"deviceId":device,"path":"fixture.txt","content":"UNAUTHORIZED SYNTHETIC REPLACEMENT","mode":"rewrite"})
    check("actual relay refuses ordinary text rewrite on default read-only Windows device",result.get("isError") is True)
    result=call("read_file",{"deviceId":device,"path":"fixture.txt"})
    check("actual Windows text contents preserved after denied rewrite",not result.get("isError") and "SYNTHETIC WINDOWS FOREGROUND" in result["content"][0]["text"] and "UNAUTHORIZED SYNTHETIC REPLACEMENT" not in result["content"][0]["text"])
    result=call("get_recent_tool_calls",{"deviceId":device})
    check("actual relay gets Windows tool history",not result.get("isError") and "read_file" in str(result))
    stats["usage"]+=1
    status()
def shutdown(device):
    check("actual relay shutdown only selected device",not call("shutdown",{"deviceId":device}).get("isError"))
    stats["shutdown"]+=1
    poll(lambda:not online())
    status()
qemu=None
log=lab/"guest-serial.txt"
try:
    args=[str(qemu_path),"-machine","pc,accel=tcg","-cpu","max","-smp","2","-m","512",
          "-kernel",str(bundle/"vmlinuz"),"-initrd",str(guest),"-append","console=ttyS0 rdinit=/init panic=1 quiet",
          "-display","none","-monitor","none","-serial","stdio","-no-reboot",
          "-netdev","user,id=nic,restrict=on,hostfwd=tcp:127.0.0.1:"+addr.split(":")[-1]+"-10.0.2.15:18765",
          "-device","e1000,netdev=nic"]
    if os.environ.get("AIC_QEMU_FIRMWARE"):args+=["-L",os.environ["AIC_QEMU_FIRMWARE"]]
    with log.open("wb") as output:
        qemu=subprocess.Popen(args,stdout=output,stderr=subprocess.STDOUT,
                              env=qemu_env(),cwd=str(qemu_path.parent) if os.name=="nt" else None)
        (lab/"qemu-pid.txt").write_text(str(qemu.pid))
        def dashboard():
            try:return req("/")[0]==200
            except (OSError,urllib.error.URLError,http.client.HTTPException):return False
        poll(dashboard,120)
        serial=log.read_text(errors="replace")
        check("actual signed CentOS 7 guest relay started",
              "Actual Linux relay guest kernel: 3.10.0-1160.el7.x86_64" in serial and "AIC_GUEST_LOOPBACK_FORWARD_STARTED" in serial and "HTTPS/WSS" in serial)
        check("actual relay owner endpoint denies anonymous",req("/devices",token=None)[0]==401)
        try:req("/",context=ssl.create_default_context())
        except (ssl.SSLError,urllib.error.URLError):check("untrusted guest certificate refused",True)
        else:raise AssertionError("untrusted guest certificate accepted")
        # ready file contains only public CA path and local ephemeral address.
        (lab/"ready.json").write_text(json.dumps({"origin":base,"ca":str(trusted)}))
        if os.environ.get("AIC_QEMU_BOOT_ONLY")=="1":
            check("isolated real guest TLS smoke passed",True)
        else:
            code=poll(paircode,90)
            check("actual owner approved exact fresh Windows pairing code",req("/device/approve",{"user_code":code})[0]==200)
            stats["pair"]+=1
            device=poll(online)["id"]
            device_round(device)
            (fixture/"release.ready").write_text("actual MCP read and authorization verified")
            poll(lambda:(fixture/"release").exists(),90)
            shutdown(device)
            reconnect=poll(online,90)
            check("actual relay reconnect preserves exact device identity",reconnect["id"]==device)
            device_round(device)
            shutdown(device)
            poll(lambda:req("/devices")[1]==[],90)
            audit=req("/audit")[1]
            check("real relay durable self-revoke recorded",
                  sum(e.get("event")=="device_self_revoke" and e.get("device")==device and e.get("outcome")=="completed" for e in audit)==1)
            check("real relay single paired identity and exactly one self-revoke",
                  sum(e.get("event")=="pairing" and e.get("device")==device and e.get("outcome")=="completed" for e in audit)==1)
            stats["revoke"]=1
            status()
except Exception:
    stats["errors"]+=1;status()
    # No token, key, pairing code or private state in error output.
    print("FAIL actual Linux guest controller stage",flush=True)
    # Guest serial is produced only by the init and actual server. Print
    # bounded sanitized diagnostics, never files from private guest state.
    if log.exists():
        for line in log.read_text(errors="replace").splitlines()[-60:]:
            print("GUEST "+re.sub(r"[A-Za-z0-9_-]{40,}","[redacted]",line.replace(owner,"[redacted]"))[:400],flush=True)
    raise
finally:
    if qemu and qemu.poll() is None:
        qemu.terminate()
        try:qemu.wait(timeout=10)
        except subprocess.TimeoutExpired:qemu.kill();qemu.wait(timeout=10)
    guest.unlink(missing_ok=True)
    for p in (key,ca_key):p.unlink(missing_ok=True)
    if qemu:check("exact disposable QEMU child stopped",qemu.poll() is not None)
