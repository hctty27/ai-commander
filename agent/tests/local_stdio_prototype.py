#!/usr/bin/env python3
"""Actual local stdio fixture: native file engine, no cloud or server."""
import json,os,pathlib,subprocess,sys,tempfile
BASE=pathlib.Path(__file__).resolve().parents[1]
BIN=BASE/"target/debug/examples"/("local_stdio_prototype.exe" if os.name=="nt" else "local_stdio_prototype")
def check(label,cond):
    assert cond,label
    print("PASS",label,flush=True)
def req(id,method,params=None):
    v={"jsonrpc":"2.0","method":method}
    if id is not None:v["id"]=id
    if params is not None:v["params"]=params
    return v
def call(id,name,args):
    return req(id,"tools/call",{"name":name,"arguments":args})
def init(id=1,version="2025-11-25"):
    return req(id,"initialize",{"protocolVersion":version,"capabilities":{},"clientInfo":{"name":"local-fixture","version":"1"}})
def payload(messages):
    return ("\n".join(json.dumps(m,separators=(",",":")) for m in messages)+"\n").encode()
with tempfile.TemporaryDirectory(prefix="aic-stdio-prototype-") as td:
    root=pathlib.Path(td)/"selected";root.mkdir()
    sentinel=root/"sentinel.txt";sentinel.write_text("SYNTHETIC LOCAL STDIO",encoding="utf-8")
    outside=pathlib.Path(td)/"outside.txt";outside.write_text("OUTSIDE SCOPE",encoding="utf-8")
    commands=[str(BIN),"--fixture-root",str(root),"--confirm-fixture-scope"]
    # Deliberately impossible cloud endpoints; no remote URL or login
    # environment is supplied to the fixture and no server is running.
    env={**os.environ,"AIC_TEST_LOCAL_STDIO_PROTOTYPE":"1",
         "HTTP_PROXY":"http://127.0.0.1:1","HTTPS_PROXY":"http://127.0.0.1:1"}
    p=subprocess.run(commands[:-1],env=env,input=b"",capture_output=True,timeout=10)
    check("missing local consent refuses before stdout",p.returncode!=0 and not p.stdout)
    messages=[
        call(0,"read_file",{"path":str(sentinel)}),
        init(1),
        req(2,"tools/list"),
        req(None,"notifications/initialized"),
        req("list","tools/list"),
        call(3,"read_file",{"path":str(sentinel)}),
        call(4,"read_file",{"path":str(outside)}),
        call(5,"read_file",{"path":str(sentinel),"deviceId":"untrusted"}),
        call(6,"read_file",{"path":"https://example.invalid/","isUrl":True}),
        call(7,"write_file",{"path":str(root/"fixture.txt"),"content":"LOCAL WRITE","mode":"rewrite"}),
        call(None,"write_file",{"path":str(root/"must-not-exist"),"content":"notification"}),
        call(8,"start_process",{"command":"printf should-not-run"}),
        call(9,"list_devices",{}),
        call(10,"read_file",{}),
        req(11,"ping"),
        init(12),
    ]
    p=subprocess.run(commands,env=env,input=payload(messages),capture_output=True,timeout=30)
    check("actual stdio subprocess exits on EOF with no protocol contamination",p.returncode==0 and len(p.stdout.splitlines())==14)
    values={v["id"]:v for v in map(json.loads,p.stdout.splitlines())}
    check("initialize negotiates exact protocol",values[1]["result"]["protocolVersion"]=="2025-11-25" and values[1]["result"]["capabilities"]=={"tools":{}})
    check("tool calls/list before initialized do not dispatch",values[0]["error"]["code"]==-32002 and values[2]["error"]["code"]==-32002)
    tools=values["list"]["result"]["tools"]
    check("actual local schema excludes deviceId and unsupported remote tools",len(tools)==8 and all("deviceId" not in t["inputSchema"]["properties"] for t in tools))
    check("native Executor reads real fixture bytes",not values[3]["result"].get("isError") and "SYNTHETIC LOCAL STDIO" in json.dumps(values[3]))
    check("scoped fixture refuses outside path",values[4]["result"].get("isError") is True and "OUTSIDE SCOPE" not in json.dumps(values[4]))
    check("remote device routing rejected",values[5]["error"]["code"]==-32602)
    check("network URL fetch refused before native execution",values[6]["result"].get("isError") is True)
    check("native Executor writes real file and notification has no side effect",(root/"fixture.txt").read_text()=="LOCAL WRITE" and not (root/"must-not-exist").exists() and not values[7]["result"].get("isError"))
    check("unavailable process/remote management and missing arguments refused",all(values[i]["error"]["code"]==-32602 for i in [8,9,10]))
    check("ping and duplicate initialization",values[11]["result"]=={} and values[12]["error"]["code"]==-32600)
    p=subprocess.run(commands,env=env,input=payload([init(1,"2024-11-05"),req(None,"notifications/initialized"),req(2,"tools/list")]),capture_output=True,timeout=10)
    values=[json.loads(v) for v in p.stdout.splitlines()]
    check("bounded older protocol negotiation fixture",p.returncode==0 and values[0]["result"]["protocolVersion"]=="2024-11-05" and len(values[1]["result"]["tools"])==8)
    p=subprocess.run(commands,env=env,input=b"x"*(2*1024*1024)+b"\n",capture_output=True,timeout=10)
    check("oversized frame closes with one bounded JSON-RPC error",p.returncode==0 and len(p.stdout.splitlines())==1 and json.loads(p.stdout)["error"]["code"]==-32600)
    p=subprocess.run(commands,env=env,input=b'{"jsonrpc":"2.0"',capture_output=True,timeout=10)
    check("truncated frame closes safely",p.returncode==0 and json.loads(p.stdout)["error"]["code"]==-32700)
