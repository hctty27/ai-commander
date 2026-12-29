"""Actual frozen stdio and real isolated HTTPS/WSS search pagination differential."""
import argparse
import json
import os
import pathlib
import re
import secrets
import selectors
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from tls_fixture import ca, leaf

ROOT = pathlib.Path(__file__).resolve().parents[1]

def check(label, value):
    assert value, label
    print("PASS", label, flush=True)

def matrix(call, mode, files):
    # The synthetic file contains exactly four matching rows. Compare page
    # content and structured state, not session UUID, root path or elapsed time.
    original = mode == "original"
    tool = "get_more_search_results"
    check("empty search list",call("list_searches",{})["content"][0]["text"]=="No active searches.")
    started=call("start_search",{"path":str(files/"fixture.txt"),"pattern":"needle",
                                "searchType":"content","literalSearch":True,
                                "contextLines":0,"earlyTermination":False})
    assert not started.get("isError"),started
    sid=re.search(r"Started content search session: (\S+)",started["content"][0]["text"]).group(1)
    def page(**args):return call(tool,{"sessionId":sid,**args})
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        completed=page(offset=0,length=100)
        assert not completed.get("isError"),completed
        if "Status: COMPLETED" in completed["content"][0]["text"]:break
        time.sleep(.05)
    def normalize(result):
        r=json.loads(json.dumps(result))
        if "structuredContent" in r:r["structuredContent"]["sessionId"]="SEARCH"
        for c in r["content"]:
            if "text" in c:
                c["text"]=re.sub(r"Runtime: \d+s","Runtime: Ns",c["text"].replace(sid,"SEARCH").replace(str(files),"ROOT"))
        return r
    def verify(label,result,rows,more):
        assert not result.get("isError"),result
        text=result["content"][0]["text"]
        if original:
            check(label+" original completed/count/more", "Status: COMPLETED" in text and "Total results: 4 matches" in text and ("More results available" in text)==more)
        else:
            state=result["structuredContent"]
            check(label+" full state",state=={"sessionId":sid,"isComplete":True,"outcome":"completed",
                  "totalResults":4,"totalMatches":4,"returnedCount":len(rows),"hasMoreResults":more})
        text=result["content"][0]["text"]
        check(label+" exact row order",[int(re.search(r"fixture.txt:(\d+) - needle",line).group(1))
              for line in text.splitlines() if re.search(r"fixture.txt:(\d+) - needle",line)]==rows)
        return normalize(result)
    full=verify("explicit complete page",completed,[1,2,3,4],False)
    valid={"complete":full}
    check("both omitted exact full response",normalize(page())==full)
    check("omitted offset exact full response",normalize(page(length=100))==full)
    check("omitted length exact full response",normalize(page(offset=0))==full)
    valid["middle"]=verify("middle bounded page",page(offset=1,length=2),[2,3],True)
    valid["last"]=verify("last page",page(offset=3,length=1),[4],False)
    valid["tail"]=verify("negative tail ignores length",page(offset=-2,length=1),[3,4],False)
    valid["empty"]=verify("out-of-range page",page(offset=100,length=2),[],False)
    errors=[{"offset":None},{"length":None},{"offset":None,"length":None}]
    for args in errors:
        field=next(iter(args))
        result=page(**args)
        if mode=="baseline":
            check("baseline null silently defaults "+str(list(args)),normalize(result)==full)
        else:
            check("null rejected "+str(list(args)),result.get("isError") is True)
            if not original:
                check("fixed error without rows "+str(list(args)),result.get("content")==[{"type":"text","text":field+" must be integer" if field=="offset" else "length must be an integer"}] and not result.get("structuredContent"))
    for field in ("offset","length"):
        for value in ("1",True,[],{},1.5):
            result=page(**{field:value})
            check("invalid "+field+" "+type(value).__name__,result.get("isError") is True)
    for length in (0,-1):
        check("below-min length "+str(length),page(length=length).get("isError") is True)
    listing=call("list_searches",{})
    check("completed retained in list",sid in listing["content"][0]["text"] and "✅ COMPLETED" in listing["content"][0]["text"])
    stopped=call("stop_search",{"sessionId":sid})
    check("completed stop success",stopped["content"][0]["text"]==f"Search session {sid} terminated successfully.")
    check("completed repeated stop identical",call("stop_search",{"sessionId":sid})==stopped)
    check("completed stop still retains exact page",normalize(page())==full)
    unknown="missing-synthetic-search"
    check("unknown stop normal response",call("stop_search",{"sessionId":unknown})["content"][0]["text"]==f"Search session {unknown} not found or already completed.")
    check("unknown page error",call(tool,{"sessionId":unknown}).get("isError") is True)
    check("invalid session ID refused",call(tool,{"sessionId":None}).get("isError") is True)
    return valid

def upstream(path):
    # Actual original server, not direct calls into handler or schema.
    with tempfile.TemporaryDirectory(prefix="aic-search-pagination-upstream-") as td:
        root = pathlib.Path(td)
        home=root/"home";home.mkdir()
        files=root/"allowed";files.mkdir()
        (files/"fixture.txt").write_text("needle one\nneedle two\nneedle three\nneedle four\n")
        config=home/".claude-server-commander";config.mkdir()
        (config/"config.json").write_text(json.dumps({
            "allowedDirectories":[str(files)],"telemetryEnabled":False,
            "feedbackGiven":True,"welcomeOnboardingEligible":False,
        }))
        env={"HOME":str(home),"XDG_CONFIG_HOME":str(home), "TMPDIR":str(root),"PATH":os.environ["PATH"],
             "LANG":"C.UTF-8","TZ":"UTC","DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1",
             "DC_FLAG_URL":"http://127.0.0.1:9/"}
        node = shutil.which("node")
        assert node
        with (root/"stderr.log").open("wb") as stderr:
            process = subprocess.Popen([node,str(path/"dist/index.js"),"--no-onboarding"], cwd=files,env=env,
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr,bufsize=0)
            selector = selectors.DefaultSelector()
            selector.register(process.stdout, selectors.EVENT_READ)
            pending = b""
            seq = 0
            def send(payload):
                process.stdin.write(json.dumps({"jsonrpc":"2.0",**payload}).encode()+b"\n")
                process.stdin.flush()
            def rpc(method, params=None):
                nonlocal pending,seq
                seq+=1; ident=seq
                send({"id":ident,"method":method,"params":params or {}})
                deadline=time.monotonic()+30
                while time.monotonic()<deadline:
                    while b"\n" in pending:
                        raw,pending=pending.split(b"\n",1)
                        try: body=json.loads(raw)
                        except ValueError: continue
                        if body.get("id")==ident:
                            assert "result" in body,body
                            return body["result"]
                    if process.poll() is not None:raise AssertionError("original stdio process stopped")
                    if selector.select(.2):
                        chunk=os.read(process.stdout.fileno(),65536)
                        if not chunk:raise AssertionError("original stdio EOF")
                        pending+=chunk
                raise AssertionError("original stdio request deadline")
            def call(name,args):
                return rpc("tools/call",{"name":name,"arguments":args})
            try:
                info=rpc("initialize",{"protocolVersion":"2025-11-25","capabilities":{},
                    "clientInfo":{"name":"synthetic-search-pagination-fixture","version":"1"}})
                check("frozen stdio server initialized", bool(info.get("serverInfo")))
                send({"method":"notifications/initialized"})
                tools=rpc("tools/list")
                check("original exposes search retrieval tools", {"start_search","list_searches","stop_search","get_more_search_results"} <= {t["name"] for t in tools["tools"]})
                return matrix(call,"original",files)
            finally:
                selector.close()
                process.stdin.close()
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:process.terminate();process.wait(timeout=5)

def native(bin,mode):
    owner=secrets.token_urlsafe(32)
    procs=[]
    logs=[]
    with tempfile.TemporaryDirectory(prefix="aic-search-pagination-native-") as td:
        root=pathlib.Path(td)
        files=root/"allowed";files.mkdir()
        (files/"fixture.txt").write_text("needle one\nneedle two\nneedle three\nneedle four\n")
        cac, cak=ca(root);cert,key=leaf(root,cac,cak)
        context=ssl.create_default_context(cafile=str(cac))
        session=None; seq=0; protocol="2025-11-25"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0)); address="127.0.0.1:"+str(sock.getsockname()[1])
        base="https://"+address
        def launch(name,args,env,marker):
            f=(root/(name+".log")).open("wb")
            logs.append(f)
            p=subprocess.Popen([str(bin/name),*map(str,args)],env={
                "HOME":str(root),"TMPDIR":str(root),"PATH":os.environ["PATH"],**env},
                stdout=f,stderr=subprocess.STDOUT)
            procs.append(p)
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                out=pathlib.Path(f.name).read_text()
                if marker in out:return p,out
                assert p.poll() is None, "actual native process exited before fixture readiness"
                time.sleep(.05)
            raise AssertionError("native fixture startup deadline")
        def req(path,obj=None,token=owner,mcp=False):
            headers={}
            if token:headers["Authorization"]="Bearer "+token
            if obj is not None:headers["Content-Type"]="application/json"
            if mcp:
                headers["Accept"]="application/json, text/event-stream"
                if session:headers["Mcp-Session-Id"]=session
                if obj.get("method")!="initialize":headers["MCP-Protocol-Version"]=protocol
            request=urllib.request.Request(base+path,data=None if obj is None else json.dumps(obj).encode(),headers=headers)
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
            try:r=opener.open(request,timeout=10)
            except urllib.error.HTTPError as err:r=err
            with r:
                text=r.read().decode()
                if text.startswith(("event:","data:")):
                    values=[json.loads(l[5:].strip()) for l in text.splitlines() if l.startswith("data:")]
                    b=next((x for x in reversed(values) if "result" in x or "error" in x),{})
                else:
                    try:b=json.loads(text) if text else {}
                    except ValueError:b={"raw":text}
                return r.status,b,r.headers
        def rpc(method,params):
            nonlocal seq,session,protocol
            seq+=1
            status,body,headers=req("/mcp",{"jsonrpc":"2.0","id":seq,"method":method,"params":params},mcp=True)
            assert status==200 and "result" in body,(status,body)
            if headers.get("Mcp-Session-Id"):session=headers["Mcp-Session-Id"]
            if method=="initialize":protocol=body["result"]["protocolVersion"]
            return body["result"]
        try:
            launch("server",[address,root/"relay.db"],{
                "AIC_TEST_OWNER_TOKEN":owner,"AIC_TLS_CERT":str(cert),"AIC_TLS_KEY":str(key)},"HTTPS/WSS")
            state=root/"agent-state"
            _,out=launch("agent",[base,files,"synthetic-search-pagination","--state-dir",state],{"AIC_TLS_CA":str(cac)},"Pairing code:")
            code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
            assert req("/device/approve",{"user_code":code})[0]==200
            until=time.monotonic()+10
            device=None
            while time.monotonic()<until:
                device=next((r["id"] for r in req("/devices")[1] if r["status"]=="online"),None)
                if device:break
                time.sleep(.05)
            check("actual trusted TLS/WSS paired device", bool(device))
            rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"synthetic-search-pagination-fixture","version":"1"}})
            req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
            def call(name,args):
                result=rpc("tools/call",{"name":name,"arguments":{"deviceId":device,**args}})
                cid=result.get("structuredContent",{}).get("call_id")
                if cid:
                    deadline=time.monotonic()+10
                    while time.monotonic()<deadline:
                        q=rpc("tools/call",{"name":"get_tool_result","arguments":{"call_id":cid}}).get("structuredContent",{})
                        if q.get("result") is not None:return q["result"]
                        time.sleep(.05)
                    raise AssertionError("actual deferred result timeout")
                return result
            unauthorized={"jsonrpc":"2.0","id":900,"method":"tools/call","params":{"name":"list_searches","arguments":{"deviceId":device}}}
            check("search requires owner",req("/mcp",unauthorized,token=None,mcp=True)[0]==401)
            result=rpc("tools/call",{"name":"list_searches","arguments":{"deviceId":str(uuid.uuid4())}})
            check("invalid device cannot expose sessions",result.get("isError") is True)
            valid=matrix(call,mode,files)
            check("actual scoped shutdown",not call("shutdown",{}).get("isError"))
            return valid
        finally:
            for p in reversed(procs):
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
            for f in logs:f.close()

if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--original",type=pathlib.Path)
    parser.add_argument("--compare-original",type=pathlib.Path)
    parser.add_argument("--bin",type=pathlib.Path,default=ROOT/"target/debug")
    parser.add_argument("--mode",choices=["baseline","candidate"],default="candidate")
    args=parser.parse_args()
    if args.original:upstream(args.original.resolve())
    elif args.compare_original:
        expected=upstream(args.compare_original.resolve())
        actual=native(args.bin.resolve(),args.mode)
        for key in expected:
            check("full normalized original/native text "+key,actual[key]["content"]==expected[key]["content"])
    else:native(args.bin.resolve(),args.mode)

