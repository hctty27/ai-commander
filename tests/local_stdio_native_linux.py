#!/usr/bin/env python3
"""Actual production local Agent stdio, entirely isolated and synthetic.
Linux ordinary and explicitly confirmed UID0 only in a disposable container.
No cloud relay, login, credential or network connection is provided.
"""
import json,os,pathlib,pwd,re,select,signal,socket,stat,subprocess,tempfile,time,sys,shutil
BASE=pathlib.Path(__file__).resolve().parents[1]
BIN=BASE/"target/debug/agent"
def check(label,ok):
    assert ok,label
    print("PASS",label,flush=True)
def req(id,method,params=None):
    v={"jsonrpc":"2.0","method":method}
    if id is not None:v["id"]=id
    if params is not None:v["params"]=params
    return v
def call(id,name,args):
    return req(id,"tools/call",{"name":name,"arguments":args})
def init(id=1):
    return req(id,"initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"native-local-fixture","version":"1"}})
def payload(*messages):
    return ("\n".join(json.dumps(m,separators=(",",":")) for m in messages)+"\n").encode()
def process_alive(pid):
    try:
        data=(pathlib.Path("/proc")/str(pid)/"stat").read_text()
        return data.rsplit(") ",1)[1].split()[0] not in ("Z","X")
    except (OSError,IndexError):return False
def descendants(pid):
    result={pid}
    try:
        path=pathlib.Path("/proc")/str(pid)/"task"/str(pid)/"children"
        for child in path.read_text().split():result.update(descendants(int(child)))
    except OSError:pass
    return result
def resource_fixture(client,base,control):
    # This is the real independent native stdio entrypoint under the same OS user.
    f=base/"resource-large.txt"
    with f.open("wb") as dst:
        dst.write(b"start-"+b"a"*1024)
        dst.seek(270*1024*1024)
        dst.write(("BEGIN-"+("汉😀"*80)+"-END").encode())
    t0=time.monotonic()
    a=client.tool("read_file",{"path":str(f),"streaming":True,"byteOffset":270*1024*1024,"byteLength":32})
    elapsed=(time.monotonic()-t0)*1000
    assert a["structuredContent"]["byteOffset"]==270*1024*1024 and a["content"][1]["text"].startswith("BEGIN-")
    c=a["structuredContent"]["nextCursor"]
    args={"path":str(f),"streaming":True,"cursor":c,"byteLength":32}
    b=client.tool("read_file",args)
    assert client.tool("read_file",args)==b,"same continuation must retry exactly"
    text=a["content"][1]["text"]+b["content"][1]["text"]
    while (c:=b["structuredContent"]["nextCursor"]) is not None:
        b=client.tool("read_file",{"path":str(f),"streaming":True,"cursor":c,"byteLength":32})
        text+=b["content"][1]["text"]
    assert text=="BEGIN-"+("汉😀"*80)+"-END"
    client.tool("read_file",{"path":str(control),"streaming":True},False)
    client.tool("read_file",{"path":str(f),"streaming":True,"cursor":"2907bd13-9f03-40c5-8798-569629e3de27"},False)
    check("native 270MiB byte seek, exact Unicode page/retry and protected cursor refusal",True)
    print("RESOURCE FAR_BYTE_PAGE_MS",round(elapsed,3),flush=True)
    directory=base/"resource-dir";directory.mkdir()
    paths=[]
    for i in range(1101):
        p=directory/f"entry-{i:04}.txt";p.write_text("ordinary fixture");paths.append(str(p))
    seen=[]
    args={"path":str(directory),"streaming":True,"length":128}
    for _ in range(50):
        page=client.tool("list_directory",args)
        m=page["structuredContent"]
        seen.extend(page["content"][1]["text"].splitlines())
        if m["isComplete"]:break
        args["cursor"]=m["nextCursor"]
    else:raise AssertionError("directory continuation did not finish")
    assert len(seen)==1101 and len(set(seen))==1101 and m["nextOffset"]==1101
    wide=[]
    args_wide={"path":str(directory),"streaming":True,"length":512}
    for _ in range(50):
        page=client.tool("list_directory",args_wide)
        wm=page["structuredContent"]
        values=page["content"][1]["text"].splitlines()
        assert wm["firstOffset"]==len(wide) and wm["returnedCount"]==len(values)<=512
        wide.extend(values)
        assert wm["nextOffset"]==len(wide) and not wm["skippedUnverifiable"]
        if wm["isComplete"]:break
        args_wide["cursor"]=wm["nextCursor"]
    else:raise AssertionError("wide directory continuation did not finish")
    assert sorted(wide)==sorted(seen) and wm["nextOffset"]==1101
    check("native directory continuation beyond legacy 1000 entries",True)
    args={"paths":paths[:80],"offset":0,"length":25}
    for _ in range(4):
        page=client.tool("read_multiple_files",args)
        m=page["structuredContent"];assert m["offset"]==args["offset"]
        args["offset"]=m["nextOffset"]
        if m["isComplete"]:break
    assert args["offset"]==80
    check("native batch continuation beyond legacy 32 paths",True)
    # A file larger than the old per-file search cap contains one late match.
    s=base/"resource-search";s.mkdir()
    with (s/"big.txt").open("wb") as dst:
        for _ in range(20000):dst.write(b"ordinary synthetic content only "+b"a"*48+b"\n")
        dst.write(b"unique_resource_search_tail_abc\n")
    first=client.tool("start_search",{"path":str(s),"pattern":"unique_resource_search_tail_abc","searchType":"content","streaming":True})
    sid=first["structuredContent"]["sessionId"];offset=0;found=False;deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        page=client.tool("get_more_search_results",{"sessionId":sid,"offset":offset,"ackOffset":offset,"length":100})
        m=page["structuredContent"];found|="unique_resource_search_tail_abc" in page["content"][0]["text"]
        offset=m["nextOffset"]
        if m["isComplete"] and not m["hasMoreResults"]:break
        time.sleep(0.03)
    assert found and m["outcome"]=="completed" and m["totalMatches"]==1
    client.tool("stop_search",{"sessionId":sid})
    check("native held streaming content search beyond legacy file cap",True)

class Client:
    def __init__(self,argv,env):
        self.p=subprocess.Popen(argv,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        self.buffer=b"";self.i=1
        self.send(init())
        response=self.read()
        assert response["id"]==1 and response["result"]["protocolVersion"]=="2025-11-25"
        self.send(req(None,"notifications/initialized"))
    def send(self,*messages):
        self.p.stdin.write(payload(*messages));self.p.stdin.flush()
    def read(self,seconds=15):
        end=time.monotonic()+seconds
        while b"\n" not in self.buffer:
            wait=end-time.monotonic()
            assert wait>0,"local stdio response deadline"
            ready,_,_=select.select([self.p.stdout],[],[],wait)
            assert ready,"local stdio response deadline"
            chunk=os.read(self.p.stdout.fileno(),65536)
            assert chunk and len(self.buffer)+len(chunk)<=3*1024*1024,"local stdio ended or oversized"
            self.buffer+=chunk
        line,self.buffer=self.buffer.split(b"\n",1)
        return json.loads(line)
    def rpc(self,method,params=None):
        self.i+=1;self.send(req(self.i,method,params));response=self.read()
        assert response["id"]==self.i,response
        return response
    def tool(self,name,args,success=True):
        r=self.rpc("tools/call",{"name":name,"arguments":args})
        assert "result" in r,(name,"invalid local tool response")
        v=r["result"]
        assert (not v.get("isError"))==success,(name,"unexpected native status")
        return v
    def stop(self,how):
        if how=="eof":self.p.stdin.close()
        else:self.p.send_signal(signal.SIGTERM)
        assert self.p.wait(timeout=20)==0,"local Agent cleanup exit failed"
        if how!="eof":self.p.stdin.close()
        assert not self.buffer and not self.p.stdout.read(),"unsolicited non-JSON stdout after cleanup"
    def abort(self):
        if self.p.poll() is None:
            try:self.p.stdin.close()
            except OSError:pass
            try:self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:self.p.terminate();self.p.wait(timeout=10)
def text(result):return "\n".join(x.get("text","") for x in result.get("content",[]))

assert os.name=="posix" and sys.platform.startswith("linux")
assert pathlib.Path("/.dockerenv").is_file()
assert {name for _,name in socket.if_nameindex()}=={"lo"}
marker=pathlib.Path("/run/aic-disposable-root-proof")
m=marker.lstat()
assert stat.S_ISREG(m.st_mode) and m.st_uid==m.st_gid==0 and not m.st_mode&0o022
nonce=marker.read_text().strip();assert re.fullmatch("[a-f0-9]{32}",nonce)
uid,gid=os.geteuid(),os.getegid()
assert uid==os.getuid() and gid==os.getgid() and (uid==0)==(gid==0)
root=uid==0
mode="--confirm-local-linux-root-access" if root else "--confirm-local-os-user-access"
opposite="--confirm-local-os-user-access" if root else "--confirm-local-linux-root-access"
home=pathlib.Path(pwd.getpwuid(uid).pw_dir).resolve()
prefix=home/".local/share/ai-commander"
assert not prefix.exists() and not prefix.is_symlink(),"fresh isolated account required"
native=BIN.resolve(strict=True)
env={**os.environ,"HTTP_PROXY":"http://127.0.0.1:1","HTTPS_PROXY":"http://127.0.0.1:1"}
for key in tuple(env):
    if key.startswith("AIC_"):env.pop(key)
home_sentinel=home/(".aic-local-proof-"+nonce)
control_file=prefix/"os-user-pair.json"
try:
    prefix.mkdir(mode=0o700,parents=True)
    control_file.write_text("SYNTHETIC PRIVATE CONTROL");control_file.chmod(0o600)
    home_sentinel.write_text("SYNTHETIC REAL HOME")
    with tempfile.TemporaryDirectory(prefix="aic-native-local-") as td:
        base=pathlib.Path(td);cwd=base/"working";cwd.mkdir()
        sibling=base/"outside-cwd";sibling.mkdir()
        ordinary=sibling/"sentinel.txt";ordinary.write_text("SYNTHETIC NATIVE STDIO")
        denied=sibling/"mode-zero.txt";denied.write_text("MODE ZERO");denied.chmod(0)
        (cwd/"protected-alias").symlink_to(control_file)
        argv=[str(native),"mcp",mode,"--cwd",str(cwd)]
        for bad in ([str(native),"mcp"],[str(native),"mcp",opposite,"--cwd",str(cwd)],argv+["--relay","https://example.invalid"]):
            p=subprocess.run(bad,env=env,input=b"",capture_output=True,timeout=10)
            check("missing or mismatched explicit local scope refuses without stdout",p.returncode!=0 and not p.stdout)
        client=Client(argv,env)
        try:
            tools=client.rpc("tools/list")["result"]["tools"]
            names={x["name"] for x in tools}
            expected={"read_file","read_multiple_files","get_file_info","list_directory","write_file","write_pdf","edit_block","create_directory","move_file","start_process","read_process_output","interact_with_process","list_sessions","list_processes","force_terminate","kill_process","start_search","get_more_search_results","list_searches","stop_search","get_config","set_config_value","get_recent_tool_calls","get_usage_stats"}
            check("actual 24 native tools, no cloud routing or unsupported local tools",names==expected and len(tools)==24 and all("deviceId" not in t["inputSchema"]["properties"] for t in tools))
            resource_fixture(client,base,control_file)
            check("actual full native account reads outside initial cwd","SYNTHETIC NATIVE STDIO" in text(client.tool("read_file",{"path":str(ordinary)})))
            check("actual relative parent resolution","SYNTHETIC NATIVE STDIO" in text(client.tool("read_file",{"path":"../outside-cwd/sentinel.txt"})))
            check("actual account home expansion","SYNTHETIC REAL HOME" in text(client.tool("read_file",{"path":"~/"+home_sentinel.name})))
            check("actual OS permission, no pretend elevation",("MODE ZERO" in text(client.tool("read_file",{"path":str(denied)},root)))==root)
            for path in (native,control_file,cwd/"protected-alias"):
                value=client.tool("read_file",{"path":str(path)},False)
                assert "SYNTHETIC PRIVATE CONTROL" not in text(value)
            blocked=client.tool("start_process",{"command":f'"{native}" update --help',"timeout_ms":1000},False)
            assert "cannot manage its own installation from MCP" in text(blocked)
            check("actual executable and known private control path/alias refused",True)
            client.tool("read_file",{"path":"https://example.invalid","isUrl":True},False)
            bad=client.rpc("tools/call",{"name":"read_file","arguments":{"path":str(ordinary),"deviceId":"fake"}})
            check("no URL fetch or cloud device routing",bad["error"]["code"]==-32602)
            target=sibling/"change.txt"
            client.tool("write_file",{"path":str(target),"content":"first","mode":"rewrite"})
            client.tool("edit_block",{"file_path":str(target),"old_string":"first","new_string":"second"})
            moved=cwd/"moved.txt";client.tool("move_file",{"source":str(target),"destination":str(moved)})
            check("actual native write, edit and cross-directory move",moved.read_text()=="second" and not target.exists())
            client.tool("create_directory",{"path":str(sibling/"newdir")})
            check("actual native directory creation",(sibling/"newdir").is_dir())
            client.tool("get_file_info",{"path":str(moved)})
            client.tool("read_multiple_files",{"paths":[str(ordinary),str(moved)]})
            client.tool("list_directory",{"path":str(sibling)})
            # Search uses the real held native context and its own session.
            search=client.tool("start_search",{"path":str(sibling),"pattern":"sentinel.txt","searchType":"files","timeout_ms":1000})
            session=search.get("structuredContent",{}).get("sessionId")
            if not session:
                match=re.search(r"search_[A-Za-z0-9_-]+",text(search))
                assert match,"missing native search session ID"
                session=match.group(0)
            result=client.tool("get_more_search_results",{"sessionId":session})
            check("actual native local search result","sentinel.txt" in json.dumps(result) or "sentinel.txt" in json.dumps(search))
            client.tool("list_searches",{})
            client.tool("stop_search",{"sessionId":session})
            client.tool("start_process",{"command":"sudo true > blocked.txt","timeout_ms":1000},False)
            check("same native blocked-command policy, no elevation",not (cwd/"blocked.txt").exists())
            proc=client.tool("start_process",{"command":"id -u; id -g","timeout_ms":1000})
            pid=proc["structuredContent"]["pid"]
            output=text(proc)+text(client.tool("read_process_output",{"pid":pid,"timeout_ms":1000}))
            check("actual local shell current UID/GID",f"{uid}\n{gid}" in output)
            sleeper=client.tool("start_process",{"command":"sleep 120","timeout_ms":1000})
            child=sleeper["structuredContent"]["pid"];assert isinstance(child,int) and process_alive(child)
            children=descendants(child)
            # Native read wait creates a deterministic queue window; the
            # following write is queued and cancelled before native dispatch.
            client.send(call(1000,"read_process_output",{"pid":child,"timeout_ms":3000}),
                        call(1001,"write_file",{"path":str(cwd/"cancelled.txt"),"content":"must-not-run"}),
                        req(None,"notifications/cancelled",{"requestId":1001}))
            read=client.read();assert read["id"]==1000
            client.send(req(1002,"ping"));after=client.read()
            check("queued local MCP cancellation never invokes write",after["id"]==1002 and not (cwd/"cancelled.txt").exists())
            client.send(call(1001,"write_file",{"path":str(cwd/"cancelled.txt"),"content":"must-not-run"}))
            duplicate=client.read()
            check("duplicate cancelled request ID does not replay",duplicate["error"]["code"]==-32600 and not (cwd/"cancelled.txt").exists())
            client.stop("eof")
            check("EOF actual owned process tree cleaned",all(not process_alive(p) for p in children))
        finally:client.abort()
        second=Client(argv,env)
        try:
            child=second.tool("start_process",{"command":"sleep 120","timeout_ms":1000})["structuredContent"]["pid"]
            assert process_alive(child);children=descendants(child)
            second.stop("signal")
            check("SIGTERM while idle stdin open cleans actual owned process tree",all(not process_alive(p) for p in children))
        finally:second.abort()
finally:
    if home_sentinel.exists():home_sentinel.unlink()
    if prefix.exists():shutil.rmtree(prefix)
