#!/usr/bin/env python3
"""Actual Windows native local Agent stdio under disposable standard SID.
No cloud server, credential or remote configuration; test-only fixture.
"""
import ctypes, json, os, pathlib, queue, re, shutil, subprocess, sys, tempfile, threading, time
from ctypes import wintypes

def check(label, ok):
    assert ok, label
    print("PASS", label, flush=True)

def req(id, method, params=None):
    v={"jsonrpc":"2.0","method":method}
    if id is not None:v["id"]=id
    if params is not None:v["params"]=params
    return v

def call(id,name,args):
    return req(id,"tools/call",{"name":name,"arguments":args})

def payload(*messages):
    return ("\n".join(json.dumps(m,separators=(",",":")) for m in messages)+"\n").encode()

def result_text(result):
    return "\n".join(x.get("text","") for x in result.get("content",[]))

kernel32=ctypes.WinDLL("kernel32",use_last_error=True)
kernel32.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
kernel32.OpenProcess.restype=wintypes.HANDLE
kernel32.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
kernel32.WaitForSingleObject.restype=wintypes.DWORD
kernel32.CloseHandle.argtypes=[wintypes.HANDLE]
kernel32.CloseHandle.restype=wintypes.BOOL
kernel32.LocalFree.argtypes=[wintypes.HLOCAL]
kernel32.LocalFree.restype=wintypes.HLOCAL
advapi=ctypes.WinDLL("advapi32",use_last_error=True)
advapi.OpenProcessToken.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.POINTER(wintypes.HANDLE)]
advapi.OpenProcessToken.restype=wintypes.BOOL
advapi.GetTokenInformation.argtypes=[wintypes.HANDLE,wintypes.DWORD,wintypes.LPVOID,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]
advapi.GetTokenInformation.restype=wintypes.BOOL
advapi.ConvertSidToStringSidW.argtypes=[wintypes.LPVOID,ctypes.POINTER(wintypes.LPWSTR)]
advapi.ConvertSidToStringSidW.restype=wintypes.BOOL

class SidAndAttributes(ctypes.Structure):
    _fields_=[("sid",wintypes.LPVOID),("attributes",wintypes.DWORD)]

class HeldProcess:
    def __init__(self,pid):
        # Same held child handle used for its exact process token and cleanup.
        self.handle=kernel32.OpenProcess(0x00101000,False,pid) # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
        assert self.handle and kernel32.WaitForSingleObject(self.handle,0)==258,"owned process not live"
    def sid(self):
        token=wintypes.HANDLE()
        if not advapi.OpenProcessToken(self.handle,0x0008,ctypes.byref(token)): # TOKEN_QUERY
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            required=wintypes.DWORD()
            assert not advapi.GetTokenInformation(token,1,None,0,ctypes.byref(required)) # TokenUser
            assert ctypes.get_last_error()==122 and ctypes.sizeof(SidAndAttributes)<=required.value<=65536
            data=ctypes.create_string_buffer(required.value)
            if not advapi.GetTokenInformation(token,1,data,len(data),ctypes.byref(required)):
                raise ctypes.WinError(ctypes.get_last_error())
            user=ctypes.cast(data,ctypes.POINTER(SidAndAttributes)).contents
            value=wintypes.LPWSTR()
            if not advapi.ConvertSidToStringSidW(user.sid,ctypes.byref(value)):
                raise ctypes.WinError(ctypes.get_last_error())
            try:return value.value
            finally:assert not kernel32.LocalFree(ctypes.cast(value,wintypes.HLOCAL))
        finally:assert kernel32.CloseHandle(token)
    def stopped(self):
        return kernel32.WaitForSingleObject(self.handle,5000)==0
    def close(self):
        if self.handle:kernel32.CloseHandle(self.handle);self.handle=None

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
        self.err=tempfile.TemporaryFile()
        self.p=subprocess.Popen(argv,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.err,bufsize=0)
        self.q=queue.Queue(maxsize=16)
        self.i=1
        self.reader=threading.Thread(target=self.read_lines,daemon=True)
        self.reader.start()
        try:
            self.send(req(1,"initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"native-windows-local-fixture","version":"1"}}))
            response=self.read()
            assert response["id"]==1 and response["result"]["protocolVersion"]=="2025-11-25"
            self.send(req(None,"notifications/initialized"))
        except BaseException:
            self.abort()
            raise
    def read_lines(self):
        while True:
            line=self.p.stdout.readline(3*1024*1024+1)
            self.q.put(line)
            if not line or len(line)>3*1024*1024:return
    def send(self,*messages):
        self.p.stdin.write(payload(*messages));self.p.stdin.flush()
    def read(self,seconds=20):
        line=self.q.get(timeout=seconds)
        assert line and len(line)<=3*1024*1024 and line.endswith(b"\n"),"local stdio ended or oversized"
        return json.loads(line)
    def rpc(self,method,params=None):
        self.i+=1;self.send(req(self.i,method,params));response=self.read()
        assert response["id"]==self.i,"wrong MCP response ID"
        return response
    def tool(self,name,args,success=True):
        r=self.rpc("tools/call",{"name":name,"arguments":args})
        assert "result" in r,(name,"invalid local tool response")
        v=r["result"]
        assert (not v.get("isError"))==success,(name,"unexpected native status")
        return v
    def stop(self):
        self.p.stdin.close()
        assert self.p.wait(timeout=20)==0,"local Agent cleanup exit failed"
        self.reader.join(5)
        assert not self.reader.is_alive() and self.q.get(timeout=5)==b"" and self.q.empty(),"unsolicited non-JSON stdout after cleanup"
    def abort(self):
        if self.p.poll() is None:
            try:self.p.stdin.close()
            except OSError:pass
            try:self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                # Only this exact disposable process, never a user's agent.
                self.p.terminate();self.p.wait(timeout=10)
        self.err.close()
        self.p.stdout.close()

assert os.name=="nt" and len(sys.argv)==4
home=pathlib.Path(sys.argv[1]).resolve(strict=True)
sid=sys.argv[2]
assert re.fullmatch(r"S-1-5-21(?:-[0-9]+){4}",sid)
lab=pathlib.Path(__file__).resolve().parents[1]
denied=pathlib.Path(sys.argv[3]).absolute()
assert denied.parent==lab and denied.name=="denied.txt"
native=(lab/"target/debug/agent.exe").resolve(strict=True)
assert not any(k.startswith("AIC_") for k in os.environ)
assert pathlib.Path(os.environ["USERPROFILE"]).resolve()!=home
prefix=home/"AppData/Local/ai-commander"
assert not prefix.exists() and not prefix.is_symlink(),"fresh isolated profile required"
home_sentinel=home/".aic-native-local-proof-sentinel.txt"
assert not home_sentinel.exists()
control=prefix/"os-user-pair.json"
env=dict(os.environ)
try:
    denied.read_bytes()
except PermissionError:
    check("synthetic other-owner file really OS ACL-denied",True)
else:
    raise AssertionError("ACL-denied control unexpectedly readable")
try:
    prefix.mkdir(parents=True)
    control.write_text("SYNTHETIC PRIVATE CONTROL")
    home_sentinel.write_text("SYNTHETIC REAL HOME")
    with tempfile.TemporaryDirectory(prefix="aic-native-local-") as td:
        base=pathlib.Path(td)
        cwd=base/"working";cwd.mkdir()
        sibling=base/"outside-cwd";sibling.mkdir()
        ordinary=sibling/"sentinel.txt";ordinary.write_text("SYNTHETIC NATIVE STDIO")
        alias=cwd/"protected-alias"
        # Ordinary Windows junction creation (not administrator-dependent
        # symbolic link privilege). Remove link itself before fixture cleanup.
        p=subprocess.run([os.environ["ComSpec"],"/d","/c","mklink","/J",str(alias),str(prefix)],capture_output=True,timeout=10)
        check("ordinary Windows junction alias exists",p.returncode==0 and alias.is_dir())
        try:
            argv=[str(native),"mcp","--confirm-local-os-user-access","--cwd",str(cwd)]
            for bad in ([str(native),"mcp"],[str(native),"mcp","--confirm-local-linux-root-access","--cwd",str(cwd)],argv+["--relay","https://example.invalid"]):
                p=subprocess.run(bad,env=env,input=b"",capture_output=True,timeout=10)
                check("missing or mismatched explicit local scope refuses without stdout",p.returncode!=0 and not p.stdout)
            client=Client(argv,env)
            held=None
            try:
                tools=client.rpc("tools/list")["result"]["tools"]
                expected={"read_file","read_multiple_files","get_file_info","list_directory","write_file","write_pdf","edit_block","create_directory","move_file","start_process","read_process_output","interact_with_process","list_sessions","list_processes","force_terminate","kill_process","start_search","get_more_search_results","list_searches","stop_search","get_config","set_config_value","get_recent_tool_calls","get_usage_stats"}
                check("actual 24 native tools, no cloud routing or unsupported local tools",{t["name"] for t in tools}==expected and len(tools)==24 and all("deviceId" not in t["inputSchema"]["properties"] for t in tools))
                resource_fixture(client,base,control)
                check("actual full native ordinary account reads outside initial cwd","SYNTHETIC NATIVE STDIO" in result_text(client.tool("read_file",{"path":str(ordinary)})))
                check("actual relative parent resolution","SYNTHETIC NATIVE STDIO" in result_text(client.tool("read_file",{"path":"../outside-cwd/sentinel.txt"})))
                check("actual token profile home expansion ignores synthetic env","SYNTHETIC REAL HOME" in result_text(client.tool("read_file",{"path":"~/"+home_sentinel.name})))
                client.tool("read_file",{"path":str(denied)},False)
                check("native ACL denial no pretend elevation",True)
                for path in (native,control,alias/"os-user-pair.json"):
                    value=client.tool("read_file",{"path":str(path)},False)
                    assert "SYNTHETIC PRIVATE CONTROL" not in result_text(value)
                blocked=client.tool("start_process",{"command":f'& "{native}" update --help',"timeout_ms":1000},False)
                assert "cannot manage its own installation from MCP" in result_text(blocked)
                check("native executable and known private control paths/junction alias refused",True)
                client.tool("read_file",{"path":"https://example.invalid","isUrl":True},False)
                bad=client.rpc("tools/call",{"name":"read_file","arguments":{"path":str(ordinary),"deviceId":"fake"}})
                check("no URL fetch or cloud device routing",bad["error"]["code"]==-32602)
                target=sibling/"change.txt"
                client.tool("write_file",{"path":str(target),"content":"first","mode":"rewrite"})
                client.tool("edit_block",{"file_path":str(target),"old_string":"first","new_string":"second"})
                moved=cwd/"moved.txt"
                client.tool("move_file",{"source":str(target),"destination":str(moved)})
                check("native write edit cross-directory move",moved.read_text()=="second" and not target.exists())
                client.tool("create_directory",{"path":str(sibling/"newdir")})
                check("native directory creation",(sibling/"newdir").is_dir())
                client.tool("get_file_info",{"path":str(moved)})
                client.tool("read_multiple_files",{"paths":[str(ordinary),str(moved)]})
                batch_paths=[]
                for n in range(32):
                    file=sibling/f"batch-{n:02}.txt"
                    file.write_text(f"batch sentinel {n}")
                    batch_paths.append(str(file))
                batch=client.tool("read_multiple_files",{"paths":batch_paths})
                assert len(batch["content"])==33
                for n,item in enumerate(batch["content"][1:]):
                    assert item["text"].endswith(f"batch sentinel {n}")
                client.tool("read_multiple_files",{"paths":batch_paths+[str(ordinary)]},False)
                mixed=client.tool("read_multiple_files",{"paths":batch_paths[:10]+[str(control)]})
                check("native 32-path batch, exact order, overflow and protected path refusal",
                      "SYNTHETIC PRIVATE CONTROL" not in result_text(mixed) and "Error -" in result_text(mixed))
                tree=sibling/"dir-tree";tree.mkdir()
                leaf=tree/"Readme.txt";leaf.write_text("CASE SENTINEL")
                dest=cwd/"dir-moved"
                client.tool("move_file",{"source":str(tree),"destination":str(tree/"own-child")},False)
                client.tool("move_file",{"source":str(tree),"destination":str(dest)})
                check("directory moved atomically to free same-volume destination",not tree.exists() and (dest/"Readme.txt").read_text()=="CASE SENTINEL")
                client.tool("move_file",{"source":str(dest),"destination":str(sibling)},False)
                client.tool("move_file",{"source":str(prefix.parent),"destination":str(cwd/"forbidden")},False)
                target=dest/"README.txt"
                client.tool("move_file",{"source":str(dest/"Readme.txt"),"destination":str(target)})
                check("native case-only same-entry rename uses exact disk spelling", [p.name for p in dest.iterdir()]==["README.txt"] and target.read_text()=="CASE SENTINEL")
                listing=client.tool("list_directory",{"path":str(sibling)})
                check("native metadata multiple reads and listing","sentinel.txt" in result_text(listing))
                search=client.tool("start_search",{"path":str(sibling),"pattern":"sentinel.txt","searchType":"files","timeout_ms":1000})
                session=search.get("structuredContent",{}).get("sessionId")
                if not session:
                    match=re.search(r"search_[A-Za-z0-9_-]+",result_text(search))
                    assert match,"missing native search session"
                    session=match.group(0)
                result=client.tool("get_more_search_results",{"sessionId":session})
                check("native local search result","sentinel.txt" in json.dumps(result) or "sentinel.txt" in json.dumps(search))
                client.tool("list_searches",{})
                client.tool("stop_search",{"sessionId":session})
                client.tool("start_process",{"command":"runas /?","timeout_ms":1000},False)
                check("same native blocked-command policy",True)
                # Independently inspect the exact live child token rather than
                # inferring identity from shell text or command policy output.
                sleeper=client.tool("start_process",{"command":"Start-Sleep -Seconds 120","timeout_ms":1000})
                child=sleeper["structuredContent"]["pid"]
                held=HeldProcess(child)
                check("native local shell runs as exact ordinary Windows SID",held.sid()==sid)
                client.send(call(1000,"read_process_output",{"pid":child,"timeout_ms":3000}),
                            call(1001,"write_file",{"path":str(cwd/"cancelled.txt"),"content":"must-not-run"}),
                            req(None,"notifications/cancelled",{"requestId":1001}))
                assert client.read()["id"]==1000
                client.send(req(1002,"ping"));after=client.read()
                check("queued local MCP cancellation never invokes write",after["id"]==1002 and not (cwd/"cancelled.txt").exists())
                client.send(call(1001,"write_file",{"path":str(cwd/"cancelled.txt"),"content":"must-not-run"}))
                check("duplicate canceled ID does not replay",client.read()["error"]["code"]==-32600 and not (cwd/"cancelled.txt").exists())
                client.stop()
                check("EOF cleaned exact held owned Windows process",held.stopped())
            finally:
                client.abort()
                if held:held.close()
        finally:
            if alias.exists():os.rmdir(alias)
finally:
    if home_sentinel.exists():home_sentinel.unlink()
    if prefix.exists():shutil.rmtree(prefix)
check("native local profile synthetic control files removed",not prefix.exists() and not home_sentinel.exists())
