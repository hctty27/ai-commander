"""Cross-filesystem move_file: real MCP synthetic fixtures."""
import hashlib
import json
import os
import pathlib
import re
import secrets
import subprocess
import tempfile
import time
import sys
import urllib.error
import urllib.request

BIN = pathlib.Path(__file__).resolve().parents[1] / "target/debug"
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
owner = secrets.token_urlsafe(32)
session = None
protocol = "2025-11-25"
seq = 0
procs = []
logs = []


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


def poll(fn, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = fn()
        if result:
            return result
        time.sleep(.05)
    raise AssertionError("expected fixture state did not appear")


def req(path, body=None, auth=owner, mcp=False):
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Bearer " + auth
    if mcp:
        headers["Accept"] = "application/json, text/event-stream"
        if session:
            headers["Mcp-Session-Id"] = session
        if body.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = protocol
    request = urllib.request.Request(
        base + path,
        data=None if body is None else json.dumps(body).encode(),
        headers=headers,
    )
    try:
        response = HTTP.open(request, timeout=10)
    except urllib.error.HTTPError as e:
        response = e
    with response:
        raw = response.read().decode()
        if raw.startswith(("event:", "data:")):
            vals = [json.loads(v[5:].strip()) for v in raw.splitlines() if v.startswith("data:")]
            parsed = next((v for v in reversed(vals) if "result" in v or "error" in v), {})
        else:
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {"text": raw}
        return response.status, parsed, response.headers


def rpc(method, params):
    global seq, session, protocol
    seq += 1
    st, b, h = req("/mcp", {"jsonrpc": "2.0", "id": seq, "method": method, "params": params}, mcp=True)
    assert st == 200 and "result" in b, (st, b)
    if h.get("Mcp-Session-Id"):
        session = h["Mcp-Session-Id"]
    if method == "initialize":
        protocol = b["result"]["protocolVersion"]
    return b["result"]


def result_for(call_id):
    r = rpc("tools/call", {"name": "get_tool_result", "arguments": {"call_id": call_id}})
    return r.get("structuredContent", {}).get("result")


def call(name, args):
    r = rpc("tools/call", {"name": name, "arguments": args})
    call_id = r.get("structuredContent", {}).get("call_id")
    return poll(lambda: result_for(call_id)) if call_id and name != "get_tool_result" else r


def start(exe, args, marker, env=None):
    path = lab / ("proc-" + str(len(procs)) + ".log")
    f = path.open("w")
    p = subprocess.Popen([str(exe), *map(str, args)], stdout=f, stderr=subprocess.STDOUT,
                         env={**os.environ, **(env or {})})
    logs.append(f)
    procs.append(p)

    def ready():
        out = path.read_text()
        assert p.poll() is None, out
        return out if marker in out else None

    return p, poll(ready)


def run(exe, *args):
    return subprocess.run([str(exe), *map(str, args)], capture_output=True, text=True, timeout=90)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()



import stat

mode = sys.argv[1]
assert mode in ("baseline", "candidate")
original = pathlib.Path(sys.argv[2]).resolve() if mode == "baseline" else None
with tempfile.TemporaryDirectory(prefix="aic-cross-volume-") as td, tempfile.TemporaryDirectory(prefix="aic-cross-volume-", dir="/dev/shm") as other:
    lab=pathlib.Path(td)
    root=lab/"allowed";root.mkdir()
    remote=root/"remote";remote.mkdir()
    subprocess.run(["sudo","mount","--bind",other,str(remote)],check=True)
    try:
        check("real distinct filesystems",root.stat().st_dev != remote.stat().st_dev)
        if original:
            src=root/"reference.bin";dst=remote/"reference.bin"
            src.write_bytes(bytes(range(256))*17)
            src.chmod(0o640)
            os.utime(src, ns=(1700000000123456789,1700000000987654321))
            expected=src.stat()
            child=subprocess.run(["node","--input-type=module","-e",
                "import fs from 'node:fs/promises'; const [module, src, dst] = process.argv.slice(1); "
                "const {movePath} = await import(module); "
                "try {await fs.rename(src,dst); throw Error('expected EXDEV');} catch(e){if(e.code!=='EXDEV')throw e;} "
                "await movePath(src,dst);", original.as_uri(),str(src),str(dst)],
                capture_output=True,text=True,timeout=30)
            assert child.returncode==0,(child.stdout,child.stderr)
            check("actual frozen upstream movePath copies across EXDEV",not src.exists() and dst.read_bytes()==bytes(range(256))*17)
            check("upstream retains ordinary permissions and mtime",stat.S_IMODE(dst.stat().st_mode)==0o640 and abs(dst.stat().st_mtime_ns-expected.st_mtime_ns)<1000000)
        server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent,out=start(BIN/"agent",[base,root,"move-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="move-fixture" and d["status"]=="online"),None))
        rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"move-fixture","version":"1"}})
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        def move(a,b,ok):
            response=call("move_file",{"deviceId":device,"source":a,"destination":b})
            assert (not response.get("isError"))==ok,response
            return response
        def no_temps():
            return not [p for parent in [root,remote] for p in parent.glob(".ai-commander-*.moving")]
        (root/"same").write_text("same")
        move("same","same2",True)
        check("same-volume native rename unchanged",not (root/"same").exists() and (root/"same2").read_text()=="same")
        src=root/"cross.bin";dst=remote/"cross.bin"
        data=bytes(range(256))*100
        src.write_bytes(data);src.chmod(0o640)
        os.utime(src, ns=(1700000000123456789,1700000000987654321))
        expected=src.stat()
        if mode=="baseline":
            r=move("cross.bin","remote/cross.bin",False)
            check("base real MCP reports EXDEV while original succeeds", "cross-device" in str(r).lower() or "os error 18" in str(r).lower())
            check("baseline source remains",src.read_bytes()==data and not dst.exists())
        else:
            move("cross.bin","remote/cross.bin",True)
            check("candidate real MCP cross-device binary move",not src.exists() and dst.read_bytes()==data)
            check("candidate exact ordinary mode and mtime retained",stat.S_IMODE(dst.stat().st_mode)==0o640 and dst.stat().st_mtime_ns==expected.st_mtime_ns)
            (remote/"empty").touch()
            move("remote/empty","empty",True)
            check("reverse direction and zero-byte move",not (remote/"empty").exists() and (root/"empty").read_bytes()==b"")
            (root/"existing").write_text("safe original")
            (remote/"existing").write_text("destination sentinel")
            move("existing","remote/existing",False)
            check("no overwrite", (root/"existing").read_text()=="safe original" and (remote/"existing").read_text()=="destination sentinel")
            (root/"big").write_bytes(b"x"*(1024*1024+1))
            move("big","remote/big",False)
            check("bounded rejection retains source",(root/"big").stat().st_size==1024*1024+1 and not (remote/"big").exists())
            (root/"folder").mkdir();(root/"folder"/"child").write_text("stay")
            move("folder","remote/folder",False)
            check("directory crosses unsupported, no loss",(root/"folder"/"child").read_text()=="stay" and not (remote/"folder").exists())
            os.link(root/"existing",root/"hard")
            move("hard","remote/hard",False)
            check("hardlink rejected intact",(root/"hard").read_text()=="safe original" and not (remote/"hard").exists())
            os.mkfifo(root/"fifo")
            move("fifo","remote/fifo",False)
            check("FIFO rejected without blocking",stat.S_ISFIFO((root/"fifo").lstat().st_mode))
            (root/"sym").symlink_to("same2")
            move("sym","remote/sym",False)
            check("source symlink not followed",(root/"sym").is_symlink() and not (remote/"sym").exists())
            (root/"remote-alias").symlink_to("remote")
            move("same2","remote-alias/aliased",False)
            check("fallback cannot traverse even in-root parent symlink",(root/"same2").read_text()=="same" and not (remote/"aliased").exists())
            (remote/"dst-link").symlink_to("absent")
            move("same2","remote/dst-link",False)
            check("dangling existing target not overwritten",(remote/"dst-link").is_symlink())
            sentinel=lab/"outside";sentinel.write_text("outside")
            (root/"outside-link").symlink_to(sentinel)
            move("outside-link","remote/outside-link",False)
            check("external symlink not followed",sentinel.read_text()=="outside" and (root/"outside-link").is_symlink())
            check("no residual staged paths",no_temps())
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try: proc.wait(4)
            except subprocess.TimeoutExpired:
                proc.kill();proc.wait()
        for log in logs: log.close()
        subprocess.run(["sudo","umount",str(remote)],check=True)
