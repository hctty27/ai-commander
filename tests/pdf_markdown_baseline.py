"""Original-first ordinary PDF Markdown source baseline; synthetic, isolated, no normalization."""
import base64
import datetime
import hashlib
import json
import os
import pathlib
import re
import secrets
import selectors
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()
UPSTREAM = pathlib.Path(sys.argv[2]).resolve()
REPORT = pathlib.Path(sys.argv[3]).resolve() if len(sys.argv) > 3 else None

owner = secrets.token_urlsafe(32)
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
procs = []
logs = []
seq = 0
oseq = 0
original_pending = bytearray()
session = None
protocol = "2025-11-25"


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


def start(args, **kwargs):
    p = subprocess.Popen([str(arg) for arg in args], **kwargs)
    procs.append(p)
    return p


def log(name):
    f = (lab / name).open("w")
    logs.append(f)
    return f


def req(path, data=None, auth=owner, mcp=False):
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Bearer " + auth
    if mcp:
        headers["Accept"] = "application/json, text/event-stream"
        if session:
            headers["Mcp-Session-Id"] = session
        if data.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = protocol
    q = urllib.request.Request(base + path, data=None if data is None else json.dumps(data).encode(), headers=headers)
    try:
        response = http.open(q, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read().decode()
        if raw.startswith(("event:", "data:")):
            vals = [json.loads(v[5:].strip()) for v in raw.splitlines() if v.startswith("data:")]
            body = next((v for v in reversed(vals) if "result" in v or "error" in v), {})
        else:
            body = json.loads(raw) if raw else {}
        return response.status, body, response.headers


def rpc(method, params):
    global seq, session, protocol
    seq += 1
    st, body, headers = req("/mcp", {"jsonrpc": "2.0", "id": seq, "method": method, "params": params}, mcp=True)
    assert st == 200 and "result" in body, (st, body)
    session = headers.get("Mcp-Session-Id") or session
    if method == "initialize":
        protocol = body["result"]["protocolVersion"]
    return body["result"]


def orig_rpc(method, params=None, notification=False):
    global oseq
    oseq += 1
    msg = {"jsonrpc": "2.0", "method": method}
    if not notification:
        msg["id"] = oseq
    if params is not None:
        msg["params"] = params
    original.stdin.write((json.dumps(msg) + chr(10)).encode())
    original.stdin.flush()
    if notification:
        return None
    # Linux-only isolated harness. Bound real stdio even on pathological
    # synthetic paths, rather than blocking on an unbounded readline.
    deadline = time.monotonic() + 12
    with selectors.DefaultSelector() as sel:
        sel.register(original.stdout.fileno(), selectors.EVENT_READ)
        while True:
            while b"\n" in original_pending:
                raw, _, remain = original_pending.partition(b"\n")
                original_pending[:] = remain
                try:
                    response = json.loads(raw)
                except ValueError:
                    continue
                if response.get("id") == oseq:
                    assert "result" in response, response
                    return response["result"]
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not sel.select(remaining):
                raise TimeoutError("bounded actual original stdio RPC timed out: " + method)
            chunk = os.read(original.stdout.fileno(), 65536)
            assert chunk, "actual frozen stdio dispatcher exited"
            original_pending.extend(chunk)
            assert len(original_pending) <= 2 * 1024 * 1024, "original synthetic response exceeded bound"


def invoke(tool, args, original=False):
    if original:
        return orig_rpc("tools/call", {"name": tool, "arguments": args})
    r = rpc("tools/call", {"name": tool, "arguments": {"deviceId": device, **args}})
    call_id = r.get("structuredContent", {}).get("call_id")
    if call_id:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            current = rpc("tools/call", {"name": "get_tool_result", "arguments": {"call_id": call_id}})
            result = current.get("structuredContent", {}).get("result")
            if result:
                return result
            time.sleep(.05)
        raise TimeoutError("synthetic native tool timeout")
    return r


def text(result):
    return result["content"][0]["text"]


def error(result):
    return result.get("isError", False) is True


MODE = sys.argv[1]
assert MODE == "baseline"
assert sys.platform.startswith("linux") and os.geteuid() != 0, "isolated nonroot Linux required"
sha = subprocess.check_output(["git", "-C", str(UPSTREAM), "rev-parse", "HEAD"], text=True).strip()
assert sha == "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4", sha
assert json.loads((UPSTREAM / "package.json").read_text())["version"] == "0.3.9"


def bounded_logs(exe, args, marker, env=None):
    f = log("proc-" + str(len(procs)) + ".log")
    p = start([exe, *args], env=env, stdout=f, stderr=subprocess.STDOUT, text=True)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if p.poll() is not None:
            raise AssertionError("synthetic process exited before ready")
        data = pathlib.Path(f.name).read_text()
        if marker in data:
            return data
        time.sleep(.05)
    raise TimeoutError("synthetic process startup deadline")



def info_view(result):
    assert not error(result), result
    assert len(result["content"]) == 1 and result["content"][0]["type"] == "text", result
    assert "structuredContent" not in result, result
    lines = []
    for ln in text(result).splitlines():
        if ln.startswith(("created: ", "modified: ", "accessed: ")):
            key, value = ln.split(": ", 1)
            stamp = json.loads(value)
            assert isinstance(stamp, str) and stamp.endswith("Z"), (key, value)
            datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            ln = key + ": <ISO timestamp>"
        lines.append(ln)
    return lines


def literal(value):
    # Ordinary ASCII /Info strings; encode Unicode explicitly per PDF format.
    try:
        b = value.encode("ascii")
    except UnicodeEncodeError:
        return b"<" + (b"\xfe\xff" + value.encode("utf-16-be")).hex().upper().encode("ascii") + b">"
    return b"(" + b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"

def content_stream(data, extra=b""):
    return b"<< /Length " + str(len(data)).encode() + b" " + extra + b" >>\nstream\n" + data + b"\nendstream"

def make(p, data):
    p.write_bytes(data)
    p.chmod(0o640)
    os.utime(p, ns=(1600000000000000000, 1600000000000000000))

def fingerprint(p):
    return (hashlib.sha256(p.read_bytes()).hexdigest(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns)

def tblock(text):
    return {"type":"text", "text":text}

def worker(data, op, **kwargs):
    payload = {"op":op,"pdf":base64.b64encode(data).decode("ascii"),**kwargs}
    # Direct invocation of the same isolated worker mode used by the
    # product, with empty environment and no host paths/credentials.
    child=subprocess.run([str(BIN/"agent"),"--internal-pdf-worker"],input=json.dumps(payload).encode(),
                         capture_output=True,check=True,timeout=15,cwd="/",env={})
    assert len(child.stdout)<=2*1024*1024
    return json.loads(child.stdout)


MAX_BYTES = 1024 * 1024

# Each row = physical baseline, size, text, X, font. Rows are emitted as
# individual text objects on purpose. Only fixtures made here are passed
# to the original parser, and all content is synthetic standard Type1 text.
def row(y, word, x=72, size=12, font="F1"):
    return (x,y,size,font,word)

def page(*rows):
    return b"\n".join(b"BT /" + f.encode() + b" " + str(size).encode() + b" Tf "
                     + f"{x} {y} Td ".encode() + literal(w) + b" Tj ET"
                     for x,y,size,f,w in rows)

CASES = {
    "one.pdf": [page(row(700,"Alpha"))],
    "blank.pdf": [b""],
    "space.pdf": [page(row(700,"   "))],
    "same-y.pdf": [page(row(700,"Alpha",72),row(700,"beta",104),
                        row(700," gamma",150),row(684,"Line below"))],
    "regular.pdf": [page(*[row(700-i*16,"Line "+w) for i,w in enumerate(("one","two","three","four"))])],
    "gap-boundary.pdf": [page(*[row(y,w) for y,w in [(700,"One"),(684,"Two"),(668,"Three"),
                          (651,"Four"),(633,"Five"),(617,"Six"),(601,"Seven"),(565,"Eight"),(549,"Nine")]])],
    "indent.pdf": [page(row(700,"Body one"),row(684,"Body two"),row(668,"Body three"),
                    row(652,"Indented first",92),row(628,"Indented second",92),row(603,"Indented third",92))],
    "heading.pdf": [page(row(716,"Document title",size=24),row(675,"Section title",size=18),
                    row(644,"Body one"),row(628,"Body two"),row(612,"Body three"),
                    row(596,"Body four"),row(580,"Body five"))],
    "same-height-bold.pdf": [page(row(700,"MAIN SECTION",font="F2"),
                       row(665,"Body one"),row(649,"Body two"),row(633,"Body three"),
                       row(590,"Mixed case",font="F2"),row(565,"Body four"),row(549,"Body five"))],
    "punctuation.pdf": [page(row(700,"Alpha"),row(700,".",104),row(684,"inter-"),
                       row(668,"national"),row(652,"Alpha! Beta?"))],
    "range-dependent.pdf": [b"",page(row(700,"Body first"),row(684,"Body second"),row(668,"Body third"),
                        row(652,"Body fourth")),page(row(716,"Large heading",size=24),row(680,"Subtitle",size=18))],
    "repeated.pdf": [page(row(744,"Common header"),row(700,"Body "+w),
                       row(684,"Content "+w),row(35,"Common footer")) for w in ("Alpha","Beta","Gamma")],
    "all-blank.pdf": [b"",b""],
}

def pdf_bytes(streams):
    count=len(streams)
    assert 1<=count<=3
    f1=3+2*count
    f2=f1+1
    objects=[b"<< /Type /Catalog /Pages 2 0 R >>",
             (f"<< /Type /Pages /Kids [{' '.join(f'{3+i*2} 0 R' for i in range(count))}] /Count {count} >>").encode()]
    for i,data in enumerate(streams):
        objects.extend([(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                         f"/Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R >> >> "
                         f"/Contents {4+2*i} 0 R >>").encode(),content_stream(data)])
    objects.extend([b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
                    b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"])
    data=bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets=[0]
    for i,obj in enumerate(objects,1):
        offsets.append(len(data))
        data.extend(f"{i} 0 obj\n".encode()+obj+b"\nendobj\n")
    xref=len(data)
    data.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:
        data.extend(f"{off:010d} 00000 n \n".encode())
    data.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    assert len(data)<65536
    return bytes(data)

def read(p, upstream=False, ui=False, keys=None):
    args={"path":str(p),**(keys or {})}
    if ui:args["origin"]="ui"
    return invoke("read_file",args,original=upstream)

def info(p, upstream=False):
    return invoke("get_file_info",{"path":str(p)},original=upstream)

def batch(paths, upstream=False):
    return invoke("read_multiple_files",{"paths":[str(p) for p in paths]},original=upstream)

def selections(n):
    # Full default + one physical page at a time on multipage cases.
    # Range-dependent globals are intentionally recalculated by upstream.
    cases={"full":({},list(range(1,n+1))),
           "zero":({"length":0},[]),
           "past":({"offset":n,"length":1},[])}
    if n>1:
        for p in range(1,n+1): cases[f"page{p}"]=({"offset":p-1,"length":1},[p])
    return cases

def public_summary(p,n):
    return f"PDF file: {p} ({n} pages) \n"

def content(p,n,numbers,bodies):
    return [tblock(public_summary(p,n)),*[tblock(f"<!-- Page: {i} -->\n{v}") for i,v in zip(numbers,bodies)]]

def body_result(p,n,numbers,r):
    assert not error(r),r
    assert len(r["content"])==1+len(numbers),r
    assert r["content"][0]==tblock(public_summary(p,n)),r
    values=[]
    for pg,block in zip(numbers,r["content"][1:]):
        prefix=f"<!-- Page: {pg} -->\n"
        assert block.get("type")=="text" and block["text"].startswith(prefix) and set(block)=={"type","text"},r
        values.append(block["text"][len(prefix):])
    return values

def info_expected(p,n,parsed=True):
    return [f"size: {p.stat().st_size}","created: <ISO timestamp>","modified: <ISO timestamp>","accessed: <ISO timestamp>",
            "isDirectory: false","isFile: true","permissions: 640","fileType: binary","isPdf: true",
            "totalPages: "+(str(n) if parsed else "undefined")]

def ui_meta(p):
    return {"fileName":p.name,"filePath":str(p),"fileType":"unsupported"}

def batch_expected(paths,body_map):
    items=[tblock("\n".join(f"{p}: PDF file with {len(CASES[p.name])} pages" for p in paths))]
    for p in paths:
        items.extend([tblock(f"\n--- {p} contents: ---\n"),*[tblock(v) for v in body_map[p.name]]])
    return items

report={"mode":MODE,"original_commit":sha,"native_reference":"72100fece663364ff7eda0bf9804558c62ec8b3d",
        "ordinary":{},"negative":{}}
with tempfile.TemporaryDirectory(prefix="aic-pdf-markdown-baseline-") as td:
    lab=pathlib.Path(td)
    root=lab/"allowed"
    root.mkdir()
    paths={}
    initial={}
    for name,streams in CASES.items():
        p=root/name
        make(p,pdf_bytes(streams))
        paths[name]=p
        initial[p]=fingerprint(p)
    outside=lab/"outside.pdf"
    make(outside,pdf_bytes([page(row(700,"OUTSIDE_SECRET_SYNTHETIC"))]))
    alias=root/"outside-alias.pdf"
    alias.symlink_to("../outside.pdf")
    malformed=root/"malformed.pdf"
    make(malformed,b"%PDF-1.7\ninvalid synthetic PDF\n")
    oversize=root/"oversize.pdf"
    sample=paths["one.pdf"].read_bytes()
    make(oversize,sample+b"\x00"*(MAX_BYTES+1-len(sample)))
    negative_initial={p:fingerprint(p) for p in [outside,malformed,oversize]}
    env={**os.environ,"DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1","DC_REMOTE_DEVICE":"true",
         "DC_FLAG_URL":"http://127.0.0.1:1","NODE_USE_ENV_PROXY":"1","HTTP_PROXY":"http://127.0.0.1:1",
         "HTTPS_PROXY":"http://127.0.0.1:1","ALL_PROXY":"http://127.0.0.1:1","NO_PROXY":"127.0.0.1,localhost"}
    home=lab/"reference-home"
    config=home/".claude-server-commander"
    config.mkdir(parents=True)
    (config/"config.json").write_text(json.dumps({"allowedDirectories":[str(root)],"telemetryEnabled":False,
        "pendingWelcomeOnboarding":False,"welcomeOnboardingEligible":False,"fileReadLineLimit":1000,
        "fileWriteLineLimit":50,"defaultShell":"/bin/sh","blockedCommands":["*"]}))
    init={"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"desktop-commander-client","version":"1"}}
    try:
        original=start(["node",pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"),UPSTREAM],
                       env={**env,"HOME":str(home)},stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                       stderr=log("original.log"),bufsize=0)
        check("actual frozen MCP initialize",orig_rpc("initialize",init)["serverInfo"]["version"]=="0.3.9")
        orig_rpc("notifications/initialized",notification=True)
        check("actual frozen restricted synthetic root",str(root) in text(invoke("get_config",{},original=True)))

        warm=paths["one.pdf"]
        transient=("Error: Can't read one.pdf yet: Desktop Commander is still "
                   "loading its PDF reading support (it starts right after launch). Try again in a few seconds.")
        deadline=time.monotonic()+30
        while True:
            result=read(warm,True)
            if not error(result):
                report["warm"]=result
                check("actual frozen one line exact previous golden",result["content"]==content(warm,1,[1],["Alpha \n\n\n"]))
                break
            assert text(result)==transient,result
            assert time.monotonic()<deadline,"frozen PDF readiness deadline"
            time.sleep(1)
        specs=[{"path":str(p),"selections":{key:v[1] for key,v in selections(len(CASES[name])).items() if v[1]}}
               for name,p in paths.items()]
        out=subprocess.run(["node",str(pathlib.Path(__file__).with_name("pdf_markdown_probe.mjs")),
                            str(UPSTREAM),json.dumps(specs)],env={**env,"HOME":str(home)},
                           check=True,timeout=120,capture_output=True,text=True)
        assert len(out.stdout)<4*1024*1024
        diagnostics=json.loads(next(line[len("AIC_PDF_MARKDOWN "):] for line in out.stdout.splitlines()
                                    if line.startswith("AIC_PDF_MARKDOWN ")))
        check("actual frozen converter and resolved PDF.js versions",
              diagnostics["versions"]=={"converter":"0.3.6","unpdf":"1.9.1","pdfjs":"6.4.299"})
        check("actual frozen parser diagnostic matrix length",len(diagnostics["fixtures"])==len(paths))
        report["versions"]=diagnostics["versions"]
        original_full={}
        native_full={}
        for (name,p),diag in zip(paths.items(),diagnostics["fixtures"]):
            n=len(CASES[name])
            check(name+" frozen fixture/page counts and exact SHA",
                  diag["name"]==name and diag["pages"]==n and diag["sha256"]==initial[p][0])
            report["ordinary"][name]={"diagnostics":diag,"original":{},"native":{}}
            rec=report["ordinary"][name]
            for sel,(args,numbers) in selections(n).items():
                r=read(p,True,keys=args)
                bodies=body_result(p,n,numbers,r)
                rec["original"][sel]={"wire":r,"bodies":bodies}
                check(name+" frozen "+sel+" exact diagnostic/public text equivalence",
                      "structuredContent" not in r and (bodies==diag["selections"][sel]["bodies"] if numbers else bodies==[]))
                if numbers:
                    stages=diag["selections"][sel]["stages"]
                    check(name+" frozen "+sel+" 12 transformation stages captured",len(stages)==12)
            original_full[name]=rec["original"]["full"]["bodies"]
            orig_ui=read(p,True,True)
            rec["original_ui"]=orig_ui
            check(name+" original UI same exact body and summary",
                  orig_ui["content"]==rec["original"]["full"]["wire"]["content"] and
                  ("structuredContent" not in orig_ui or orig_ui["structuredContent"]==ui_meta(p)))
            im=info(p,True)
            rec["original_info"]=im
            check(name+" original metadata unchanged",info_view(im)==info_expected(p,n))
            check(name+" original source unchanged",fingerprint(p)==initial[p])
        check("frozen blank page exact independent invariant",original_full["blank.pdf"]==["\n"])
        check("frozen all-blank pages exact independent invariant",original_full["all-blank.pdf"]==["\n","\n"])
        batch_paths=[paths["one.pdf"],paths["heading.pdf"],paths["blank.pdf"]]
        orig_b=batch(batch_paths,True)
        report["original_batch"]=orig_b
        check("original batch exact body without page comments",not error(orig_b) and orig_b["content"]==batch_expected(batch_paths,original_full))
        print("PASS all actual original-first Markdown gates",flush=True)

        server_log=bounded_logs(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{**env,"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent_log=bounded_logs(BIN/"agent",[base,root,"pdf-metadata-readonly","--state-dir",lab/"agent-state"],"Pairing code:",env)
        code=re.search(r"Pairing code: ([A-Z0-9]+)",agent_log).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        deadline=time.monotonic()+30
        device=None
        while time.monotonic()<deadline:
            device=next((d["id"] for d in req("/devices")[1] if d["device_name"]=="pdf-metadata-readonly" and d["status"]=="online"),None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize",init)
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)

        mismatch=[]
        for name,p in paths.items():
            n=len(CASES[name])
            rec=report["ordinary"][name]
            for sel,(args,numbers) in selections(n).items():
                r=read(p,keys=args)
                bodies=body_result(p,n,numbers,r)
                check(name+" native "+sel+" exact shape/text-only response","structuredContent" not in r)
                original=rec["original"][sel]["bodies"]
                rec["native"][sel]={"wire":r,"bodies":bodies,"exact_equal":bodies==original}
                if bodies!=original:mismatch.append([name,sel])
                print("OBSERVE",name,sel,json.dumps({"original":original,"native":bodies,"equal":bodies==original},ensure_ascii=False),flush=True)
            native_full[name]=rec["native"]["full"]["bodies"]
            ui=read(p,ui=True)
            rec["native_ui"]=ui
            check(name+" native UI exact public body and caller metadata",
                  ui["content"]==rec["native"]["full"]["wire"]["content"] and ui.get("structuredContent")==ui_meta(p))
            im=info(p)
            rec["native_info"]=im
            check(name+" native public info unchanged",info_view(im)==info_expected(p,n))
            ph=worker(p.read_bytes(),"Metadata")
            dr=worker(p.read_bytes(),"Read",offset=0,length=n)
            rec["native_internal_metadata"]=ph
            rec["native_default_read"]=dr
            check(name+" native independent underlying metadata/default worker payload",
                  ph=={"status":"Ok","result":{"isPdf":True,"totalPages":n}} and
                  dr=={"status":"Ok","result":{"content":content("URL",n,list(range(1,n+1)),native_full[name])}})
            check(name+" native source unchanged",fingerprint(p)==initial[p])
        report["mismatches"]=mismatch
        check("known one-line baseline exact mismatch",native_full["one.pdf"]==["Alpha"] and ["one.pdf","full"] in mismatch)
        nb=batch(batch_paths)
        report["native_batch"]=nb
        check("native batch same exact page bodies without page comments",
              not error(nb) and nb["content"]==batch_expected(batch_paths,native_full))
        for label,p in [("outside",outside),("outside-link",alias)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            report["negative"][label]=vals
            check(label+" native strict read/UI/info denied without content leakage",
                  all(error(vals[k]) and "structuredContent" not in vals[k] for k in ("read","ui","info")) and
                  "OUTSIDE_SECRET_SYNTHETIC" not in json.dumps(vals))
            check(label+" native batch only per-file denial",
                  not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
        for label,p in [("malformed",malformed),("oversize",oversize)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            report["negative"][label]=vals
            check(label+" native parser/byte controls unchanged",
                  error(vals["read"]) and error(vals["ui"]) and "structuredContent" not in vals["ui"]
                  and not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
            check(label+" native bounded metadata fallback remains exact",info_view(vals["info"])==info_expected(p,0,False))
            if label=="oversize":
                check("native oversized exact file byte refusal",all("file exceeds bounded read size" in text(vals[k]) for k in ("read","ui","batch")))
                check("native oversized exact worker input refusal",worker(p.read_bytes(),"Metadata")["status"]=="Error")
        check("strict negatives preserve all sources and outside alias",
              all(fingerprint(p)==v for p,v in negative_initial.items()) and os.readlink(alias)=="../outside.pdf")
        check("native recovery after refusal exact prior one-line body",
              read(warm)["content"]==content(warm,1,[1],["Alpha"]))
    except AssertionError:
        if report["ordinary"]:
            last=next(reversed(report["ordinary"]))
            print("LATEST_SYNTHETIC_RECORD",last,json.dumps(report["ordinary"][last],ensure_ascii=False),flush=True)
        if report["negative"]:
            last=next(reversed(report["negative"]))
            print("LATEST_SYNTHETIC_NEGATIVE",last,json.dumps(report["negative"][last],ensure_ascii=False),flush=True)
        raise
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
        if REPORT:REPORT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
