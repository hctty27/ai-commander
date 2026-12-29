"""Original-first PDF blank/control baseline. No product changes; synthetic and isolated."""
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
assert MODE == "candidate"
CANDIDATE_BIN=BIN
BASELINE_BIN=pathlib.Path(os.environ["AIC_BASELINE_BIN"]).resolve()
assert BASELINE_BIN!=CANDIDATE_BIN, "verified independent exact31/candidate binaries required"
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



MAX_BYTES=1024*1024
# These reference fixture definitions partition only conservative eligibility
# hypotheses. They never dictate control text (which is recorded verbatim).
SIMPLE=lambda s:b"BT /F1 12 Tf 72 700 Td "+s+b" Tj ET"
CASES={
    "empty.pdf": {"pages":[b""],"group":"zero-ops"},
    "comments.pdf": {"pages":[b" \t\r\n% ordinary synthetic PDF comment\n  "],"group":"zero-ops"},
    "compressed-comments.pdf": {"pages":[b" \n% ordinary compressed comment\n"],"group":"zero-ops","compress":True},
    "empty-show.pdf": {"pages":[SIMPLE(b"()")],"group":"ascii-space"},
    "spaces.pdf": {"pages":[SIMPLE(b"(   )")],"group":"ascii-space"},
    "one-space.pdf":{"pages":[SIMPLE(b"( )")],"group":"ascii-space"},
    "two-spaces.pdf":{"pages":[SIMPLE(b"(  )")],"group":"ascii-space"},
    "spaces-repeated.pdf":{"pages":[SIMPLE(b"( )")+b"\nBT /F1 12 Tf 72 684 Td (  ) Tj ET"],"group":"ascii-space"},
    "words.pdf":{"pages":[SIMPLE(b"(  )")+b"\nBT /F1 12 Tf 72 684 Td (Readable word) Tj ET"],"group":"control"},
    "tabs-and-newlines.pdf":{"pages":[SIMPLE(br"(\011\012)")],"group":"control"},
    "nbsp.pdf":{"pages":[SIMPLE(br"(\240)")],"group":"control"},
    "nul.pdf":{"pages":[SIMPLE(br"(\000)")],"group":"control"},
    "unsupported-byte.pdf":{"pages":[SIMPLE(br"(\201)")],"group":"control"},
    "remapped-space.pdf":{"pages":[SIMPLE(b"( )")],"group":"control","remap":True},
    "symbol.pdf":{"pages":[SIMPLE(b"(a)")],"group":"control","symbol":True},
    "unicode-cmap.pdf":{"pages":[SIMPLE(b"( )")],"group":"control","cmap":"4E2D"},
    "unicode-whitespace-cmap.pdf":{"pages":[SIMPLE(b"( )")],"group":"control","cmap":"FEFF"},
    "unknown-font.pdf":{"pages":[b"BT /Missing 12 Tf 72 700 Td (Known payload) Tj ET"],"group":"control"},
    "quote.pdf":{"pages":[b"BT /F1 12 Tf 72 700 Td 16 TL (Quote text) ' ET"],"group":"control"},
    "tj-array.pdf":{"pages":[b"BT /F1 12 Tf 72 700 Td [( ) -120 (Array text)] TJ ET"],"group":"control"},
    "invisible.pdf":{"pages":[b"BT /F1 12 Tf 3 Tr 72 700 Td (Invisible text) Tj ET"],"group":"control"},
    "form.pdf":{"pages":[b"q /Fm Do Q"],"group":"control","form":True},
    "image.pdf":{"pages":[b"q 100 0 0 100 50 500 cm /Im Do Q"],"group":"control","image":True},
    "vector.pdf":{"pages":[b"q 20 20 50 50 re f Q"],"group":"control"},
    "annotation.pdf":{"pages":[b""],"group":"control","annotation":True},
    "mixed.pdf":{"pages":[b"",SIMPLE(b"(Visible middle page)"),SIMPLE(b"(  )")],"group":"mixed"},
}
def pdf_bytes(case):
    streams=case["pages"]; count=len(streams)
    assert 1<=count<=3
    f=3+2*count
    extras=[]
    def extra(obj):
        extras.append(obj)
        return f+len(extras)-1
    enc=(b"/Encoding << /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [32 /A] >>"
         if case.get("remap") else b"/Encoding /WinAnsiEncoding")
    if "cmap" in case:
        data=(b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n"
              b"/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
              b"/CMapName /Synthetic def\n/CMapType 2 def\n"
              b"1 begincodespacerange\n<00> <FF>\nendcodespacerange\n"
              b"1 beginbfchar\n<20> <"+case["cmap"].encode()+b">\nendbfchar\n"
              b"endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend")
        uni=extra(content_stream(data))
        enc+=f" /ToUnicode {uni} 0 R".encode()
    font=extra(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "+enc+b" >>" if not case.get("symbol")
               else b"<< /Type /Font /Subtype /Type1 /BaseFont /Symbol >>")
    resources=f"/Font << /F1 {font} 0 R >>"
    if case.get("image"):
        # Standard 2x2 RGB, no masks, no exotic filters.
        raw=bytes([255,0,0,0,255,0,0,0,255,255,255,255])
        img=extra(content_stream(raw,b"/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8"))
        resources+=f" /XObject << /Im {img} 0 R >>"
    if case.get("form"):
        fm=extra(content_stream(SIMPLE(b"(Nested form text)"),
                    f"/Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >>".encode()))
        resources+=f" /XObject << /Fm {fm} 0 R >>"
    annot=""
    if case.get("annotation"):
        a=extra(b"<< /Type /Annot /Subtype /Text /Rect [72 620 92 640] /Contents (Annotation control) >>")
        annot=f" /Annots [{a} 0 R]"
    objects=[b"<< /Type /Catalog /Pages 2 0 R >>",
             (f"<< /Type /Pages /Kids [{' '.join(f'{3+i*2} 0 R' for i in range(count))}] /Count {count} >>").encode()]
    for i,data in enumerate(streams):
        if case.get("compress"):
            import zlib
            stream=content_stream(zlib.compress(data),b"/Filter /FlateDecode")
        else:
            stream=content_stream(data)
        objects.extend([(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                         f"/Resources << {resources} >> /Contents {4+2*i} 0 R{annot} >>").encode(),stream])
    objects.extend(extras)
    data=bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"); offsets=[0]
    for i,obj in enumerate(objects,1):
        offsets.append(len(data));data.extend(f"{i} 0 obj\n".encode()+obj+b"\nendobj\n")
    xref=len(data);data.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:data.extend(f"{off:010d} 00000 n \n".encode())
    data.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    assert len(data)<65536
    return bytes(data)
def read(p,upstream=False,ui=False,keys=None):
    args={"path":str(p),**(keys or {})}
    if ui:args["origin"]="ui"
    return invoke("read_file",args,original=upstream)
def info(p,upstream=False):
    return invoke("get_file_info",{"path":str(p)},original=upstream)
def batch(paths,upstream=False):
    return invoke("read_multiple_files",{"paths":[str(p) for p in paths]},original=upstream)
def selections(n):
    # Only range/mixed and zero-ops/space anchors need range controls;
    # single-page unsupported controls are tested once + UI + worker.
    r={"full":({},list(range(1,n+1)))}
    if n>1:
        r.update({f"page{p}":({"offset":p-1,"length":1},[p]) for p in range(1,n+1)})
        r.update(tail=({"offset":-1,"length":1},[n]),zero=({"length":0},[]),past=({"offset":n,"length":1},[]))
    return r
def summary(p,n):return f"PDF file: {p} ({n} pages) \n"
def ui_meta(p):return {"fileName":p.name,"filePath":str(p),"fileType":"unsupported"}
def classify_public(p,n,numbers,r):
    # Preserve raw full result in report, including images and refusals.
    if error(r):return {"error":True,"pages":[],"images":[]}
    assert r["content"][0]==tblock(summary(p,n)),r
    bodies=[];images=[];current=[]
    for block in r["content"][1:]:
        if block["type"]=="image":
            assert block["data"] and block["mimeType"],block
            current.append(block);continue
        assert block["type"]=="text",block
        page_number=numbers[len(bodies)]
        prefix=f"<!-- Page: {page_number} -->\n"
        assert set(block)=={"type","text"} and block["text"].startswith(prefix),block
        bodies.append(block["text"][len(prefix):]);images.append(current);current=[]
    assert not current and len(bodies)==len(numbers),r
    return {"error":False,"pages":bodies,"images":images}
def info_expected(p,n,parsed=True):
    return [f"size: {p.stat().st_size}","created: <ISO timestamp>","modified: <ISO timestamp>","accessed: <ISO timestamp>",
            "isDirectory: false","isFile: true","permissions: 640","fileType: binary","isPdf: true",
            "totalPages: "+(str(n) if parsed else "undefined")]
def expected_batch(paths,records):
    items=[tblock("\n".join(f"{p}: PDF file with {len(CASES[p.name]['pages'])} pages" for p in paths))]
    for p in paths:
        items.append(tblock(f"\n--- {p} contents: ---\n"))
        data=records[p.name]
        for ims,body in zip(data["images"],data["pages"]):items.extend([*ims,tblock(body)])
    return items

report={"mode":MODE,"original_commit":sha,"native_reference":"72100fece663364ff7eda0bf9804558c62ec8b3d",
        "ordinary":{},"negative":{}}
with tempfile.TemporaryDirectory(prefix="aic-pdf-blank-baseline-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
    paths={};initial={}
    for name,case in CASES.items():
        p=root/name;make(p,pdf_bytes(case));paths[name]=p;initial[p]=fingerprint(p)
    outside=lab/"outside.pdf"
    make(outside,pdf_bytes({"pages":[SIMPLE(b"(OUTSIDE_SECRET_SYNTHETIC)")]}))
    alias=root/"outside-alias.pdf";alias.symlink_to("../outside.pdf")
    malformed=root/"malformed.pdf";make(malformed,b"%PDF-1.7\ninvalid synthetic PDF\n")
    oversize=root/"oversize.pdf";sample=paths["spaces.pdf"].read_bytes()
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

        warm=paths["spaces.pdf"]
        transient=("Error: Can't read spaces.pdf yet: Desktop Commander is still "
                   "loading its PDF reading support (it starts right after launch). Try again in a few seconds.")
        deadline=time.monotonic()+30
        while True:
            result=read(warm,True)
            if not error(result):
                report["warm"]=result
                check("actual frozen ASCII spaces known exact previous golden",result["content"]==[tblock(summary(warm,1)),tblock("<!-- Page: 1 -->\n\n")])
                break
            assert text(result)==transient,result
            assert time.monotonic()<deadline,"frozen PDF readiness deadline"
            time.sleep(1)
        specs=[{"path":str(p),"selections":{key:v[1] for key,v in selections(len(CASES[name]["pages"])).items() if v[1]}}
               for name,p in paths.items()]
        out=subprocess.run(["node",str(pathlib.Path(__file__).with_name("pdf_blank_budget_probe.mjs")),str(UPSTREAM),json.dumps(specs)],
                           env={**env,"HOME":str(home)},check=True,timeout=120,capture_output=True,text=True)
        assert len(out.stdout)<4*1024*1024
        diag=json.loads(next(line[len("AIC_PDF_BLANK "):] for line in out.stdout.splitlines() if line.startswith("AIC_PDF_BLANK ")))
        check("actual frozen metadata/parser dependencies",diag["versions"]=={"converter":"0.3.6","unpdf":"1.9.1","pdfjs":"6.4.299"})
        check("actual diagnostic fixture count",len(diag["fixtures"])==len(paths))
        report["versions"]=diag["versions"];original_full={};native_full={}
        for (name,p),d in zip(paths.items(),diag["fixtures"]):
            case=CASES[name];n=len(case["pages"]);group=case["group"]
            check(name+" source digest diagnostic pinned",d["name"]==name and d["sha256"]==initial[p][0])
            rec=report["ordinary"][name]={"group":group,"source_sha":initial[p][0],"parser":d,"original":{},"native":{}}
            for sel,(args,pnums) in selections(n).items():
                r=read(p,True,keys=args);parsed=classify_public(p,n,pnums,r)
                rec["original"][sel]={"wire":r,"parsed":parsed}
                if not parsed["error"]:
                    check(name+" original "+sel+" wire has no caller UI metadata","structuredContent" not in r)
                    if pnums and "error" not in d["selections"][sel]:
                        check(name+" original exact raw parser Markdown matches public pages",parsed["pages"]==d["selections"][sel]["bodies"])
                if group in ("zero-ops","ascii-space"):
                    check(name+" actual original eligible hypothesis blank exact (not parser error)",
                          not parsed["error"] and parsed["pages"]==["\n"] and not any(parsed["images"]) and "error" not in d["selections"][sel])
                if group=="mixed":
                    check(name+" original mixed selection succeeds",not parsed["error"])
                    if not pnums:check(name+" original zero/past exact no pages",parsed["pages"]==[])
                    for i,val in zip(pnums,parsed["pages"]):
                        if i in (1,3):check(name+" original exact blank page",val=="\n")
                        if i==2:check(name+" original visible middle content retained","Visible middle page" in val)
            original_full[name]=rec["original"]["full"]["parsed"]
            ui=read(p,True,True);im=info(p,True)
            rec.update(original_ui=ui,original_info=im)
            full=rec["original"]["full"]["wire"]
            if not error(full):
                check(name+" original UI exact content",
                      not error(ui) and ui["content"]==full["content"] and
                      ("structuredContent" not in ui or ui["structuredContent"]==ui_meta(p)))
            if group!="control":
                check(name+" original public metadata exact",info_view(im)==info_expected(p,n))
            check(name+" original source unchanged",fingerprint(p)==initial[p])
        check("image-only control has real original image block",not original_full["image.pdf"]["error"] and len(original_full["image.pdf"]["images"][0])==1)
        check("form control demonstrates real nested text in original",not original_full["form.pdf"]["error"] and "Nested form text" in original_full["form.pdf"]["pages"][0])
        check("remapped ASCII space control demonstrates actual nonblank original glyph",
              not original_full["remapped-space.pdf"]["error"] and "A" in original_full["remapped-space.pdf"]["pages"][0])
        check("ToUnicode remapping control demonstrates actual nonblank Unicode original glyph",
              not original_full["unicode-cmap.pdf"]["error"] and "中" in original_full["unicode-cmap.pdf"]["pages"][0])
        batch_paths=[paths[x] for x in ("empty.pdf","one-space.pdf","two-spaces.pdf","spaces.pdf","mixed.pdf","image.pdf","form.pdf")]
        ob=batch(batch_paths,True)
        report["original_batch"]=ob
        check("original batch exact physical text/images, no page comments",not error(ob) and ob["content"]==expected_batch(batch_paths,original_full))
        print("PASS all actual original-first blank/control gates",flush=True)

        BIN=BASELINE_BIN
        baseline_proc_count=len(procs)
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

        for name,p in paths.items():
            case=CASES[name];n=len(case["pages"]);group=case["group"];rec=report["ordinary"][name]
            for sel,(args,pnums) in selections(n).items():
                r=read(p,keys=args);data=classify_public(p,n,pnums,r)
                reference=rec["original"][sel]["parsed"]
                rec["native"][sel]={"wire":r,"parsed":data,"page_text_equal":not data["error"] and not reference["error"] and data["pages"]==reference["pages"]}
                if not data["error"]:
                    check(name+" native "+sel+" no UI metadata","structuredContent" not in r)
                if group!="control":
                    check(name+" eligible/mixed native read actual success",not data["error"])
                print("OBSERVE",name,group,sel,json.dumps({"original":reference["pages"],"native":data["pages"],"original_error":reference["error"],"native_error":data["error"],"native_image_count":sum(map(len,data["images"]))},ensure_ascii=False),flush=True)
            native_full[name]=rec["native"]["full"]["parsed"]
            full=rec["native"]["full"]["wire"]
            ui=read(p,ui=True);im=info(p)
            rec.update(native_ui=ui,native_info=im)
            if not error(full):
                check(name+" native UI exact public body and caller metadata",not error(ui) and ui["content"]==full["content"] and ui.get("structuredContent")==ui_meta(p))
            else:
                check(name+" native original-control refusal stays refusal in UI",error(ui) and "structuredContent" not in ui)
            if group!="control":
                check(name+" native public info unchanged",info_view(im)==info_expected(p,n))
            wm=worker(p.read_bytes(),"Metadata");wr=worker(p.read_bytes(),"Read",offset=0,length=n)
            rec.update(native_internal_metadata=wm,native_default_read=wr)
            if not error(full):
                expected=[tblock(summary("URL",n)),*full["content"][1:]]
                check(name+" native default worker exact same current page and image payload",
                      wm=={"status":"Ok","result":{"isPdf":True,"totalPages":n}} and wr=={"status":"Ok","result":{"content":expected}})
            else:
                check(name+" native default worker control read refuses",wr["status"]=="Error")
            check(name+" native source unchanged",fingerprint(p)==initial[p])
        check("known exact native baseline blank anchor",native_full["empty.pdf"]["pages"]==[""])
        check("known exact native baseline ASCII space anchor",native_full["spaces.pdf"]["pages"]==["   "])
        check("actual baseline one/two literal ASCII spaces exact",native_full["one-space.pdf"]["pages"]==[" "] and native_full["two-spaces.pdf"]["pages"]==["  "])
        check("image-only control has real native image block",not native_full["image.pdf"]["error"] and len(native_full["image.pdf"]["images"][0])==1)
        # Record unknown/nonstandard cases verbatim rather than assigning
        # a guessed expected body. Candidate MUST compare exact native
        # baseline control outputs (including error/notes/images/default
        # worker), not require them to match the original's Markdown.
        check("all control observations stored",all("wire" in report["ordinary"][name]["native"]["full"] for name,c in CASES.items() if c["group"]=="control"))
        nb=batch(batch_paths);report["native_batch"]=nb
        check("native batch exact page and image payload except page comments",not error(nb) and nb["content"]==expected_batch(batch_paths,native_full))
        for label,p in [("outside",outside),("outside-link",alias)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            report["negative"][label]=vals
            check(label+" strict native read/UI/info denial",all(error(vals[k]) and "structuredContent" not in vals[k] for k in ("read","ui","info")) and "OUTSIDE_SECRET_SYNTHETIC" not in json.dumps(vals))
            check(label+" native batch only per-file denial",not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
        for label,p in [("malformed",malformed),("oversize",oversize)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            report["negative"][label]=vals
            check(label+" native parser/byte controls unchanged",error(vals["read"]) and error(vals["ui"]) and "structuredContent" not in vals["ui"]
                  and not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
            check(label+" native bounded metadata fallback",info_view(vals["info"])==info_expected(p,0,False))
            if label=="oversize":
                check("oversized exact byte refusal",all("file exceeds bounded read size" in text(vals[k]) for k in ("read","ui","batch")))
                check("oversized worker input refusal",worker(p.read_bytes(),"Metadata")["status"]=="Error")
        check("strict negatives preserve sources and alias",all(fingerprint(p)==v for p,v in negative_initial.items()) and os.readlink(alias)=="../outside.pdf")
        check("native recovery exact prior space anchor",read(warm)["content"]==[tblock(summary(warm,1)),tblock("<!-- Page: 1 -->\n   ")])

        import copy
        baseline=copy.deepcopy(report)
        report["baseline_native"]=baseline
        # Reuse actual same synthetic file paths/bytes and source identity.
        # Shut down only isolated baseline agent/server, not original.
        for process in reversed(procs[baseline_proc_count:]):
            if process.poll() is None:
                process.terminate()
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:process.kill();process.wait()
        BIN=CANDIDATE_BIN
        seq=0;session=None;protocol=init["protocolVersion"]
        server_log=bounded_logs(BIN/"server",["127.0.0.1:0",lab/"relay-candidate.db"],"isolated preview",{**env,"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent_log=bounded_logs(BIN/"agent",[base,root,"pdf-candidate-readonly","--state-dir",lab/"agent-candidate-state"],"Pairing code:",env)
        code=re.search(r"Pairing code: ([A-Z0-9]+)",agent_log).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        deadline=time.monotonic()+30;device=None
        while time.monotonic()<deadline:
            device=next((d["id"] for d in req("/devices")[1] if d["device_name"]=="pdf-candidate-readonly" and d["status"]=="online"),None)
            if device:break
            time.sleep(.05)
        assert device
        rpc("initialize",init)
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        def eligible(name,group,pg):
            return (group=="zero-ops" or name in ("empty-show.pdf","one-space.pdf","two-spaces.pdf")
                    or (group=="mixed" and pg in (1,3)))
        def expected_wire(before, name, group, pages, original_pages):
            expected=copy.deepcopy(before)
            if not any(eligible(name,group,pg) for pg in pages):return expected
            assert not error(expected) and len(pages)==len(original_pages)
            for pg,orig in zip(pages,original_pages):
                if eligible(name,group,pg):
                    assert orig=="\n"
                    prefix=f"<!-- Page: {pg} -->\n"
                    blocks=[blk for blk in expected["content"] if blk.get("type")=="text" and blk.get("text","").startswith(prefix)]
                    assert len(blocks)==1 and len(blocks[0]["text"][len(prefix):])<=2 and all(c==" " for c in blocks[0]["text"][len(prefix):]),blocks
                    blocks[0]["text"]=prefix+orig
            return expected
        def same_info(before,after):
            if error(before) or error(after):return before==after
            # The only nondeterminism from the same files is OS access
            # timestamps. Existing structural info_view validates UTC ISO.
            return info_view(before)==info_view(after)
        candidate_full={}
        for name,p in paths.items():
            case=CASES[name];n=len(case["pages"]);group=case["group"]
            rec=report["ordinary"][name]; prior=baseline["ordinary"][name]
            rec["candidate"]={}
            for sel,(args,pnums) in selections(n).items():
                r=read(p,keys=args);data=classify_public(p,n,pnums,r)
                old=prior["native"][sel]["wire"];orig=prior["original"][sel]["parsed"]["pages"]
                want=expected_wire(old,name,group,pnums,orig)
                rec["candidate"][sel]={"wire":r,"parsed":data}
                check(name+" candidate "+sel+" exact prior wire except proved blank bodies",r==want)
                if not data["error"]:
                    for pg,body,ref in zip(pnums,data["pages"],orig):
                        if eligible(name,group,pg):check(name+" candidate exact frozen eligible page "+str(pg),body==ref=="\n")
            candidate_full[name]=rec["candidate"]["full"]["parsed"]
            ui=read(p,ui=True);im=info(p)
            rec.update(candidate_ui=ui,candidate_info=im)
            check(name+" candidate exact UI prior wire except proved blank bodies",
                  ui==expected_wire(prior["native_ui"],name,group,list(range(1,n+1)),prior["original"]["full"]["parsed"]["pages"]))
            check(name+" candidate exact prior public info fields/structure",same_info(prior["native_info"],im))
            wm=worker(p.read_bytes(),"Metadata");wr=worker(p.read_bytes(),"Read",offset=0,length=n)
            rec.update(candidate_internal_metadata=wm,candidate_default_read=wr)
            check(name+" candidate exact default worker (URL) and internal metadata",
                  wm==prior["native_internal_metadata"] and wr==prior["native_default_read"])
            # Explicit worker representation is the exact locally selected
            # request, in addition to the real public dispatcher above.
            local=worker(p.read_bytes(),"Read",offset=0,length=n,presentation="LegacyLocal")
            rec["candidate_local_worker"]=local
            wire=rec["candidate"]["full"]["wire"]
            if not error(wire):
                check(name+" candidate typed local worker exact public body",
                      local=={"status":"Ok","result":{"content":[tblock(summary("URL",n)),*wire["content"][1:]]}})
            else:check(name+" candidate typed local worker prior refusal",local["status"]=="Error")
            check(name+" candidate source and permissions unchanged",fingerprint(p)==initial[p])
        cb=batch(batch_paths);report["candidate_batch"]=cb
        check("candidate batch exact page and images, proven blank only",not error(cb) and cb["content"]==expected_batch(batch_paths,candidate_full))
        for name,p in [("outside",outside),("outside-link",alias),("malformed",malformed),("oversize",oversize)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            report["negative"][name]["candidate"]=vals
            previous=baseline["negative"][name]
            check(name+" candidate refusal path exact prior read/UI/batch",all(vals[k]==previous[k] for k in ("read","ui","batch")))
            check(name+" candidate exact prior info",same_info(previous["info"],vals["info"]))
            if name=="oversize":
                check("candidate oversized exact worker input refusal",worker(p.read_bytes(),"Metadata")["status"]=="Error")
        check("candidate strict negatives preserve sources and alias",all(fingerprint(p)==v for p,v in negative_initial.items()) and os.readlink(alias)=="../outside.pdf")
        check("candidate recovery exact frozen one-space body",read(paths["one-space.pdf"])["content"]==[tblock(summary(paths["one-space.pdf"],1)),tblock("<!-- Page: 1 -->\n\n")])
        check("candidate recovery retains prior three-space control",read(warm)==baseline["ordinary"]["spaces.pdf"]["native"]["full"]["wire"])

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
