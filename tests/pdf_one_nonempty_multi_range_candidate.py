"""Original-first multi-page range with exactly one nonempty short page PDF baseline. Synthetic only; no product edit."""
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
OLD=json.loads(pathlib.Path(sys.argv[4]).read_text())
assert OLD["mode"]=="baseline" and OLD["native_reference"]=="7de547376aa18505c8ac93269f63087f561a8395"
assert OLD["original_commit"]=="f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
OLD_ROOT=str(pathlib.Path(OLD["warm"]["content"][0]["text"].removeprefix("PDF file: ").removesuffix(" (1 pages) \n")).parent.parent)
assert OLD_ROOT.startswith("/tmp/aic-pdf-short-range-baseline-")
NATIVE_REFERENCE=os.environ["AIC_REFERENCE_SHA"]
assert re.fullmatch(r"[0-9a-f]{40}",NATIVE_REFERENCE)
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
    return (hashlib.sha256(p.read_bytes()).hexdigest(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns, p.stat().st_dev, p.stat().st_ino)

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
def SIMPLE(s,x=72,y=700,size=12):
    return f"BT /F1 {size} Tf {x} {y} Td ".encode()+s+b" Tj ET"
def paragraph(lines,x=72,y=700,gap=16,gaps=None,xs=None,sizes=None,group="qualifier",**kwargs):
    gaps=[gap]*(len(lines)-1) if gaps is None else gaps
    ys=[y]
    for step in gaps:ys.append(ys[-1]-step)
    xs=[x]*len(lines) if xs is None else xs
    sizes=[12]*len(lines) if sizes is None else sizes
    assert len(lines)==len(ys)==len(xs)==len(sizes)
    return {"pages":[b"\n".join(SIMPLE(literal(line),xi,yi,si) for line,xi,yi,si in zip(lines,xs,ys,sizes))],
            "group":group,"raw":lines,"xs":xs,"ys":ys,"gaps":gaps,**kwargs}
# Explicit per-page geometry and shared font object for positives.
def range_case(page_specs,selected,**opts):
    pages=[p["pages"][0] for p in page_specs]
    return {"pages":pages,"page_specs":page_specs,"selected":selected,"rotate":0,
            "crop":[0,0,612,792],"group":"range",**opts}
def P(lines,gaps,**kw):return paragraph(lines,gaps=gaps,**kw)
# Only canonical one/two-line text selected from flat 2–3 page
# shared F1 PDFs; control siblings retain existing results.
A=P(["Alpha"],[])
B=P(["Gamma delta"],[])
C=P(["Alpha","beta"],[16])
D=P(["First word","second phrase"],[24])
BL={"pages":[b""],"raw":[]}
CASES={
    "phrase-prior.pdf":{"pages":[SIMPLE(b"(Alpha beta)")],"group":"prior","selected":[]},
    "token-first.pdf":range_case([A,BL],[1]),
    "token-middle.pdf":range_case([BL,A,BL],[2]),
    "phrase-tail.pdf":range_case([BL,B],[2]),
    "two-first.pdf":range_case([C,BL],[1]),
    "two-middle.pdf":range_case([BL,D,BL],[2]),
    "two-tail.pdf":range_case([A,C],[1,2]),
    "mixed-short.pdf":range_case([A,B,D],[1,2,3]),
    "gap-control.pdf":range_case([BL,P(["Alpha","beta"],[8]),BL],[]),
    "rotation-control.pdf":{**range_case([A,C,BL],[]),"rotate":90},
    "font-remap-control.pdf":range_case([A,C,BL],[],remap=True),
    "other-font-control.pdf":range_case([A,C,BL],[],extra_font_page=1),
    "image-control.pdf":{**range_case([BL,C,{"pages":[b"q 100 0 0 100 50 500 cm /Im Do Q"],"raw":[]}],[]),"image":True},
}
# Narrow stage50 scope: an explicit canonical 2–3 page document
# containing exactly one nonempty direct stream. Blank siblings MUST be
# literal zero-byte streams; the prior generator writes them verbatim.
SINGLE_NONEMPTY={"token-first.pdf","token-middle.pdf","phrase-tail.pdf","two-first.pdf","two-middle.pdf"}
def target_page(name,case,pnums):
    if name not in SINGLE_NONEMPTY or len(pnums)<2:
        return None
    nonempty=[i+1 for i,v in enumerate(case["pages"]) if v!=b""]
    assert len(nonempty)==1 and case["selected"]==nonempty
    return nonempty[0] if nonempty[0] in pnums else None
def pdf_bytes(case):
    streams=case["pages"]; count=len(streams)
    assert 1<=count<=3
    f=3+2*count
    extras=[]
    def extra(obj):
        extras.append(obj)
        return f+len(extras)-1
    enc=(b"/Encoding << /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [65 /B] >>"
         if case.get("remap") else b"/Encoding /WinAnsiEncoding")
    if "cmap" in case:
        data=(b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n"
              b"/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
              b"/CMapName /Synthetic def\n/CMapType 2 def\n"
              b"1 begincodespacerange\n<00> <FF>\nendcodespacerange\n"
              b"1 beginbfchar\n<41> <"+case["cmap"].encode()+b">\nendbfchar\n"
              b"endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend")
        uni=extra(content_stream(data))
        enc+=f" /ToUnicode {uni} 0 R".encode()
    font_name=case.get("font","Helvetica").encode("ascii")
    font=extra(b"<< /Type /Font /Subtype /Type1 /BaseFont /"+font_name+b" "+enc+b" >>")
    resources=f"/Font << /F1 {font} 0 R >>"
    alt_font=extra(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>") if case.get("extra_font_page") else None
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
    box=case.get("box",[0,0,612,792])
    media=" ".join(map(str,box))
    crop=case.get("crop")
    geometry=(f" /CropBox [{' '.join(map(str,crop))}]" if crop is not None else "")
    if "rotate" in case:geometry+=f" /Rotate {case['rotate']}"
    for i,data in enumerate(streams):
        if case.get("compress"):
            import zlib
            stream=content_stream(zlib.compress(data),b"/Filter /FlateDecode")
        else:
            stream=content_stream(data)
        page_resources=f"/Font << /F1 {alt_font} 0 R >>" if alt_font is not None and i+1==case["extra_font_page"] else resources
        objects.extend([(f"<< /Type /Page /Parent 2 0 R /MediaBox [{media}]{geometry} "
                         f"/Resources << {page_resources} >> /Contents {4+2*i} 0 R{annot} >>").encode(),stream])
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
        r.update(tail=({"offset":-1,"length":1},[n]),tail_long=({"offset":n-1,"length":9},[n]),two=({"offset":0,"length":2},[1,2]),zero=({"length":0},[]),past=({"offset":n,"length":1},[]))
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


def rebase(value,lab):
    if isinstance(value,str):return value.replace(OLD_ROOT,str(lab))
    if isinstance(value,list):return [rebase(x,lab) for x in value]
    if isinstance(value,dict):return {k:rebase(v,lab) for k,v in value.items()}
    return value

report={"mode":MODE,"original_commit":sha,"native_reference":NATIVE_REFERENCE,
        "ordinary":{},"negative":{}}
with tempfile.TemporaryDirectory(prefix="aic-pdf-short-range-baseline-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
    paths={};initial={}
    for name,case in CASES.items():
        p=root/name;make(p,pdf_bytes(case));paths[name]=p;initial[p]=fingerprint(p)
    outside=lab/"outside.pdf"
    make(outside,pdf_bytes({"pages":[SIMPLE(b"(OUTSIDE_SECRET_SYNTHETIC)")]}))
    alias=root/"outside-alias.pdf";alias.symlink_to("../outside.pdf")
    malformed=root/"malformed.pdf"
    make(malformed,b"%PDF-1.7\ninvalid synthetic PDF\n")
    oversize=root/"oversize.pdf";sample=paths["phrase-prior.pdf"].read_bytes()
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

        warm=paths["phrase-prior.pdf"]
        transient=("Error: Can't read phrase-prior.pdf yet: Desktop Commander is still "
                   "loading its PDF reading support (it starts right after launch). Try again in a few seconds.")
        deadline=time.monotonic()+30
        while True:
            result=read(warm,True)
            if not error(result):
                report["warm"]=result
                check("actual frozen Alpha beta previous exact phrase golden",
                      result["content"]==[tblock(summary(warm,1)),tblock("<!-- Page: 1 -->\nAlpha beta \n\n\n")])
                break
            assert text(result)==transient,result
            assert time.monotonic()<deadline,"frozen PDF readiness deadline"
            time.sleep(1)
        specs=[{"path":str(p),"selections":{key:v[1] for key,v in selections(len(CASES[name]["pages"])).items() if v[1]}}
               for name,p in paths.items()]
        assert len(specs)==13
        out=subprocess.run(["node",str(pathlib.Path(__file__).with_name("pdf_selected_range_probe.mjs")),str(UPSTREAM),json.dumps(specs)],
                           env={**env,"HOME":str(home)},timeout=180,capture_output=True,text=True)
        if out.returncode:
            print("ACTUAL_FROZEN_STAGE_PROBE_STDERR",out.stderr[-65536:],flush=True)
            print("ACTUAL_FROZEN_STAGE_PROBE_STDOUT",out.stdout[-16384:],flush=True)
            out.check_returncode()
        assert len(out.stdout)<4*1024*1024
        diagnostics=json.loads(next(line[len("AIC_PDF_MARKDOWN "):] for line in out.stdout.splitlines()
                                    if line.startswith("AIC_PDF_MARKDOWN ")))
        report["actual_frozen_diagnostics"]=diagnostics
        print("ACTUAL_FROZEN_STAGE_BODIES",json.dumps([
            (d["name"],{k:v["bodies"] for k,v in d["selections"].items()}) for d in diagnostics["fixtures"]
        ],ensure_ascii=False),flush=True)
        check("actual frozen package versions",diagnostics["versions"]=={"converter":"0.3.6","unpdf":"1.9.1","pdfjs":"6.4.299"})
        check("actual frozen fixture count",len(diagnostics["fixtures"])==len(paths))
        report["versions"]=diagnostics["versions"]
        original_full={};native_full={}
        for (name,p),diag in zip(paths.items(),diagnostics["fixtures"]):
            case=CASES[name];n=len(case["pages"])
            check(name+" exact fixture digest and physical page count",diag["name"]==name and diag["sha256"]==initial[p][0] and diag["pages"]==n)
            rec=report["ordinary"][name]={"group":case["group"],"source_sha":initial[p][0],"diagnostics":diag,"original":{},"native":{}}
            for sel,(args,pnums) in selections(n).items():
                r=read(p,True,keys=args);data=classify_public(p,n,pnums,r)
                rec["original"][sel]={"wire":r,"parsed":data}
                check(name+" "+sel+" independently rerun frozen wire equals exact49 evidence",r==rebase(OLD["ordinary"][name]["original"][sel]["wire"],lab))
                print("ACTUAL_FROZEN_PUBLIC",name,sel,json.dumps(r,ensure_ascii=False),flush=True)
                check(name+" "+sel+" exact public body and actual diagnostic",not data["error"] and "structuredContent" not in r and data["pages"]==(diag["selections"][sel]["bodies"] if pnums else []))
                if not pnums:continue
                stages=diag["selections"][sel]["stages"]
                check(name+" "+sel+" exact 12 stage order",len(stages)==12)
                target=target_page(name,case,pnums)
                if target is None:continue
                spec=case["page_specs"][target-1];lines=spec["raw"];gaps=spec["gaps"];count=len(lines)
                assert 1<=count<=2 and all(14<=g<=32 for g in gaps)
                by_stage={s["stage"]:s for s in stages}
                globals=by_stage["CalculateGlobalStats"]["globals"]
                print("ACTUAL_MULTI_STATS",name,sel,json.dumps(globals,ensure_ascii=False),flush=True)
                raw=diag["selections"][sel]["raw"]
                item=raw[pnums.index(target)]["items"]
                check(name+" "+sel+" only target actual raw text",len(raw)==len(pnums) and all(not r["items"] for j,r in enumerate(raw) if j!=pnums.index(target)))
                check(name+" "+sel+" exact actual target geometry/font height",len(item)==count and [i["text"] for i in item]==lines and [i["x"] for i in item]==spec["xs"] and [i["y"] for i in item]==spec["ys"] and all(i["height"]==12 and i["width"]>0 for i in item))
                check(name+" "+sel+" shared ordinary font stats",globals["mostUsedHeight"]==globals["maxHeight"]==12 and globals["mostUsedFont"]==globals["maxHeightFont"] and not globals["fontToFormats"])
                check(name+" "+sel+" actual distance",globals["mostUsedDistance"]==(gaps[0] if count==2 else "NaN"))
                new=" ".join(lines)+" \n\n\n";old="\n".join(lines)
                expected=[new if i==target else "\n" for i in pnums]
                check(name+" "+sel+" exact actual multi Markdown and blank siblings",data["pages"]==expected and data["images"]==[[] for _ in pnums])
                dr=len(new.encode())-len(old.encode());dw=len(json.dumps(tblock(new),separators=(",",":")).encode())-len(json.dumps(tblock(old),separators=(",",":")).encode())
                check(name+" "+sel+" exact nonshrinking measured growth",dr==4 and dw==8-count)
                rec["original"][sel]["delta"]={"raw":dr,"compact_json":dw}
            original_full[name]=rec["original"]["full"]["parsed"]
            ui=read(p,True,True);im=info(p,True);rec.update(original_ui=ui,original_info=im)
            check(name+" original UI exact full and metadata",not error(ui) and ui["content"]==rec["original"]["full"]["wire"]["content"] and info_view(im)==info_expected(p,n))
            check(name+" original source identity unchanged",fingerprint(p)==initial[p])
        batch_paths=[paths[x] for x in ("phrase-prior.pdf","token-middle.pdf","phrase-tail.pdf","two-middle.pdf","mixed-short.pdf","image-control.pdf")]
        over_limit_paths=list(paths.values())[:11]
        ob=batch(batch_paths,True);report["original_batch"]=ob
        check("actual original mixed batch exact",not error(ob) and ob["content"]==expected_batch(batch_paths,original_full))
        oo=batch(over_limit_paths,True);report["original_over_limit_batch"]=oo
        check("actual original eleven files accepted (native cap preserved)",not error(oo) and oo["content"]==expected_batch(over_limit_paths,original_full))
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
            case=CASES[name];n=len(case["pages"]);rec=report["ordinary"][name]
            check(name+" candidate exact same fixture bytes",rec["source_sha"]==OLD["ordinary"][name]["source_sha"])
            wm=worker(p.read_bytes(),"Metadata");wr=worker(p.read_bytes(),"Read",offset=0,length=n)
            rec.update(native_internal_metadata=wm,native_default_read=wr)
            check(name+" native internal metadata exact",wm=={"status":"Ok","result":{"isPdf":True,"totalPages":n}})
            assert wr["status"]=="Ok",wr
            default=classify_public("URL",n,list(range(1,n+1)),wr["result"])
            for sel,(args,pnums) in selections(n).items():
                r=read(p,keys=args);data=classify_public(p,n,pnums,r)
                rec["native"][sel]={"wire":r,"parsed":data}
                print("ACTUAL_NATIVE_PUBLIC",name,sel,json.dumps(r,ensure_ascii=False),flush=True)
                check(name+" "+sel+" native no UI metadata and exact page/image shape",not data["error"] and "structuredContent" not in r and data["images"]==[default["images"][i-1] for i in pnums])
                old=OLD["ordinary"][name]["native"][sel]
                ref=rec["original"][sel]
                target=target_page(name,case,pnums)
                if target is not None:
                    raw="\n".join(case["page_specs"][target-1]["raw"])
                    check(name+" "+sel+" old raw multi differs from frozen",old["parsed"]["pages"]==[raw if i==target else "\n" for i in pnums] and old["wire"]!=OLD["ordinary"][name]["original"][sel]["wire"])
                    check(name+" "+sel+" CANDIDATE exact full frozen multi range wire",r==ref["wire"])
                    dr=sum(len(s.encode()) for s in data["pages"])-sum(len(s.encode()) for s in old["parsed"]["pages"])
                    dw=len(json.dumps(r,separators=(",",":")).encode())-len(json.dumps(rebase(old["wire"],lab),separators=(",",":")).encode())
                    check(name+" "+sel+" CANDIDATE exact measured nonshrinking growth",{"raw":dr,"compact_json":dw}==ref["delta"])
                else:
                    check(name+" "+sel+" excluded exact old full wire",r==rebase(old["wire"],lab))
                if n>1 and len(pnums)==1 and pnums[0] in case["selected"]:
                    check(name+" "+sel+" prior stage49 single-range exact frozen wire",r==ref["wire"])
                if n>1 and len(pnums)>1:
                    check(name+" "+sel+" existing full/multi selection equals full legacy subset",
                          data["pages"]==[rec["native"]["full"]["parsed"]["pages"][i-1] for i in pnums])
                if not pnums:check(name+" "+sel+" existing empty selection exact",data["pages"]==[])
                explicit=worker(p.read_bytes(),"Read",offset=args.get("offset",0),length=args.get("length",1000),presentation="LegacyLocal")
                check(name+" "+sel+" typed local worker exact public payload",explicit=={"status":"Ok","result":{"content":[tblock(summary("URL",n)),*r["content"][1:]]}})
                default_selected=worker(p.read_bytes(),"Read",offset=args.get("offset",0),length=args.get("length",1000))
                assert default_selected["status"]=="Ok",default_selected
                dp=classify_public("URL",n,pnums,default_selected["result"])
                check(name+" "+sel+" default worker independent of legacy transformations",dp["pages"]==[default["pages"][i-1] for i in pnums] and dp["images"]==[default["images"][i-1] for i in pnums])
                check(name+" "+sel+" exact old default worker wire",default_selected==old["default_worker"])
                rec["native"][sel]["default_worker"]=default_selected
                ui=read(p,ui=True,keys=args)
                check(name+" "+sel+" UI exact public content and caller metadata",not error(ui) and ui["content"]==r["content"] and ui.get("structuredContent")==ui_meta(p))
                old_ui=rebase(old["ui"],lab)
                check(name+" "+sel+" UI exact old metadata and intended content",ui=={**old_ui,"content":r["content"]})
                rec["native"][sel]["ui"]=ui
            native_full[name]=rec["native"]["full"]["parsed"]
            im=info(p);rec["native_info"]=im
            check(name+" public native info exact",info_view(im)==info_expected(p,n))
            check(name+" native source identity/mode/mtime/bytes unchanged",fingerprint(p)==initial[p])
        nb=batch(batch_paths);report["native_batch"]=nb
        check("existing native mixed batch exact",not error(nb) and nb["content"]==expected_batch(batch_paths,native_full))
        expected_old=rebase(OLD["native_batch"],lab)
        for p in batch_paths:
            if target_page(p.name,CASES[p.name],list(range(1,len(CASES[p.name]["pages"])+1))) is None:
                continue
            header=tblock(f"\n--- {p} contents: ---\n")
            start=expected_old["content"].index(header)+1
            # Mixed batch emits page bodies without the public single-file Page
            # marker. Prove the complete old section, then replace only its
            # independently observed frozen target body, not sibling blocks.
            old_parsed=OLD["ordinary"][p.name]["native"]["full"]["parsed"]
            new_parsed=report["ordinary"][p.name]["original"]["full"]["parsed"]
            target=target_page(p.name,CASES[p.name],list(range(1,len(CASES[p.name]["pages"])+1)))
            assert old_parsed["images"]==new_parsed["images"]==[[] for _ in CASES[p.name]["pages"]]
            old_blocks=[tblock(body) for body in old_parsed["pages"]]
            new_blocks=[tblock(body) for body in new_parsed["pages"]]
            assert expected_old["content"][start:start+len(old_blocks)]==old_blocks
            assert len(old_blocks)==len(new_blocks)==len(CASES[p.name]["pages"])
            assert [i+1 for i,(old_block,new_block) in enumerate(zip(old_blocks,new_blocks)) if old_block!=new_block]==[target]
            expected_old["content"][start+target-1]=new_blocks[target-1]
        check("mixed batch exact old wire with only actual frozen target replacements",nb==expected_old)
        no=batch(over_limit_paths);report["native_over_limit_batch"]=no
        # Exact report observed in CI51848714902 artifact17872926569.
        check("exact stable native eleven-file preview cap exact refusal unchanged",
              no=={"content":[tblock("preview limit 10 files")],"isError":True})
        first_error=batch([outside,*over_limit_paths[:10]])
        report["native_cap_precedes_file_error"]=first_error
        check("eleven-file cap before outside per-file access",first_error==no and no==OLD["native_over_limit_batch"] and first_error==OLD["native_cap_precedes_file_error"])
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
        denied_target=root/"readonly-must-not-create.txt"
        denied=invoke("write_file",{"path":str(denied_target),"content":"synthetic read-only refusal"})
        report["negative"]["readonly_write"]=denied
        check("read-only device denies harmless synthetic create",error(denied) and not denied_target.exists())
        check("strict negatives preserve sources and alias",all(fingerprint(p)==v for p,v in negative_initial.items()) and os.readlink(alias)=="../outside.pdf")
        check("native recovery exact exact stable prior phrase body",read(warm)["content"]==[tblock(summary(warm,1)),tblock("<!-- Page: 1 -->\nAlpha beta \n\n\n")])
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
