"""Original-first canonical variable-leading paragraph PDF Markdown baseline. Synthetic only; no product edit."""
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
assert BASELINE_BIN!=CANDIDATE_BIN, "verified independent exact38/candidate binaries required"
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
CASES={
    "tie-low.pdf":paragraph(["Alpha","beta","Gamma"],gaps=[14,15]),
    "tie-high.pdf":paragraph(["i","l","a"],x=200,y=113,gaps=[31,32]),
    "mode-up.pdf":paragraph(["Alpha","beta","Gamma","delta"],gaps=[16,16,17]),
    "mode-middle.pdf":paragraph(["ABC def","ghi JKL","A b","c D"],gaps=[17,16,17]),
    "five-tie.pdf":paragraph(["i","l","a","b","c"],gaps=[14,15,14,15]),
    "wide-lower.pdf":paragraph(["Alpha beta","Gamma delta","Epsilon","zeta"],gaps=[14,22,22]),
    "half-boundary.pdf":paragraph(["Alpha","beta","Gamma","delta"],x=36,y=130,gaps=[16,32,32]),
    "six-interrupted.pdf":paragraph(["a","b","c","d","e","Final word"],gaps=[16,16,17,16,17]),
    "seven-interrupted.pdf":paragraph(["a","b","c","Next word","d","e","f"],gaps=[22,22,14,22,14,23]),
    "eight-max.pdf":paragraph(["W"*31+"a","a"+"W"*31,"b"+"W"*31,"W"*31+"c","d"+"W"*31,"W"*31+"e","f"+"W"*31,"W"*31+"g"],x=200,y=270,gaps=[31,32,31,32,31,32,31]),
    "half-minus-one.pdf":paragraph(["Alpha","beta","Gamma","delta"],gaps=[15,32,32],group="half-control"),
    "half-minus-two.pdf":paragraph(["Alpha","beta","Gamma","delta"],gaps=[14,32,32],group="half-control"),
    "modal-plus-two.pdf":paragraph(["Alpha","beta","Gamma","delta"],gaps=[16,16,18],group="split-control"),
    "tie-split.pdf":paragraph(["Alpha","beta","Gamma"],gaps=[16,18],group="split-control"),
    "below-gap-bound.pdf":paragraph(["Alpha","beta","Gamma"],gaps=[13,14],group="control"),
    "above-gap-bound.pdf":paragraph(["Alpha","beta","Gamma"],gaps=[32,33],group="control"),
    "reverse.pdf":paragraph(["Alpha","beta","Gamma"],y=684,gaps=[16,-16],group="control"),
    "indent.pdf":paragraph(["Alpha","beta","Gamma"],gaps=[14,15],xs=[72,88,72],group="control"),
    "heading.pdf":paragraph(["ALPHA","beta","Gamma"],gaps=[14,15],group="control"),
    "remap.pdf":paragraph(["Alpha","beta","Gamma"],gaps=[14,15],group="control",remap=True),
    "six-singletons.pdf":paragraph(["a","b","c","d","e","f"],gaps=[14,15,14,15,14],group="vertical"),
    "nine-lines.pdf":paragraph(["Alpha","beta","Gamma","delta","Epsilon","zeta","Eta","theta","Iota"],gaps=[14,15,14,15,14,15,14,15],group="control"),
    "uniform-prior.pdf":paragraph(["Alpha beta","Gamma delta","Epsilon"],group="uniform-prior"),
    "two-line-prior.pdf":{"pages":[SIMPLE(b"(Alpha)")+b"\n"+SIMPLE(b"(beta)",y=684)],"group":"two-line-prior"},
    "token-prior.pdf":{"pages":[SIMPLE(b"(Alpha)")],"group":"token-prior"},
    "phrase-prior.pdf":{"pages":[SIMPLE(b"(Alpha beta)")],"group":"phrase-prior"},
    "blank-prior.pdf":{"pages":[b"",SIMPLE(b"(  )"),SIMPLE(b"(   )")],"group":"blank-prior"},
    "multi-control.pdf":{"pages":[b"",SIMPLE(b"(Alpha)")+b"\n"+SIMPLE(b"(beta)",y=686)+b"\n"+SIMPLE(b"(Gamma)",y=671),
        b"q 100 0 0 100 50 500 cm /Im Do Q"],"group":"range","image":True},
}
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
        objects.extend([(f"<< /Type /Page /Parent 2 0 R /MediaBox [{media}]{geometry} "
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


report={"mode":MODE,"original_commit":sha,"native_reference":"ce9d54133494d3d51fac063f6654060e6b56ee5a",
        "ordinary":{},"negative":{}}
with tempfile.TemporaryDirectory(prefix="aic-pdf-variable-leading-baseline-") as td:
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
        out=subprocess.run(["node",str(pathlib.Path(__file__).with_name("pdf_variable_leading_probe.mjs")),str(UPSTREAM),json.dumps(specs)],
                           env={**env,"HOME":str(home)},check=True,timeout=180,capture_output=True,text=True)
        assert len(out.stdout)<4*1024*1024
        diagnostics=json.loads(next(line[len("AIC_PDF_MARKDOWN "):] for line in out.stdout.splitlines()
                                    if line.startswith("AIC_PDF_MARKDOWN ")))
        check("actual frozen package versions",diagnostics["versions"]=={"converter":"0.3.6","unpdf":"1.9.1","pdfjs":"6.4.299"})
        check("actual frozen fixture count",len(diagnostics["fixtures"])==len(paths))
        report["versions"]=diagnostics["versions"]
        # Save actual bounded diagnostics for both excluded controls even if
        # the first assertion fails; do not infer the later fixture result.
        report["half_control_diagnostics"]={d["name"]:d for d in diagnostics["fixtures"] if d["name"] in ("half-minus-one.pdf","half-minus-two.pdf")}
        original_full={};native_full={};qualifier_count=0
        for (name,p),diag in zip(paths.items(),diagnostics["fixtures"]):
            case=CASES[name];n=len(case["pages"]);group=case["group"]
            check(name+" exact fixture digest and physical page count",
                  diag["name"]==name and diag["sha256"]==initial[p][0] and diag["pages"]==n)
            rec=report["ordinary"][name]={"group":group,"source_sha":initial[p][0],"diagnostics":diag,"original":{},"native":{}}
            for sel,(args,pnums) in selections(n).items():
                r=read(p,True,keys=args);data=classify_public(p,n,pnums,r)
                rec["original"][sel]={"wire":r,"parsed":data}
                check(name+" actual frozen "+sel+" exact public body and diagnostic parser output",
                      not data["error"] and "structuredContent" not in r and
                      data["pages"]==(diag["selections"][sel]["bodies"] if pnums else []))
                if pnums:
                    stages=diag["selections"][sel]["stages"]
                    check(name+" "+sel+" exact 12 actual converter diagnostic stages",len(stages)==12)
                if group=="qualifier":
                    assert sel=="full" and n==1
                    lines=case["raw"]
                    count=len(lines)
                    assert 3<=count<=8
                    for token in lines:
                        assert 1<=len(token.encode("ascii"))<=32 and re.fullmatch(r"[A-Za-z]+(?: [A-Za-z]+)*",token) and any(c.islower() for c in token),token
                    assert len(set(case["xs"]))==1 and len(set(case["gaps"]))>1
                    gaps=case["gaps"]
                    gap=min(set(gaps),key=lambda g:(-gaps.count(g),g))
                    assert all(14<=g<=32 and 2*g>=gap and g<=gap+1 for g in gaps)
                    singleton_run=0
                    for line in lines:
                        singleton_run=singleton_run+1 if len(line)==1 else 0
                        assert singleton_run<=5
                    raw=diag["selections"][sel]["raw"]
                    check(name+" actual raw item count, text, exact geometry and height",
                          len(raw)==1 and len(raw[0]["items"])==count and
                          [i["text"] for i in raw[0]["items"]]==lines and
                          [i["x"] for i in raw[0]["items"]]==case["xs"] and
                          [i["y"] for i in raw[0]["items"]]==case["ys"] and
                          all(i["height"]==12 and i["width"]>0 for i in raw[0]["items"]))
                    by_stage={s["stage"]:s for s in stages}
                    globals=by_stage["CalculateGlobalStats"]["globals"]
                    check(name+" exact actual global text height and modal line distance",
                          globals["mostUsedHeight"]==12 and globals["mostUsedDistance"]==gap)
                    for stage in ("CompactLines","RemoveRepetitiveElements","VerticalToHorizontal","DetectTOC","DetectHeaders","DetectListItems"):
                        rows=by_stage[stage]["pages"]
                        check(name+" actual "+stage+" exact ordinary lines preserved",
                              len(rows)==1 and len(rows[0]["items"])==count and
                              [" ".join(w["string"] for w in i["words"]) for i in rows[0]["items"]]==lines and
                              all(i.get("type") is None for i in rows[0]["items"]))
                    gathered=by_stage["GatherBlocks"]["pages"]
                    check(name+" actual GatherBlocks one block of all ordinary lines",
                          len(gathered)==1 and len(gathered[0]["items"])==1 and
                          len(gathered[0]["items"][0]["items"])==count)
                    blocks=by_stage["ToTextBlocks"]["pages"]
                    check(name+" source-backed qualifier one untyped paragraph (not heading/list/code)",
                          len(blocks)==1 and blocks[0]["items"]==[{"text":"\n".join(lines)+"\n","category":"Unknown"}])
                    old="\n".join(lines)
                    new=" ".join(lines)+" \n\n\n"
                    check(name+" actual frozen qualifier exact multi-line Markdown",
                          data["pages"]==[new] and data["images"]==[[]])
                    check(name+" exact old-to-new UTF8 raw +4 and compact JSON 8-N (nonshrinking)",
                          len(new.encode())-len(old.encode())==4 and
                          len(json.dumps(tblock(new),separators=(",",":")).encode())-
                          len(json.dumps(tblock(old),separators=(",",":")).encode())==8-count)
                    qualifier_count+=1
                if group in ("half-control","split-control"):
                    # Actual stage control proving why the exact bounds matter.
                    lines=case["raw"]
                    by_stage={s["stage"]:s for s in stages}
                    modal=min(set(case["gaps"]),key=lambda g:(-case["gaps"].count(g),g))
                    check(name+" actual frozen modal tie and raw geometry",
                          by_stage["CalculateGlobalStats"]["globals"]["mostUsedDistance"]==modal and
                          [i["text"] for i in diag["selections"][sel]["raw"][0]["items"]]==lines)
                    compact=by_stage["CompactLines"]["pages"][0]["items"]
                    gathered=by_stage["GatherBlocks"]["pages"][0]["items"]
                    if group=="half-control":
                        # CompactLines keeps two removed originals for visualization
                        # and appends their merged item. Its completeTransform
                        # removes those originals before RemoveRepetitiveElements.
                        # The first control was observed in CI 51846192935; the
                        # second must independently pass this same real stage proof.
                        def row_text(rows):
                            return [" ".join(w["string"] for w in row["words"]) for row in rows]
                        cleaned=by_stage["RemoveRepetitiveElements"]["pages"][0]["items"]
                        check(name+" actual CompactLines retains removed originals and merged item",
                              row_text(compact)==["Alpha","beta","Alphabeta","Gamma","delta"])
                        check(name+" actual completion removes original pair before downstream stage",
                              row_text(cleaned)==["Alphabeta","Gamma","delta"])
                        check(name+" actual GatherBlocks split merged line and remaining two lines",
                              [row_text(block["items"]) for block in gathered]==[["Alphabeta"],["Gamma","delta"]])
                        check(name+" actual downstream Unknown blocks and public output diverge from canonical flatten",
                              by_stage["ToTextBlocks"]["pages"][0]["items"]==[
                                  {"text":"Alphabeta\n","category":"Unknown"},
                                  {"text":"Gamma\ndelta\n","category":"Unknown"}] and
                              data["pages"]==["Alphabeta \n\nGamma delta \n\n\n"])
                    else:
                        check(name+" actual compact-lines retained but GatherBlocks splits above modal+1",len(compact)==len(lines) and len(gathered)>1)
                if name=="nine-lines.pdf":
                    old="\n".join(case["raw"]);new=" ".join(case["raw"])+" \n\n\n"
                    check(name+" actual original nine lines would shrink compact JSON by one (excluded)",
                          data["pages"]==[new] and len(json.dumps(tblock(new),separators=(",",":")).encode())-
                          len(json.dumps(tblock(old),separators=(",",":")).encode())==-1)
                if group=="vertical":
                    stages=diag["selections"][sel]["stages"]
                    compact=next(s for s in stages if s["stage"]=="CompactLines")["pages"]
                    vertical=next(s for s in stages if s["stage"]=="VerticalToHorizontal")["pages"]
                    check(name+" actual vertical singleton stage differs from ordinary untyped lines",
                          compact!=vertical and len(compact[0]["items"])==len(case["raw"]))
                if group=="uniform-prior":
                    check(name+" original prior uniform exact paragraph",data["pages"]==["Alpha beta Gamma delta Epsilon \n\n\n"])
                if group=="two-line-prior":
                    check(name+" original prior two-line exact paragraph",data["pages"]==["Alpha beta \n\n\n"])
                if group=="token-prior":
                    check(name+" original prior token exact paragraph",data["pages"]==["Alpha \n\n\n"])
                if group=="phrase-prior":
                    check(name+" original prior phrase exact paragraph",data["pages"]==["Alpha beta \n\n\n"])
                if group=="blank-prior":
                    check(name+" original blank pages retain exact LF",data["pages"]==["\n"]*len(pnums) and not any(data["images"]))
            original_full[name]=rec["original"]["full"]["parsed"]
            ui=read(p,True,True);im=info(p,True)
            rec.update(original_ui=ui,original_info=im)
            check(name+" original UI exact full public content",
                  not error(ui) and ui["content"]==rec["original"]["full"]["wire"]["content"] and
                  ("structuredContent" not in ui or ui["structuredContent"]==ui_meta(p)))
            check(name+" original public metadata exact",info_view(im)==info_expected(p,n))
            check(name+" original preserves source bytes/mode/mtime",fingerprint(p)==initial[p])
        check("all ten source-backed qualifying paragraphs actually proved",qualifier_count==10)
        check("mixed three-page control has actual frozen image",len(original_full["multi-control.pdf"]["images"][2])==1)
        # Native preview has an existing ten-file cap. Preserve both
        # mixed groups and all ten actual qualifying pages in bounded calls.
        batch_paths=[paths[x] for x in ("tie-low.pdf","eight-max.pdf","nine-lines.pdf","half-minus-one.pdf","modal-plus-two.pdf","multi-control.pdf")]
        prior_batch_paths=[paths[x] for x in ("uniform-prior.pdf","token-prior.pdf","phrase-prior.pdf","two-line-prior.pdf","blank-prior.pdf")]
        qualifier_batch_paths=[p for name,p in paths.items() if CASES[name]["group"]=="qualifier"]
        over_limit_paths=batch_paths+prior_batch_paths
        assert len(batch_paths)==6 and len(prior_batch_paths)==5 and len(qualifier_batch_paths)==10 and len(over_limit_paths)==11
        ob=batch(batch_paths,True);report["original_batch"]=ob
        check("actual frozen mixed batch exact physical text/images without page comments",
              not error(ob) and ob["content"]==expected_batch(batch_paths,original_full))
        op=batch(prior_batch_paths,True);report["original_prior_batch"]=op
        check("actual frozen prior-control batch exact physical text/images without page comments",
              not error(op) and op["content"]==expected_batch(prior_batch_paths,original_full))
        ob2=batch(qualifier_batch_paths,True);report["original_qualifier_batch"]=ob2
        check("actual original all ten qualifying paragraphs batch exact",not error(ob2) and ob2["content"]==expected_batch(qualifier_batch_paths,original_full))
        oo=batch(over_limit_paths,True);report["original_over_limit_batch"]=oo
        check("actual frozen eleven-file batch accepts all original body blocks (existing native cap differs)",
              not error(oo) and oo["content"]==expected_batch(over_limit_paths,original_full))
        print("PASS all actual original-first variable-leading paragraph gates",flush=True)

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
            wm=worker(p.read_bytes(),"Metadata");wr=worker(p.read_bytes(),"Read",offset=0,length=n)
            rec.update(native_internal_metadata=wm,native_default_read=wr)
            check(name+" native internal metadata exact",wm=={"status":"Ok","result":{"isPdf":True,"totalPages":n}})
            if wr["status"]=="Ok":
                default=classify_public("URL",n,list(range(1,n+1)),wr["result"])
            else:
                default={"error":True,"pages":[],"images":[]}
            rec["native_default_parsed"]=default
            for sel,(args,pnums) in selections(n).items():
                r=read(p,keys=args);data=classify_public(p,n,pnums,r)
                ref=rec["original"][sel]["parsed"]
                rec["native"][sel]={"wire":r,"parsed":data,"page_text_equal":not data["error"] and data["pages"]==ref["pages"]}
                if not data["error"]:
                    check(name+" native "+sel+" exact normal no UI metadata","structuredContent" not in r)
                    if not default["error"]:
                        expected=[default["pages"][i-1] for i in pnums]
                        if group=="blank-prior":
                            expected=["\n" if i in (1,2) else "   " for i in pnums]
                        elif group=="uniform-prior":
                            expected=["Alpha beta Gamma delta Epsilon \n\n\n"]
                        elif group=="two-line-prior":
                            expected=["Alpha beta \n\n\n"]
                        elif group=="phrase-prior":
                            expected=["Alpha beta \n\n\n"]
                        elif group=="token-prior":
                            expected=["Alpha \n\n\n"]
                        check(name+" native "+sel+" exact existing local vs default worker page/image behavior",
                              data["pages"]==expected and data["images"]==[default["images"][i-1] for i in pnums])
                if group=="qualifier":
                    check(name+" final38 native exact raw multi-line prerequisite and known Markdown gap",
                          not data["error"] and data["pages"]==["\n".join(case["raw"])] and data["pages"]!=ref["pages"])
                if group in ("half-control","split-control","vertical") or name=="nine-lines.pdf":
                    check(name+" excluded control exact current native raw line bodies",
                          not data["error"] and data["pages"]==["\n".join(case["raw"])])
                if group=="range":
                    check(name+" mixed range remains unchanged",not data["error"])
                print("OBSERVE",name,group,sel,json.dumps({"original":ref["pages"],"native":data["pages"],"native_error":data["error"],"native_image_count":sum(map(len,data["images"]))},ensure_ascii=False),flush=True)
            native_full[name]=rec["native"]["full"]["parsed"]
            full=rec["native"]["full"]["wire"]
            ui=read(p,ui=True);im=info(p)
            rec.update(native_ui=ui,native_info=im)
            if not error(full):
                check(name+" native UI exact prior content and caller metadata",
                      not error(ui) and ui["content"]==full["content"] and ui.get("structuredContent")==ui_meta(p))
                check(name+" native public info exact fields/permissions",info_view(im)==info_expected(p,n))
            else:
                check(name+" native read refusal reflected in UI",error(ui) and "structuredContent" not in ui)
            explicit=worker(p.read_bytes(),"Read",offset=0,length=n,presentation="LegacyLocal")
            rec["native_local_worker"]=explicit
            if not error(full):
                expected=[tblock(summary("URL",n)),*full["content"][1:]]
                check(name+" native local typed worker exact public payload",
                      explicit=={"status":"Ok","result":{"content":expected}} and wr["status"]=="Ok")
            else:
                check(name+" native local worker refusal",explicit["status"]=="Error")
            if group=="token-prior":
                check(name+" existing stage33 token local and default exact values",
                      native_full[name]["pages"]==["Alpha \n\n\n"] and default["pages"]==["Alpha"])
            if group=="uniform-prior":
                check(name+" existing stage38 uniform local and default exact values",
                      native_full[name]["pages"]==["Alpha beta Gamma delta Epsilon \n\n\n"] and default["pages"]==["Alpha beta\nGamma delta\nEpsilon"])
            if group=="two-line-prior":
                check(name+" existing stage36 two-line local and default exact values",
                      native_full[name]["pages"]==["Alpha beta \n\n\n"] and default["pages"]==["Alpha\nbeta"])
            if group=="phrase-prior":
                check(name+" existing stage34 phrase local and default exact values",
                      native_full[name]["pages"]==["Alpha beta \n\n\n"] and default["pages"]==["Alpha beta"])
            if group=="range":
                check(name+" default worker exact historical blank values",
                      not default["error"] and default["pages"][0]=="")
            if group=="blank-prior":
                check(name+" default worker exact stage32 historical blank values",
                      not default["error"] and default["pages"]==["","  ","   "])
            check(name+" native preserves source bytes/mode/mtime",fingerprint(p)==initial[p])
        check("mixed native actual one image preserved",not native_full["multi-control.pdf"]["error"] and len(native_full["multi-control.pdf"]["images"][2])==1)
        nb=batch(batch_paths);report["native_batch"]=nb
        check("final38 native mixed batch exact public text/images without comments",
              not error(nb) and nb["content"]==expected_batch(batch_paths,native_full))
        np=batch(prior_batch_paths);report["native_prior_batch"]=np
        check("final38 native prior-control batch exact public text/images without comments",
              not error(np) and np["content"]==expected_batch(prior_batch_paths,native_full))
        nb2=batch(qualifier_batch_paths);report["native_qualifier_batch"]=nb2
        check("final38 native all ten qualifying paragraphs batch exact",not error(nb2) and nb2["content"]==expected_batch(qualifier_batch_paths,native_full))
        no=batch(over_limit_paths);report["native_over_limit_batch"]=no
        # Exact report observed in CI51848714902 artifact17872926569.
        check("final38 native eleven-file preview cap exact refusal unchanged",
              no=={"content":[tblock("preview limit 10 files")],"isError":True})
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
        check("native recovery exact final38 prior phrase body",read(warm)["content"]==[tblock(summary(warm,1)),tblock("<!-- Page: 1 -->\nAlpha beta \n\n\n")])
        import copy
        baseline=copy.deepcopy(report)
        report["baseline_native"]=baseline
        # Reuse the exact same physical synthetic paths and source bytes.
        for process in reversed(procs[baseline_proc_count:]):
            if process.poll() is None:
                process.terminate()
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:process.kill();process.wait()
        BIN=CANDIDATE_BIN
        seq=0;session=None;protocol=init["protocolVersion"]
        server_log=bounded_logs(BIN/"server",["127.0.0.1:0",lab/"relay-candidate.db"],"isolated preview",{**env,"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent_log=bounded_logs(BIN/"agent",[base,root,"pdf-variable-leading-candidate","--state-dir",lab/"agent-candidate-state"],"Pairing code:",env)
        code=re.search(r"Pairing code: ([A-Z0-9]+)",agent_log).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        deadline=time.monotonic()+30;device=None
        while time.monotonic()<deadline:
            device=next((d["id"] for d in req("/devices")[1] if d["device_name"]=="pdf-variable-leading-candidate" and d["status"]=="online"),None)
            if device:break
            time.sleep(.05)
        assert device
        rpc("initialize",init)
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        def expected_wire(before,case,page_numbers,original_pages):
            expected=copy.deepcopy(before)
            if case["group"]!="qualifier" or page_numbers!=[1]:return expected
            raw="\n".join(case["raw"])
            assert len(original_pages)==1 and original_pages[0]==" ".join(case["raw"])+" \n\n\n"
            assert not error(expected) and len(expected["content"])==2
            assert expected["content"][1]==tblock("<!-- Page: 1 -->\n"+raw),expected
            expected["content"][1]=tblock("<!-- Page: 1 -->\n"+original_pages[0])
            return expected
        def same_info(before,after):
            if error(before) or error(after):return before==after
            # Existing info_view validates ISO UTC timestamps and normalizes
            # only those OS-generated time fields, never content strings.
            return info_view(before)==info_view(after)
        candidate_full={}
        for name,p in paths.items():
            case=CASES[name];n=len(case["pages"]);group=case["group"]
            rec=report["ordinary"][name];prior=baseline["ordinary"][name]
            rec["candidate"]={}
            for sel,(args,pnums) in selections(n).items():
                result=read(p,keys=args);data=classify_public(p,n,pnums,result)
                old=prior["native"][sel]["wire"];orig=prior["original"][sel]["parsed"]["pages"]
                rec["candidate"][sel]={"wire":result,"parsed":data}
                check(name+" candidate "+sel+" exact old wire except ten proven canonical variable-leading bodies",
                      result==expected_wire(old,case,pnums,orig))
                if group=="qualifier":
                    check(name+" candidate exact actual frozen qualifying Markdown",data["pages"]==orig)
                    check(name+" candidate public wire exact compact JSON growth 8-N",
                          len(json.dumps(result,separators=(",",":")).encode())-
                          len(json.dumps(old,separators=(",",":")).encode())==8-len(case["raw"]))
            candidate_full[name]=rec["candidate"]["full"]["parsed"]
            ui=read(p,ui=True);im=info(p)
            rec.update(candidate_ui=ui,candidate_info=im)
            check(name+" candidate exact UI old wire except proven multi-line bodies",
                  ui==expected_wire(prior["native_ui"],case,list(range(1,n+1)),prior["original"]["full"]["parsed"]["pages"]))
            check(name+" candidate exact prior public info",same_info(prior["native_info"],im))
            wm=worker(p.read_bytes(),"Metadata")
            wr=worker(p.read_bytes(),"Read",offset=0,length=n)
            rec.update(candidate_internal_metadata=wm,candidate_default_read=wr)
            check(name+" candidate exact old default worker (URL) and metadata",
                  wm==prior["native_internal_metadata"] and wr==prior["native_default_read"])
            local=worker(p.read_bytes(),"Read",offset=0,length=n,presentation="LegacyLocal")
            rec["candidate_local_worker"]=local
            if group!="qualifier":
                check(name+" candidate entire typed local worker control unchanged",local==prior["native_local_worker"])
            wire=rec["candidate"]["full"]["wire"]
            if not error(wire):
                check(name+" candidate typed local worker exact public body/images",
                      local=={"status":"Ok","result":{"content":[tblock(summary("URL",n)),*wire["content"][1:]]}})
            else:check(name+" candidate typed local worker prior refusal",local["status"]=="Error")
            check(name+" candidate source bytes/mode/mtime unchanged",fingerprint(p)==initial[p])
        cb=batch(batch_paths);report["candidate_batch"]=cb
        check("candidate batch exact previous body except proven ten variable-leading paragraphs",
              not error(cb) and cb["content"]==expected_batch(batch_paths,candidate_full))
        cp=batch(prior_batch_paths);report["candidate_prior_batch"]=cp
        check("candidate prior-control batch exact unchanged old wire",cp==baseline["native_prior_batch"] and cp["content"]==expected_batch(prior_batch_paths,candidate_full))
        cb2=batch(qualifier_batch_paths);report["candidate_qualifier_batch"]=cb2
        check("candidate all ten qualifiers batch exact",
              not error(cb2) and cb2["content"]==expected_batch(qualifier_batch_paths,candidate_full))
        check("candidate qualifier batch exact frozen original content",cb2["content"]==baseline["original_qualifier_batch"]["content"])
        check("candidate qualifier batch exact old compact JSON growth sum(8-N)",
              len(json.dumps(cb2,separators=(",",":")).encode())-
              len(json.dumps(baseline["native_qualifier_batch"],separators=(",",":")).encode())==sum(8-len(case["raw"]) for case in CASES.values() if case["group"]=="qualifier"))
        co=batch(over_limit_paths);report["candidate_over_limit_batch"]=co
        check("candidate exact unchanged eleven-file native preview cap refusal",
              co==baseline["native_over_limit_batch"]=={"content":[tblock("preview limit 10 files")],"isError":True})
        for name,p in [("outside",outside),("outside-link",alias),("malformed",malformed),("oversize",oversize)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            report["negative"][name]["candidate"]=vals
            previous=baseline["negative"][name]
            check(name+" candidate exact prior read/UI/batch refusals",all(vals[k]==previous[k] for k in ("read","ui","batch")))
            check(name+" candidate exact prior refusal info",same_info(previous["info"],vals["info"]))
            if name=="oversize":
                check("candidate oversized exact worker input refusal",worker(p.read_bytes(),"Metadata")["status"]=="Error")
        check("candidate strict negatives preserve sources and alias",all(fingerprint(p)==v for p,v in negative_initial.items()) and os.readlink(alias)=="../outside.pdf")
        check("candidate recovery exact frozen Alpha beta paragraph",read(warm)["content"]==[tblock(summary(warm,1)),tblock("<!-- Page: 1 -->\nAlpha beta \n\n\n")])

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
