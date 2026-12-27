"""Original-first public MCP PDF Form XObject text baseline. Synthetic files only; no product changes."""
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




MAX_BYTES=1024*1024
import zlib

class PdfFixture:
    def __init__(self):
        self.objects=[None,None] # Catalog and Pages reserved.
        self.pages=[]
    def reserve(self):self.objects.append(None);return len(self.objects)
    def set(self,n,body):assert self.objects[n-1] is None;self.objects[n-1]=body
    def add(self,body):
        n=self.reserve();self.set(n,body);return n
    def font(self,base=b"Helvetica",encoding=True):
        return self.add(b"<< /Type /Font /Subtype /Type1 /BaseFont /"+base+(b" /Encoding /WinAnsiEncoding" if encoding else b"")+b" >>")
    def resources(self,fonts=None,xobjects=None):
        def entries(items): return b" ".join(b"/"+k.encode()+b" "+str(v).encode()+b" 0 R" for k,v in items.items())
        return (b"<< "+(b"/Font << "+entries(fonts)+b" >> " if fonts else b"")+
                (b"/XObject << "+entries(xobjects)+b" >> " if xobjects else b"")+b">>")
    def form(self,payload,resources,bbox=b"[0 0 612 792]",compressed=False,ref=None,invalid_filter=False):
        n=ref or self.reserve()
        extra=b"/Type /XObject /Subtype /Form /BBox "+bbox+b" /Resources "+resources
        if compressed:
            payload=zlib.compress(payload);extra+=b" /Filter /FlateDecode"
        if invalid_filter:extra+=b" /Filter /FlateDecode"
        self.set(n,content_stream(payload,extra))
        return n
    def page(self,payload,resources):
        p=self.reserve();content=self.add(content_stream(payload))
        self.set(p,b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources "+resources+b" /Contents "+str(content).encode()+b" 0 R >>")
        self.pages.append(p)
    def data(self):
        self.set(1,b"<< /Type /Catalog /Pages 2 0 R >>")
        self.set(2,(f"<< /Type /Pages /Kids [{' '.join(f'{p} 0 R' for p in self.pages)}] /Count {len(self.pages)} >>").encode())
        return serialize(self.objects)

def serialize(objects):
    data=bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n");offsets=[0]
    for i,obj in enumerate(objects,1):
        assert obj is not None
        offsets.append(len(data));data.extend(f"{i} 0 obj\n".encode()+obj+b"\nendobj\n")
    xref=len(data);data.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:data.extend(f"{off:010d} 00000 n \n".encode())
    data.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    assert len(data)<65536
    return bytes(data)

def run_text(text,x=72,y=700,size=12,font="F1"):
    return f"BT /{font} {size} Tf {x} {y} Td ".encode()+literal(text)+b" Tj ET"
def form_only(p,xobjects,ops=b"q /Fm Do Q"):
    p.page(ops,p.resources(xobjects=xobjects))
def standard_form():
    # Byte-for-byte legacy form.pdf anchor from tests/pdf_blank_native.py.
    font=b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    fm=content_stream(b"BT /F1 12 Tf 72 700 Td (Nested form text) Tj ET",
        b"/Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >>")
    return serialize([b"<< /Type /Catalog /Pages 2 0 R >>",b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> /XObject << /Fm 6 0 R >> >> /Contents 4 0 R >>",
        content_stream(b"q /Fm Do Q"),font,fm])

def make_cases():
    cases={}
    def add(name,p,n=1,group="control",marker=None):
        cases[name]={"bytes":p.data(),"pages":n,"group":group,"marker":marker}
    cases["form.pdf"]={"bytes":standard_form(),"pages":1,"group":"anchor","marker":"Nested form text"}
    p=PdfFixture();f=p.font();p.page(run_text("Direct page content"),p.resources({"F1":f}))
    add("direct.pdf",p,marker="Direct page content")
    p=PdfFixture();f=p.font();fm=p.form(run_text("Template report header",y=700,size=18)+b"\n"+run_text("Total requests: 1234",y=665)+b"\n"+run_text("Service status: normal",y=647),p.resources({"F1":f}),compressed=True)
    form_only(p,{"Fm":fm});add("flat-report.pdf",p,group="pure-form",marker="Total requests: 1234")
    p=PdfFixture();f=p.font();inner=p.form(run_text("Nested service metrics",font="Body")+b"\n"+run_text("Completed jobs: 42",y=680,font="Body"),p.resources({"Body":f}),compressed=True)
    outer=p.form(b"q 1 0 0 1 20 -30 cm /Leaf Do Q",p.resources(xobjects={"Leaf":inner}))
    form_only(p,{"Fm":outer});add("nested.pdf",p,group="pure-form",marker="Completed jobs: 42")
    p=PdfFixture();f=p.font();fm=p.form(run_text("Repeated template entry"),p.resources({"F1":f}))
    form_only(p,{"Fm":fm},b"q /Fm Do Q q 1 0 0 1 0 -100 cm /Fm Do Q")
    add("repeated.pdf",p,group="pure-form",marker="Repeated template entry")
    p=PdfFixture();f=p.font();symbol=p.font(b"Symbol",False)
    fm=p.form(run_text("Private font resource scope"),p.resources({"F1":f}))
    p.page(b"q /Fm Do Q",p.resources({"F1":symbol},{"Fm":fm}))
    add("resource-scope.pdf",p,group="pure-form",marker="Private font resource scope")
    p=PdfFixture();f=p.font();used=p.form(run_text("Invoked form label"),p.resources({"F1":f}))
    unused=p.form(run_text("UNINVOKED_FORM_SENTINEL_SYNTHETIC"),p.resources({"F1":f}))
    form_only(p,{"Fm":used,"Unused":unused})
    add("invoked-vs-unused.pdf",p,group="pure-form",marker="Invoked form label")
    p=PdfFixture();f=p.font();unused=p.form(run_text("UNINVOKED_FORM_SENTINEL_SYNTHETIC"),p.resources({"F1":f}))
    p.page(run_text("Visible page without form"),p.resources({"F1":f},{"Unused":unused}))
    add("unused-only.pdf",p,marker="Visible page without form")
    p=PdfFixture();f=p.font();fm=p.form(run_text("Embedded middle form",y=660),p.resources({"F1":f}))
    p.page(run_text("Direct heading")+b"\nq /Fm Do Q\n"+run_text("Direct footer",y=600),p.resources({"F1":f},{"Fm":fm}))
    add("direct-mixed.pdf",p,marker="Embedded middle form")
    p=PdfFixture();f=p.font();fm=p.form(run_text("CLIPPED_SYNTHETIC_CONTROL",y=700),p.resources({"F1":f}),bbox=b"[0 0 10 10]")
    form_only(p,{"Fm":fm});add("clipped.pdf",p,group="visibility-control")
    p=PdfFixture();f=p.font();fm=p.form(b"BT /F1 12 Tf 3 Tr 72 700 Td (INVISIBLE_SYNTHETIC_CONTROL) Tj ET",p.resources({"F1":f}))
    form_only(p,{"Fm":fm});add("invisible.pdf",p,group="visibility-control")
    p=PdfFixture();f=p.font();fm=p.form(run_text("Selected middle form text"),p.resources({"F1":f}))
    p.page(run_text("Selected first direct page"),p.resources({"F1":f}))
    form_only(p,{"Fm":fm})
    p.page(run_text("Selected last direct page"),p.resources({"F1":f},{"Unused":fm}))
    add("selected.pdf",p,n=3,group="range",marker="Selected middle form text")
    p=PdfFixture();f=p.font()
    im=p.add(content_stream(bytes([255,0,0,0,255,0,0,0,255,255,255,255]),b"/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8"))
    fm=p.form(run_text("Form with actual image")+b"\nq 100 0 0 100 50 500 cm /Im Do Q",p.resources({"F1":f},{"Im":im}))
    form_only(p,{"Fm":fm});add("form-image.pdf",p,marker="Form with actual image")
    return cases

def make_native_controls():
    controls={}
    p=PdfFixture();f=p.font();fm=p.form(run_text("UNINVOKED_FORM_SENTINEL_SYNTHETIC"),p.resources({"F1":f}))
    form_only(p,{"Fm":fm},b"q /Missing Do Q");controls["missing.pdf"]=(p.data(),"missing")
    p=PdfFixture();n=p.reserve();p.form(b"q /Loop Do Q",p.resources(xobjects={"Loop":n}),ref=n)
    form_only(p,{"Fm":n});controls["cycle.pdf"]=(p.data(),"cycle")
    p=PdfFixture();f=p.font();n=p.form(run_text("DEEP_FORM_SENTINEL_SYNTHETIC"),p.resources({"F1":f}))
    for _ in range(10):n=p.form(b"q /Next Do Q",p.resources(xobjects={"Next":n}))
    form_only(p,{"Fm":n});controls["depth.pdf"]=(p.data(),"recursion")
    p=PdfFixture();f=p.font();fm=p.form(b" "*(MAX_BYTES+1)+run_text("EXPANDED_FORM_SENTINEL_SYNTHETIC"),p.resources({"F1":f}),compressed=True)
    form_only(p,{"Fm":fm});controls["expanded.pdf"]=(p.data(),"limit")
    p=PdfFixture();f=p.font();fm=p.form(b"not-valid-zlib",p.resources({"F1":f}),invalid_filter=True)
    form_only(p,{"Fm":fm});controls["bad-filter.pdf"]=(p.data(),"malformed")
    return controls

def read(p,upstream=False,ui=False,keys=None):
    args={"path":str(p),**(keys or {})}
    if ui:args["origin"]="ui"
    return invoke("read_file",args,original=upstream)
def info(p,upstream=False):return invoke("get_file_info",{"path":str(p)},original=upstream)
def batch(paths,upstream=False):return invoke("read_multiple_files",{"paths":[str(p) for p in paths]},original=upstream)
def selections(n):
    r={"full":({},list(range(1,n+1)))}
    if n>1:
        r.update({"middle":({"offset":1,"length":1},[2]),
                  "tail":({"offset":-1,"length":1},[n]),
                  "first-two":({"offset":0,"length":2},[1,2]),
                  "past":({"offset":n,"length":1},[]),
                  "zero":({"offset":0,"length":0},[])})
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
    items=[tblock("\n".join(f"{p}: PDF file with {CASES[p.name]['pages']} pages" for p in paths))]
    for p in paths:
        items.append(tblock(f"\n--- {p} contents: ---\n"))
        data=records[p.name]
        for ims,body in zip(data["images"],data["pages"]):items.extend([*ims,tblock(body)])
    return items


report={"mode":MODE,"original_commit":sha,"native_reference":"64a573e63136b03747790ab09696d31aa86e0016","ordinary":{},"negative":{}}
def joined(rec):return " ".join(rec["pages"])
def normalized(rec):return " ".join(joined(rec).split())
def assert_marker(label,record,marker):
    check(label,not record["error"] and marker in normalized(record))
def public_record(p,n,pnums,r):
    return {"wire":r,"parsed":classify_public(p,n,pnums,r)}
def observed(name,sel,o,n):
    print("OBSERVE_FORM",name,sel,json.dumps({"original":o["pages"],"native":n["pages"],"original_error":o["error"],"native_error":n["error"],"original_images":sum(map(len,o["images"])),"native_images":sum(map(len,n["images"]))},ensure_ascii=True),flush=True)
with tempfile.TemporaryDirectory(prefix="aic-pdf-form-text-baseline-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";root.mkdir();CASES=make_cases()
    paths={};initial={}
    for name,case in CASES.items():
        p=root/name;make(p,case["bytes"]);paths[name]=p;initial[p]=fingerprint(p)
    # Real pdf-lib page embedding (the original's own installed dependency),
    # not another parser or a mock of the Form wrapper.
    pscript=pathlib.Path(__file__).with_name("pdf_form_template_fixture.mjs")
    env={**os.environ,"DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1","DC_REMOTE_DEVICE":"true",
         "DC_FLAG_URL":"http://127.0.0.1:1","NODE_USE_ENV_PROXY":"1","HTTP_PROXY":"http://127.0.0.1:1",
         "HTTPS_PROXY":"http://127.0.0.1:1","ALL_PROXY":"http://127.0.0.1:1","NO_PROXY":"127.0.0.1,localhost"}
    made=subprocess.run(["node",str(pscript),str(UPSTREAM),str(root)],env=env,capture_output=True,text=True,check=True,timeout=30)
    info_line=next(l for l in made.stdout.splitlines() if l.startswith("PDF_LIB_FIXTURE "))
    embedded=json.loads(info_line[len("PDF_LIB_FIXTURE "):])
    p=root/"embedded-invoice.pdf";p.chmod(0o640);os.utime(p,ns=(1600000000000000000,1600000000000000000))
    check("real pdf-lib embedded specimen digest and size",embedded["name"]==p.name and embedded["sha256"]==fingerprint(p)[0] and p.stat().st_size<65536)
    report["pdf_lib_fixture"]=embedded
    CASES[p.name]={"pages":1,"group":"real-template","marker":"Amount due: 1234 dollars"}
    paths[p.name]=p;initial[p]=fingerprint(p)
    controls=make_native_controls()
    control_paths={}
    for name,(data,kind) in controls.items():
        p=root/name;make(p,data);control_paths[name]=p
    outside=lab/"outside.pdf";make(outside,standard_form())
    alias=root/"outside-alias.pdf";alias.symlink_to("../outside.pdf")
    malformed=root/"malformed.pdf";make(malformed,b"%PDF-1.7\ninvalid synthetic PDF\n")
    over=root/"oversize.pdf";sample=paths["form.pdf"].read_bytes()
    make(over,sample+b"\x00"*(MAX_BYTES+1-len(sample)))
    negative_initial={p:fingerprint(p) for p in [outside,malformed,over,*control_paths.values()]}
    home=lab/"reference-home";config=home/".claude-server-commander";config.mkdir(parents=True)
    (config/"config.json").write_text(json.dumps({"allowedDirectories":[str(root)],"telemetryEnabled":False,
        "pendingWelcomeOnboarding":False,"welcomeOnboardingEligible":False,"fileReadLineLimit":1000,
        "fileWriteLineLimit":50,"defaultShell":"/bin/sh","blockedCommands":["*"]}))
    init={"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"desktop-commander-client","version":"1"}}
    try:
        original=start(["node",pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"),UPSTREAM],
                       env={**env,"HOME":str(home)},stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=log("original.log"),bufsize=0)
        check("actual frozen MCP initialize",orig_rpc("initialize",init)["serverInfo"]["version"]=="0.3.9")
        orig_rpc("notifications/initialized",notification=True)
        check("actual frozen restricted synthetic root",str(root) in text(invoke("get_config",{},original=True)))
        warm=paths["form.pdf"]
        transient="Error: Can't read form.pdf yet: Desktop Commander is still loading its PDF reading support (it starts right after launch). Try again in a few seconds."
        deadline=time.monotonic()+30
        while True:
            result=read(warm,True)
            if not error(result):
                check("actual frozen previously observed Form text exact wire",
                      result["content"]==[tblock(summary(warm,1)),tblock("<!-- Page: 1 -->\nNested form text \n\n\n")])
                break
            assert text(result)==transient,result
            assert time.monotonic()<deadline,"frozen PDF readiness deadline"
            time.sleep(1)
        originals={}
        for name,p in paths.items():
            n=CASES[name]["pages"];group=CASES[name]["group"]
            rec={"source_sha":initial[p][0],"group":group,"original":{},"native":{}}
            report["ordinary"][name]=rec
            for label,(args,pnums) in selections(n).items():
                r=read(p,True,keys=args);rec["original"][label]=public_record(p,n,pnums,r)
                if group!="visibility-control":
                    check(name+" original "+label+" actual successful public wire",not error(r) and "structuredContent" not in r)
            full=rec["original"]["full"];originals[name]=full["parsed"]
            ui=read(p,True,True);im=info(p,True);rec.update(original_ui=ui,original_info=im)
            if not error(full["wire"]):
                check(name+" original UI and full public content equal",not error(ui) and ui["content"]==full["wire"]["content"] and
                      ("structuredContent" not in ui or ui["structuredContent"]==ui_meta(p)))
            if group!="visibility-control":
                check(name+" original metadata available",not error(im) and "totalPages: "+str(n) in text(im))
            marker=CASES[name]["marker"]
            if marker:
                assert_marker(name+" actual original visible payload",full["parsed"],marker)
            check(name+" original never exposes uninvoked resource marker","UNINVOKED_FORM_SENTINEL_SYNTHETIC" not in json.dumps(rec["original"],ensure_ascii=True))
            check(name+" original source unchanged",fingerprint(p)==initial[p])
        assert_marker("original selected middle form visible",report["ordinary"]["selected.pdf"]["original"]["middle"]["parsed"],"Selected middle form text")
        check("original selected tail does not read uninvoked other-page resource",
              "Selected middle form text" not in joined(report["ordinary"]["selected.pdf"]["original"]["tail"]["parsed"]))
        check("original actual Form-contained image still returned",
              sum(map(len,originals["form-image.pdf"]["images"]))==1)
        bp=[paths[x] for x in ("form.pdf","direct.pdf","embedded-invoice.pdf","invoked-vs-unused.pdf")]
        ob=batch(bp,True);report["original_batch"]=ob
        check("original batch equals actual public text and image sequence",not error(ob) and ob["content"]==expected_batch(bp,originals))
        check("original-first ordinary Form fixture gates done",True)

        server_log=bounded_logs(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{**env,"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent_log=bounded_logs(BIN/"agent",[base,root,"pdf-form-readonly","--state-dir",lab/"agent-state"],"Pairing code:",env)
        code=re.search(r"Pairing code: ([A-Z0-9]+)",agent_log).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        deadline=time.monotonic()+30;device=None
        while time.monotonic()<deadline:
            device=next((d["id"] for d in req("/devices")[1] if d["device_name"]=="pdf-form-readonly" and d["status"]=="online"),None)
            if device:break
            time.sleep(.05)
        assert device
        rpc("initialize",init);req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        native={}
        for name,p in paths.items():
            n=CASES[name]["pages"];group=CASES[name]["group"];rec=report["ordinary"][name]
            for label,(args,pnums) in selections(n).items():
                r=read(p,keys=args);rec["native"][label]=public_record(p,n,pnums,r)
                o=rec["original"][label]["parsed"];d=rec["native"][label]["parsed"]
                observed(name,label,o,d)
                if not error(r):check(name+" native "+label+" no caller UI metadata","structuredContent" not in r)
                if group!="visibility-control":check(name+" native "+label+" actual successful public wire",not error(r))
            full=rec["native"]["full"];native[name]=full["parsed"]
            ui=read(p,ui=True);im=info(p);rec.update(native_ui=ui,native_info=im)
            wm=worker(p.read_bytes(),"Metadata");wr=worker(p.read_bytes(),"Read",offset=0,length=n)
            lw=worker(p.read_bytes(),"Read",offset=0,length=n,presentation="LegacyLocal")
            rec.update(native_worker_metadata=wm,native_worker_default=wr,native_worker_local=lw)
            if not error(full["wire"]):
                check(name+" native exact UI and caller metadata",not error(ui) and ui["content"]==full["wire"]["content"] and ui.get("structuredContent")==ui_meta(p))
                check(name+" native worker exact legacy local body & images",lw=={"status":"Ok","result":{"content":[tblock(summary("URL",n)),*full["wire"]["content"][1:]]}})
                check(name+" native worker metadata page count",wm.get("status")=="Ok" and wm["result"].get("totalPages")==n)
                check(name+" native default worker result retained separately",wr.get("status")=="Ok")
            else:
                check(name+" native refusal stays refusal for UI and local worker",error(ui) and "structuredContent" not in ui and lw["status"]=="Error")
            if group!="visibility-control":
                check(name+" native public metadata exact fields",info_view(im)==info_expected(p,n))
            check(name+" native never exposes uninvoked form marker","UNINVOKED_FORM_SENTINEL_SYNTHETIC" not in json.dumps(rec["native"],ensure_ascii=True))
            if group in ("pure-form","real-template","anchor"):
                check(name+" known visible form text omitted in current local public result",CASES[name]["marker"] not in normalized(full["parsed"]))
                check(name+" known visible form text omitted in current default worker result",CASES[name]["marker"] not in json.dumps(wr,ensure_ascii=True))
            if group=="visibility-control":
                check(name+" native visibility control still omits hidden text",
                      "CLIPPED_SYNTHETIC_CONTROL" not in json.dumps(full["wire"]) and
                      "INVISIBLE_SYNTHETIC_CONTROL" not in json.dumps(full["wire"]))
            check(name+" native source bytes/mode/mtime unchanged",fingerprint(p)==initial[p])
        check("existing blank-control anchor unchanged (do not fix during baseline)",native["form.pdf"]["pages"]==[""])
        assert_marker("native ordinary direct text remains visible",native["direct.pdf"],"Direct page content")
        check("native mixed direct text retained but embedded middle omitted",
              "Direct heading" in normalized(native["direct-mixed.pdf"]) and "Direct footer" in normalized(native["direct-mixed.pdf"])
              and "Embedded middle form" not in normalized(native["direct-mixed.pdf"]))
        check("native selected middle still omitted",report["ordinary"]["selected.pdf"]["native"]["middle"]["parsed"]["pages"]==[""])
        check("native actual Form-contained image retained",sum(map(len,native["form-image.pdf"]["images"]))==1)
        nb=batch(bp);report["native_batch"]=nb
        check("native batch equals actual public text and image sequence",not error(nb) and nb["content"]==expected_batch(bp,native))

        # Deliberately pathological graph/expansion examples are native-only:
        # the frozen parser was not launched on potentially unbounded recursion.
        # Record prior actual outcome (note/refusal) rather than guessing prose.
        for name,p in control_paths.items():
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p]),
                  "worker":worker(p.read_bytes(),"Read",offset=0,length=1,presentation="LegacyLocal")}
            report["negative"][name]=vals
            wire=json.dumps(vals,ensure_ascii=True)
            check(name+" native bounded graph/parser outcome",error(vals["read"]) or "PDF image extraction incomplete:" in wire)
            for marker in ("UNINVOKED_FORM_SENTINEL_SYNTHETIC","DEEP_FORM_SENTINEL_SYNTHETIC","EXPANDED_FORM_SENTINEL_SYNTHETIC"):
                check(name+" native does not expose skipped graph text",marker not in wire)
            diagnostic="\n".join(b.get("text","") for b in vals["read"].get("content",[]) if b.get("type")=="text")
            if name=="cycle.pdf":check("native detects actual Form reference cycle","PDF form reference cycle" in diagnostic)
            if name=="depth.pdf":check("native detects actual Form recursion bound","PDF form recursion limit" in diagnostic)
            if name=="expanded.pdf":check("native detects actual expanded content bound","PDF image/content expansion limit" in diagnostic)
            print("OBSERVE_FORM_CONTROL",name,json.dumps({"error":error(vals["read"]),"text":[b.get("text","") for b in vals["read"].get("content",[]) if b.get("type")=="text"]},ensure_ascii=True),flush=True)
        for label,p in [("outside",outside),("outside-link",alias)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            report["negative"][label]=vals
            check(label+" strict native read/UI/info denial",all(error(vals[k]) and "structuredContent" not in vals[k] for k in ("read","ui","info")) and "Nested form text" not in json.dumps(vals))
            check(label+" native batch only per-file denial",not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
        for label,p in [("malformed",malformed),("oversize",over)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            report["negative"][label]=vals
            check(label+" native parser/byte controls unchanged",
                  error(vals["read"]) and error(vals["ui"]) and "structuredContent" not in vals["ui"] and
                  not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
            if label=="oversize":
                check("oversized exact byte refusal",all("file exceeds bounded read size" in text(vals[k]) for k in ("read","ui","batch")))
                check("oversized direct worker refusal",worker(p.read_bytes(),"Metadata")["status"]=="Error")
        denied=invoke("write_file",{"path":str(warm),"mode":"rewrite","content":"Synthetic forbidden replacement"})
        check("read-only agent remains unable to alter authorized PDF",error(denied) and fingerprint(warm)==initial[warm])
        check("strict negatives preserve sources and alias",all(fingerprint(p)==v for p,v in negative_initial.items()) and os.readlink(alias)=="../outside.pdf")
        check("native recovery after pathological Form fixtures",read(warm)["content"]==[tblock(summary(warm,1)),tblock("<!-- Page: 1 -->\n")])
        check("all actual Form baseline observations captured",len(native)==len(originals)==len(paths))
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
        if REPORT:REPORT.write_text(json.dumps(report,ensure_ascii=True,indent=2)+"\n")
