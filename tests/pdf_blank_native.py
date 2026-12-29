"""Standalone native-only regression for strictly proven local PDF blank bodies.
Synthetic only. The focused actual original/baseline/candidate differential is
pdf_blank_candidate.py. Baseline page bodies were observed in run 51818795415,
job 160200640306; one/two-space standalone expectations are explicit additions.
"""
import base64
import datetime
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()
REPORT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None

owner = secrets.token_urlsafe(32)
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
procs = []
logs = []
seq = 0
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


def invoke(tool, args):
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

# Exact native default page strings from actual baseline CI 51818795415.
# One/two-space standalone fixtures extend the known literal-space behavior.
BASELINE_FULL = {
    "empty.pdf": [
        ""
    ],
    "comments.pdf": [
        ""
    ],
    "compressed-comments.pdf": [
        ""
    ],
    "empty-show.pdf": [
        ""
    ],
    "spaces.pdf": [
        "   "
    ],
    "spaces-repeated.pdf": [
        " \n  "
    ],
    "words.pdf": [
        "  \nReadable word"
    ],
    "tabs-and-newlines.pdf": [
        ""
    ],
    "nbsp.pdf": [
        " "
    ],
    "nul.pdf": [
        ""
    ],
    "unsupported-byte.pdf": [
        "•"
    ],
    "remapped-space.pdf": [
        " "
    ],
    "symbol.pdf": [
        "a"
    ],
    "unicode-cmap.pdf": [
        " "
    ],
    "unicode-whitespace-cmap.pdf": [
        " "
    ],
    "unknown-font.pdf": [
        ""
    ],
    "quote.pdf": [
        ""
    ],
    "tj-array.pdf": [
        "  Array text "
    ],
    "invisible.pdf": [
        "Invisible text"
    ],
    "form.pdf": [
        ""
    ],
    "image.pdf": [
        ""
    ],
    "vector.pdf": [
        ""
    ],
    "annotation.pdf": [
        ""
    ],
    "mixed.pdf": [
        "",
        "Visible middle page",
        "  "
    ],
    "one-space.pdf": [
        " "
    ],
    "two-spaces.pdf": [
        "  "
    ]
}

assert set(BASELINE_FULL)==set(CASES)
assert sys.platform.startswith("linux") and os.geteuid()!=0, "isolated nonroot Linux required"

def eligible(name,pg):
    return (name in ("empty.pdf","comments.pdf","compressed-comments.pdf","empty-show.pdf",
                     "one-space.pdf","two-spaces.pdf")
            or (name=="mixed.pdf" and pg in (1,3)))

def expected_bodies(name,numbers,local):
    return ["Nested form text \n\n\n" if local and name=="form.pdf" else "\n" if local and eligible(name,p) else BASELINE_FULL[name][p-1] for p in numbers]

def selections(n):
    r={"full":({},list(range(1,n+1)))}
    if n>1:
        r.update({f"page{p}":({"offset":p-1,"length":1},[p]) for p in range(1,n+1)})
        r.update(tail=({"offset":-1,"length":1},[n]),zero=({"length":0},[]),past=({"offset":n,"length":1},[]))
    return r

def read(p,ui=False,keys=None):
    args={"path":str(p),**(keys or {})}
    if ui:args["origin"]="ui"
    return invoke("read_file",args)

def info(p):
    return invoke("get_file_info",{"path":str(p)})

def batch(paths):
    return invoke("read_multiple_files",{"paths":[str(p) for p in paths]})

def summary(p,n):return f"PDF file: {p} ({n} pages) \n"
def ui_meta(p):return {"fileName":p.name,"filePath":str(p),"fileType":"unsupported"}

def content(p,n,numbers,bodies,images):
    out=[tblock(summary(p,n))]
    for pg,body,ims in zip(numbers,bodies,images):
        out.extend(ims)
        out.append(tblock(f"<!-- Page: {pg} -->\n{body}"))
    return out

def observed_default_images(name,n,worker_result):
    # The original focused baseline proved the image-only fixture has
    # exactly one real image block. Do not invent its encoded WebP bytes:
    # independently read the unchanged default internal worker, require
    # exact MIME/count and baseline body, then use its exact image payload
    # as the local public and batch identity oracle.
    assert worker_result["status"]=="Ok",worker_result
    result=worker_result["result"]
    blocks=result["content"]
    assert blocks[0]==tblock(summary("URL",n)),result
    idx=1;images=[]
    for pg in range(1,n+1):
        page_images=[]
        count=1 if name=="image.pdf" and pg==1 else 0
        for _ in range(count):
            block=blocks[idx]
            assert set(block)=={"type","mimeType","data"},block
            assert block["type"]=="image" and block["mimeType"]=="image/webp",block
            assert base64.b64decode(block["data"],validate=True),block
            page_images.append(block);idx+=1
        assert blocks[idx]==tblock(f"<!-- Page: {pg} -->\n{BASELINE_FULL[name][pg-1]}"),result
        idx+=1;images.append(page_images)
    assert idx==len(blocks),result
    return images

def info_expected(p,n,parsed=True):
    return [f"size: {p.stat().st_size}","created: <ISO timestamp>","modified: <ISO timestamp>","accessed: <ISO timestamp>",
            "isDirectory: false","isFile: true","permissions: 640","fileType: binary","isPdf: true",
            "totalPages: "+(str(n) if parsed else "undefined")]

def expected_batch(paths,images):
    items=[tblock("\n".join(f"{p}: PDF file with {len(CASES[p.name]['pages'])} pages" for p in paths))]
    for p in paths:
        items.append(tblock(f"\n--- {p} contents: ---\n"))
        numbers=list(range(1,len(CASES[p.name]["pages"])+1))
        for ims,body in zip(images[p.name],expected_bodies(p.name,numbers,True)):
            items.extend([*ims,tblock(body)])
    return items

report={"baseline_run":51818795415,"baseline_job":160200640306,"ordinary":{},"negative":{}}
with tempfile.TemporaryDirectory(prefix="aic-pdf-blank-native-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
    paths={};initial={}
    for name,case in CASES.items():
        p=root/name;make(p,pdf_bytes(case));paths[name]=p;initial[p]=fingerprint(p)
    outside=lab/"outside.pdf"
    make(outside,pdf_bytes({"pages":[SIMPLE(b"(OUTSIDE_SECRET_SYNTHETIC)")]}))
    alias=root/"outside-alias.pdf";alias.symlink_to("../outside.pdf")
    malformed=root/"malformed.pdf"
    make(malformed,b"%PDF-1.7\ninvalid synthetic PDF\n")
    oversize=root/"oversize.pdf";sample=paths["spaces.pdf"].read_bytes()
    make(oversize,sample+b"\x00"*(MAX_BYTES+1-len(sample)))
    negative_initial={p:fingerprint(p) for p in [outside,malformed,oversize]}
    env={**os.environ,"HTTP_PROXY":"http://127.0.0.1:1","HTTPS_PROXY":"http://127.0.0.1:1",
         "ALL_PROXY":"http://127.0.0.1:1","NO_PROXY":"127.0.0.1,localhost"}
    init={"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"desktop-commander-client","version":"1"}}
    try:
        server_log=bounded_logs(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{**env,"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent_log=bounded_logs(BIN/"agent",[base,root,"pdf-blank-readonly","--state-dir",lab/"agent-state"],"Pairing code:",env)
        code=re.search(r"Pairing code: ([A-Z0-9]+)",agent_log).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        deadline=time.monotonic()+30
        device=None
        while time.monotonic()<deadline:
            device=next((d["id"] for d in req("/devices")[1] if d["device_name"]=="pdf-blank-readonly" and d["status"]=="online"),None)
            if device:break
            time.sleep(.05)
        assert device
        rpc("initialize",init)
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        image_map={}
        for name,p in paths.items():
            n=len(CASES[name]["pages"])
            wm=worker(p.read_bytes(),"Metadata")
            wr=worker(p.read_bytes(),"Read",offset=0,length=n)
            images=observed_default_images(name,n,wr)
            image_map[name]=images
            check(name+" internal metadata exact",wm=={"status":"Ok","result":{"isPdf":True,"totalPages":n}})
            check(name+" unchanged default worker URL body and image count",
                  wr=={"status":"Ok","result":{"content":content("URL",n,list(range(1,n+1)),BASELINE_FULL[name],images)}})
            rec=report["ordinary"][name]={"native_metadata":wm,"default_worker":wr,"local":{}}
            for sel,(args,pnums) in selections(n).items():
                expected=content(p,n,pnums,expected_bodies(name,pnums,True),[images[i-1] for i in pnums])
                result=read(p,keys=args)
                rec["local"][sel]=result
                check(name+" native "+sel+" exact eligible/noneligible page and image content",
                      not error(result) and result["content"]==expected and "structuredContent" not in result)
            numbers=list(range(1,n+1))
            local_bodies=expected_bodies(name,numbers,True)
            ui=read(p,ui=True);meta=info(p)
            rec.update(native_ui=ui,native_info=meta)
            check(name+" native UI exact content/caller metadata",
                  not error(ui) and ui["content"]==content(p,n,numbers,local_bodies,images) and ui.get("structuredContent")==ui_meta(p))
            check(name+" native public info exact fields/permissions",info_view(meta)==info_expected(p,n))
            local_worker=worker(p.read_bytes(),"Read",offset=0,length=n,presentation="LegacyLocal")
            rec["local_worker"]=local_worker
            check(name+" typed native local worker exact same body/images",
                  local_worker=={"status":"Ok","result":{"content":content("URL",n,numbers,local_bodies,images)}})
            check(name+" native source bytes/mode/mtime unchanged",fingerprint(p)==initial[p])
        batch_paths=[paths[x] for x in ("empty.pdf","one-space.pdf","two-spaces.pdf","spaces.pdf","mixed.pdf","image.pdf","form.pdf")]
        nb=batch(batch_paths);report["native_batch"]=nb
        check("native batch exact physical text/images, proof-limited changes only",
              not error(nb) and nb["content"]==expected_batch(batch_paths,image_map) and "structuredContent" not in nb)
        for label,p in [("outside",outside),("outside-link",alias)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            report["negative"][label]=vals
            check(label+" strict native read/UI/info denial",
                  all(error(vals[k]) and "structuredContent" not in vals[k] for k in ("read","ui","info")) and "OUTSIDE_SECRET_SYNTHETIC" not in json.dumps(vals))
            check(label+" native batch only per-file denial",
                  not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
        for label,p in [("malformed",malformed),("oversize",oversize)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            report["negative"][label]=vals
            check(label+" native parser/byte controls unchanged",
                  error(vals["read"]) and error(vals["ui"]) and "structuredContent" not in vals["ui"]
                  and not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
            check(label+" native bounded metadata fallback",info_view(vals["info"])==info_expected(p,0,False))
            if label=="oversize":
                check("oversized exact byte refusal",all("file exceeds bounded read size" in text(vals[k]) for k in ("read","ui","batch")))
                check("oversized worker input refusal",worker(p.read_bytes(),"Metadata")["status"]=="Error")
        check("strict negatives preserve sources and alias",
              all(fingerprint(p)==v for p,v in negative_initial.items()) and os.readlink(alias)=="../outside.pdf")
        check("native recovery exact eligible one-space body",
              read(paths["one-space.pdf"])["content"]==content(paths["one-space.pdf"],1,[1],["\n"],[[]]))
        check("native recovery retains prior three-space control",
              read(paths["spaces.pdf"])["content"]==content(paths["spaces.pdf"],1,[1],["   "],[[]]))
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
