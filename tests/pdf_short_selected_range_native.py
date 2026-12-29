"""Native-only regression goldens recorded from actual stage49 CI 51916894300, job 160514790583.
16 changed selected-range wires matched the frozen original; remaining 89 retained exact stable48 native wires.
Synthetic fixtures only; no upstream checkout or network needed."""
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
def read(p,ui=False,keys=None):
    args={"path":str(p),**(keys or {})}
    if ui:args["origin"]="ui"
    return invoke("read_file",args)
def info(p):
    return invoke("get_file_info",{"path":str(p)})
def batch(paths):
    return invoke("read_multiple_files",{"paths":[str(p) for p in paths]})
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
GOLD = json.loads(r'''{
"phrase-prior.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/phrase-prior.pdf (1 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha beta \n\n\n"}]}
},
"token-first.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha \n\n\n"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-first.pdf (2 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-first.pdf (2 pages) \n"}]}
},
"token-middle.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha \n\n\n"}]},
"page3": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-middle.pdf (3 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/token-middle.pdf (3 pages) \n"}]}
},
"phrase-tail.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/phrase-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nGamma delta"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/phrase-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/phrase-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nGamma delta \n\n\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/phrase-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nGamma delta \n\n\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/phrase-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nGamma delta \n\n\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/phrase-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nGamma delta"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/phrase-tail.pdf (2 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/phrase-tail.pdf (2 pages) \n"}]}
},
"two-first.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha\nbeta"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha beta \n\n\n"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha\nbeta"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-first.pdf (2 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-first.pdf (2 pages) \n"}]}
},
"two-middle.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nFirst word\nsecond phrase"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nFirst word second phrase \n\n\n"}]},
"page3": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nFirst word\nsecond phrase"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-middle.pdf (3 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-middle.pdf (3 pages) \n"}]}
},
"two-tail.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha \n\n\n"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha beta \n\n\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha beta \n\n\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha beta \n\n\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-tail.pdf (2 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/two-tail.pdf (2 pages) \n"}]}
},
"mixed-short.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/mixed-short.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\nGamma delta"},{"type":"text","text":"<!-- Page: 3 -->\nFirst word\nsecond phrase"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/mixed-short.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha \n\n\n"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/mixed-short.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nGamma delta \n\n\n"}]},
"page3": {"content":[{"type":"text","text":"PDF file: <ROOT>/mixed-short.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\nFirst word second phrase \n\n\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/mixed-short.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\nFirst word second phrase \n\n\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/mixed-short.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\nFirst word second phrase \n\n\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/mixed-short.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\nGamma delta"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/mixed-short.pdf (3 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/mixed-short.pdf (3 pages) \n"}]}
},
"gap-control.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/gap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/gap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/gap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"page3": {"content":[{"type":"text","text":"PDF file: <ROOT>/gap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/gap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/gap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/gap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/gap-control.pdf (3 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/gap-control.pdf (3 pages) \n"}]}
},
"rotation-control.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/rotation-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/rotation-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/rotation-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"page3": {"content":[{"type":"text","text":"PDF file: <ROOT>/rotation-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/rotation-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/rotation-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/rotation-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/rotation-control.pdf (3 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/rotation-control.pdf (3 pages) \n"}]}
},
"font-remap-control.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/font-remap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"},{"type":"text","text":"<!-- Page: 3 -->\n"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/font-remap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/font-remap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"page3": {"content":[{"type":"text","text":"PDF file: <ROOT>/font-remap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/font-remap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/font-remap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/font-remap-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/font-remap-control.pdf (3 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/font-remap-control.pdf (3 pages) \n"}]}
},
"other-font-control.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/other-font-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/other-font-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/other-font-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"page3": {"content":[{"type":"text","text":"PDF file: <ROOT>/other-font-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/other-font-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/other-font-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/other-font-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/other-font-control.pdf (3 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/other-font-control.pdf (3 pages) \n"}]}
},
"image-control.pdf": {
"full": {"content":[{"type":"text","text":"PDF file: <ROOT>/image-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"},{"type":"image","data":"UklGRnoAAABXRUJQVlA4IG4AAADwAACdASoCAAIAD/goAAANwP79hexC0wMcC262Aik2oX//pc/RD/pcx/7R67/f+/Z9WzOf8s5//9FuHMx23/H37+n/S8TXPa//6jZ//1Gz/1Gz//+i3DmY7b/j79/T/peJrntf/9Rs//6jZ/6g8A==","mimeType":"image/webp"},{"type":"text","text":"<!-- Page: 3 -->\n"}]},
"page1": {"content":[{"type":"text","text":"PDF file: <ROOT>/image-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n"}]},
"page2": {"content":[{"type":"text","text":"PDF file: <ROOT>/image-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"page3": {"content":[{"type":"text","text":"PDF file: <ROOT>/image-control.pdf (3 pages) \n"},{"type":"image","data":"UklGRnoAAABXRUJQVlA4IG4AAADwAACdASoCAAIAD/goAAANwP79hexC0wMcC262Aik2oX//pc/RD/pcx/7R67/f+/Z9WzOf8s5//9FuHMx23/H37+n/S8TXPa//6jZ//1Gz/1Gz//+i3DmY7b/j79/T/peJrntf/9Rs//6jZ/6g8A==","mimeType":"image/webp"},{"type":"text","text":"<!-- Page: 3 -->\n"}]},
"tail": {"content":[{"type":"text","text":"PDF file: <ROOT>/image-control.pdf (3 pages) \n"},{"type":"image","data":"UklGRnoAAABXRUJQVlA4IG4AAADwAACdASoCAAIAD/goAAANwP79hexC0wMcC262Aik2oX//pc/RD/pcx/7R67/f+/Z9WzOf8s5//9FuHMx23/H37+n/S8TXPa//6jZ//1Gz/1Gz//+i3DmY7b/j79/T/peJrntf/9Rs//6jZ/6g8A==","mimeType":"image/webp"},{"type":"text","text":"<!-- Page: 3 -->\n"}]},
"tail_long": {"content":[{"type":"text","text":"PDF file: <ROOT>/image-control.pdf (3 pages) \n"},{"type":"image","data":"UklGRnoAAABXRUJQVlA4IG4AAADwAACdASoCAAIAD/goAAANwP79hexC0wMcC262Aik2oX//pc/RD/pcx/7R67/f+/Z9WzOf8s5//9FuHMx23/H37+n/S8TXPa//6jZ//1Gz/1Gz//+i3DmY7b/j79/T/peJrntf/9Rs//6jZ/6g8A==","mimeType":"image/webp"},{"type":"text","text":"<!-- Page: 3 -->\n"}]},
"two": {"content":[{"type":"text","text":"PDF file: <ROOT>/image-control.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha\nbeta"}]},
"zero": {"content":[{"type":"text","text":"PDF file: <ROOT>/image-control.pdf (3 pages) \n"}]},
"past": {"content":[{"type":"text","text":"PDF file: <ROOT>/image-control.pdf (3 pages) \n"}]}
}
}''')
# Exact actual frozen wires from CI51923077090/job160534735291; only
# the ten changed full/two wires. Keep original GOLD for default worker raw.
MULTI_RANGE_GOLD = json.loads(r'''{"token-first.pdf":{"full":{"content":[{"type":"text","text":"PDF file: <ROOT>/token-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha \n\n\n"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},"two":{"content":[{"type":"text","text":"PDF file: <ROOT>/token-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha \n\n\n"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]}},"token-middle.pdf":{"full":{"content":[{"type":"text","text":"PDF file: <ROOT>/token-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha \n\n\n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},"two":{"content":[{"type":"text","text":"PDF file: <ROOT>/token-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nAlpha \n\n\n"}]}},"phrase-tail.pdf":{"full":{"content":[{"type":"text","text":"PDF file: <ROOT>/phrase-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nGamma delta \n\n\n"}]},"two":{"content":[{"type":"text","text":"PDF file: <ROOT>/phrase-tail.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nGamma delta \n\n\n"}]}},"two-first.pdf":{"full":{"content":[{"type":"text","text":"PDF file: <ROOT>/two-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha beta \n\n\n"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]},"two":{"content":[{"type":"text","text":"PDF file: <ROOT>/two-first.pdf (2 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\nAlpha beta \n\n\n"},{"type":"text","text":"<!-- Page: 2 -->\n\n"}]}},"two-middle.pdf":{"full":{"content":[{"type":"text","text":"PDF file: <ROOT>/two-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nFirst word second phrase \n\n\n"},{"type":"text","text":"<!-- Page: 3 -->\n\n"}]},"two":{"content":[{"type":"text","text":"PDF file: <ROOT>/two-middle.pdf (3 pages) \n"},{"type":"text","text":"<!-- Page: 1 -->\n\n"},{"type":"text","text":"<!-- Page: 2 -->\nFirst word second phrase \n\n\n"}]}}}''')
def expected(name, sel, root):
    result=json.loads(json.dumps(MULTI_RANGE_GOLD.get(name, {}).get(sel, GOLD[name][sel])))
    result["content"][0]["text"]=result["content"][0]["text"].replace("<ROOT>",str(root))
    return result

def default_content(name, n, nums):
    full=GOLD[name]["full"]["content"]
    parsed=classify_public("<ROOT>/"+name,n,list(range(1,n+1)),{"content":full})
    bodies=parsed["pages"]
    if name=="phrase-prior.pdf":bodies=["Alpha beta"]
    bodies=["" if body=="\n" else body for body in bodies]
    items=[tblock(summary("URL",n))]
    for pg in nums:
        items.extend([*parsed["images"][pg-1],tblock(f"<!-- Page: {pg} -->\n{bodies[pg-1]}")])
    return items

with tempfile.TemporaryDirectory(prefix="aic-pdf-short-selected-range-native-") as td:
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
    env={**os.environ}
    init={"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"desktop-commander-client","version":"1"}}
    assert len(paths)==len(GOLD)==13
    assert sum(len(v) for v in GOLD.values())==105
    batch_paths=[paths[x] for x in ("phrase-prior.pdf","token-middle.pdf","phrase-tail.pdf","two-middle.pdf","mixed-short.pdf","image-control.pdf")]
    over_limit_paths=list(paths.values())[:11]
    try:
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
        native_full={}
        for name,p in paths.items():
            n=len(CASES[name]["pages"])
            check(name+" internal metadata exact",worker(p.read_bytes(),"Metadata")=={"status":"Ok","result":{"isPdf":True,"totalPages":n}})
            for sel,(args,pnums) in selections(n).items():
                r=read(p,keys=args)
                check(name+" "+sel+" exact actual selected-range wire",r==expected(name,sel,root))
                data=classify_public(p,n,pnums,r)
                if sel=="full":native_full[name]=data
                explicit=worker(p.read_bytes(),"Read",offset=args.get("offset",0),length=args.get("length",1000),presentation="LegacyLocal")
                check(name+" "+sel+" typed local worker exact public payload",explicit=={"status":"Ok","result":{"content":[tblock(summary("URL",n)),*r["content"][1:]]}})
                default_selected=worker(p.read_bytes(),"Read",offset=args.get("offset",0),length=args.get("length",1000))
                check(name+" "+sel+" default worker raw body and exact image",default_selected=={"status":"Ok","result":{"content":default_content(name,n,pnums)}})
                ui=read(p,ui=True,keys=args)
                check(name+" "+sel+" UI exact public content and caller metadata",not error(ui) and ui["content"]==r["content"] and ui.get("structuredContent")==ui_meta(p))
            check(name+" public native info exact",info_view(info(p))==info_expected(p,n))
            check(name+" native source identity/mode/mtime/bytes unchanged",fingerprint(p)==initial[p])
        nb=batch(batch_paths)
        check("existing native mixed batch exact",not error(nb) and nb["content"]==expected_batch(batch_paths,native_full))
        no=batch(over_limit_paths)
        # Exact report observed in CI51848714902 artifact17872926569.
        check("exact stable native eleven-file preview cap exact refusal unchanged",
              no=={"content":[tblock("preview limit 10 files")],"isError":True})
        first_error=batch([outside,*over_limit_paths[:10]])
        check("eleven-file cap before outside per-file access",first_error==no)
        for label,p in [("outside",outside),("outside-link",alias)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            check(label+" strict native read/UI/info denial",all(error(vals[k]) and "structuredContent" not in vals[k] for k in ("read","ui","info")) and "OUTSIDE_SECRET_SYNTHETIC" not in json.dumps(vals))
            check(label+" native batch only per-file denial",not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
        for label,p in [("malformed",malformed),("oversize",oversize)]:
            vals={"read":read(p),"ui":read(p,ui=True),"info":info(p),"batch":batch([p])}
            check(label+" native parser/byte controls unchanged",error(vals["read"]) and error(vals["ui"]) and "structuredContent" not in vals["ui"]
                  and not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
            check(label+" native bounded metadata fallback",info_view(vals["info"])==info_expected(p,0,False))
            if label=="oversize":
                check("oversized exact byte refusal",all("file exceeds bounded read size" in text(vals[k]) for k in ("read","ui","batch")))
                check("oversized worker input refusal",worker(p.read_bytes(),"Metadata")["status"]=="Error")
        denied_target=root/"readonly-must-not-create.txt"
        denied=invoke("write_file",{"path":str(denied_target),"content":"synthetic read-only refusal"})
        check("read-only device denies harmless synthetic create",error(denied) and not denied_target.exists())
        check("strict negatives preserve sources and alias",all(fingerprint(p)==v for p,v in negative_initial.items()) and os.readlink(alias)=="../outside.pdf")
        check("native recovery exact exact stable prior phrase body",read(paths['phrase-prior.pdf'])["content"]==[tblock(summary(paths['phrase-prior.pdf'],1)),tblock("<!-- Page: 1 -->\nAlpha beta \n\n\n")])
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
