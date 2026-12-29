"""Standalone native-only stage47 PDF split paragraph regression.
Synthetic only. Actual old/new/frozen evidence CI51895099226/job160445303611,
original-first CI51894473848/job160443293133. Golden page bodies are exact
timestamped OBSERVE outputs, not reconstructed Markdown.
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
    "modal-plus-two.pdf":paragraph(["Alpha","beta","Gamma","delta"],gaps=[16,16,18],group="split"),
    "tie-split.pdf":paragraph(["Alpha","beta","Gamma"],gaps=[16,18],group="split"),
    "split-last-wide.pdf":paragraph(["Alpha","beta","Gamma","delta"],gaps=[16,16,32],group="split"),
    "split-first.pdf":paragraph(["Alpha","beta","Gamma","delta"],gaps=[32,16,16],group="split"),
    "split-middle.pdf":paragraph(["Alpha beta","Gamma delta","Epsilon","zeta"],gaps=[14,16,14],group="split"),
    "split-three-pairs.pdf":paragraph(["Alpha","beta","Gamma","delta","Epsilon","zeta"],gaps=[16,30,16,30,16],group="split"),
    "split-tie-mode.pdf":paragraph(["Alpha","beta","Gamma","delta","Epsilon"],gaps=[18,16,18,16],group="split"),
    "split-eight.pdf":paragraph(["Alpha beta","Gamma delta","Epsilon","zeta","Eta","theta","Iota","Kappa"],x=200,y=270,gaps=[14,16,14,16,14,16,14],group="split"),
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
    "split-range.pdf":{"pages":[b"",paragraph(["Alpha","beta","Gamma","delta"],gaps=[16,16,32])["pages"][0],paragraph(["Epsilon","zeta","Eta","theta"],gaps=[16,16,32])["pages"][0]],"group":"split-range"},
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

# All 35 exact old native and eight changed exact frozen page arrays.
BASELINE_FULL = {
    "tie-low.pdf": [
        "Alpha beta Gamma \n\n\n"
    ],
    "tie-high.pdf": [
        "i l a \n\n\n"
    ],
    "mode-up.pdf": [
        "Alpha beta Gamma delta \n\n\n"
    ],
    "mode-middle.pdf": [
        "ABC def ghi JKL A b c D \n\n\n"
    ],
    "five-tie.pdf": [
        "i l a b c \n\n\n"
    ],
    "wide-lower.pdf": [
        "Alpha beta Gamma delta Epsilon zeta \n\n\n"
    ],
    "half-boundary.pdf": [
        "Alpha beta Gamma delta \n\n\n"
    ],
    "six-interrupted.pdf": [
        "a b c d e Final word \n\n\n"
    ],
    "seven-interrupted.pdf": [
        "a b c Next word d e f \n\n\n"
    ],
    "eight-max.pdf": [
        "WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWa aWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW bWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWc dWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWe fWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWg \n\n\n"
    ],
    "half-minus-one.pdf": [
        "Alpha\nbeta\nGamma\ndelta"
    ],
    "half-minus-two.pdf": [
        "Alpha\nbeta\nGamma\ndelta"
    ],
    "modal-plus-two.pdf": [
        "Alpha\nbeta\nGamma\ndelta"
    ],
    "tie-split.pdf": [
        "Alpha\nbeta\nGamma"
    ],
    "split-last-wide.pdf": [
        "Alpha\nbeta\nGamma\ndelta"
    ],
    "split-first.pdf": [
        "Alpha\nbeta\nGamma\ndelta"
    ],
    "split-middle.pdf": [
        "Alpha beta\nGamma delta\nEpsilon\nzeta"
    ],
    "split-three-pairs.pdf": [
        "Alpha\nbeta\nGamma\ndelta\nEpsilon\nzeta"
    ],
    "split-tie-mode.pdf": [
        "Alpha\nbeta\nGamma\ndelta\nEpsilon"
    ],
    "split-eight.pdf": [
        "Alpha beta\nGamma delta\nEpsilon\nzeta\nEta\ntheta\nIota\nKappa"
    ],
    "below-gap-bound.pdf": [
        "Alpha\nbeta\nGamma"
    ],
    "above-gap-bound.pdf": [
        "Alpha\nbeta\nGamma"
    ],
    "reverse.pdf": [
        "Alpha\nbeta\nGamma"
    ],
    "indent.pdf": [
        "Alpha\nbeta\nGamma"
    ],
    "heading.pdf": [
        "ALPHA\nbeta\nGamma"
    ],
    "remap.pdf": [
        "Alpha\nbeta\nGamma"
    ],
    "six-singletons.pdf": [
        "a\nb\nc\nd\ne\nf"
    ],
    "nine-lines.pdf": [
        "Alpha\nbeta\nGamma\ndelta\nEpsilon\nzeta\nEta\ntheta\nIota"
    ],
    "uniform-prior.pdf": [
        "Alpha beta Gamma delta Epsilon \n\n\n"
    ],
    "two-line-prior.pdf": [
        "Alpha beta \n\n\n"
    ],
    "token-prior.pdf": [
        "Alpha \n\n\n"
    ],
    "phrase-prior.pdf": [
        "Alpha beta \n\n\n"
    ],
    "blank-prior.pdf": [
        "\n",
        "\n",
        "   "
    ],
    "multi-control.pdf": [
        "",
        "Alpha\nbeta\nGamma",
        ""
    ],
    "split-range.pdf": [
        "\n",
        "Alpha\nbeta\nGamma\ndelta",
        "Epsilon\nzeta\nEta\ntheta"
    ]
}
SPLIT_FULL = {
    "modal-plus-two.pdf": [
        "Alpha beta Gamma \n\ndelta \n\n\n"
    ],
    "tie-split.pdf": [
        "Alpha beta \n\nGamma \n\n\n"
    ],
    "split-last-wide.pdf": [
        "Alpha beta Gamma \n\ndelta \n\n\n"
    ],
    "split-first.pdf": [
        "Alpha \n\nbeta Gamma delta \n\n\n"
    ],
    "split-middle.pdf": [
        "Alpha beta Gamma delta \n\nEpsilon zeta \n\n\n"
    ],
    "split-three-pairs.pdf": [
        "Alpha beta \n\nGamma delta \n\nEpsilon zeta \n\n\n"
    ],
    "split-tie-mode.pdf": [
        "Alpha \n\nbeta Gamma \n\ndelta Epsilon \n\n\n"
    ],
    "split-eight.pdf": [
        "Alpha beta Gamma delta \n\nEpsilon zeta \n\nEta theta \n\nIota Kappa \n\n\n"
    ]
}
assert set(BASELINE_FULL)==set(CASES)
assert set(SPLIT_FULL)=={name for name,case in CASES.items() if case["group"]=="split"}
assert sys.platform.startswith("linux") and os.geteuid()!=0, "isolated nonroot Linux required"

def default_bodies(name):
    # The prior eligible local transformations are absent from the unchanged
    # internal default/URL worker. Canonical raw lines were proven in focus.
    if name=="blank-prior.pdf":return ["","  ","   "]
    if name=="token-prior.pdf":return ["Alpha"]
    if name=="phrase-prior.pdf":return ["Alpha beta"]
    if name=="two-line-prior.pdf":return ["Alpha\nbeta"]
    if name=="uniform-prior.pdf":return ["Alpha beta\nGamma delta\nEpsilon"]
    if name=="split-range.pdf":return ["","Alpha\nbeta\nGamma\ndelta","Epsilon\nzeta\nEta\ntheta"]
    if CASES[name]["group"] in ("qualifier","split"):
        return ["\n".join(CASES[name]["raw"])]
    return BASELINE_FULL[name]

def expected_bodies(name,numbers,local):
    bodies=SPLIT_FULL.get(name,BASELINE_FULL[name]) if local else default_bodies(name)
    return [bodies[p-1] for p in numbers]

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
    # The actual stage38 baseline proved the mixed third page has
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
        count=1 if name=="multi-control.pdf" and pg==3 else 0
        for _ in range(count):
            block=blocks[idx]
            assert set(block)=={"type","mimeType","data"},block
            assert block["type"]=="image" and block["mimeType"]=="image/webp",block
            assert base64.b64decode(block["data"],validate=True),block
            page_images.append(block);idx+=1
        assert blocks[idx]==tblock(f"<!-- Page: {pg} -->\n{default_bodies(name)[pg-1]}"),result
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

report={"baseline_run":51894473848,"baseline_job":160443293133,"candidate_run":51895099226,"candidate_job":160445303611,"ordinary":{},"negative":{}}
with tempfile.TemporaryDirectory(prefix="aic-pdf-split-paragraph-native-") as td:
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
    env={**os.environ,"HTTP_PROXY":"http://127.0.0.1:1","HTTPS_PROXY":"http://127.0.0.1:1",
         "ALL_PROXY":"http://127.0.0.1:1","NO_PROXY":"127.0.0.1,localhost"}
    init={"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"desktop-commander-client","version":"1"}}
    try:
        server_log=bounded_logs(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{**env,"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent_log=bounded_logs(BIN/"agent",[base,root,"pdf-split-paragraph-readonly","--state-dir",lab/"agent-state"],"Pairing code:",env)
        code=re.search(r"Pairing code: ([A-Z0-9]+)",agent_log).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        deadline=time.monotonic()+30
        device=None
        while time.monotonic()<deadline:
            device=next((d["id"] for d in req("/devices")[1] if d["device_name"]=="pdf-split-paragraph-readonly" and d["status"]=="online"),None)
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
                  wr=={"status":"Ok","result":{"content":content("URL",n,list(range(1,n+1)),default_bodies(name),images)}})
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
            if name in SPLIT_FULL:
                old=BASELINE_FULL[name][0];new=local_bodies[0]
                line_count=len(CASES[name]["raw"]);split_count=new.count(" \n\n")-1
                check(name+" exact raw/compact JSON growth and nonshrinking",
                      len(new.encode())-len(old.encode())==4+2*split_count and
                      len(json.dumps(tblock(new),separators=(",",":")).encode())-
                      len(json.dumps(tblock(old),separators=(",",":")).encode())==8-line_count+4*split_count and split_count>=1)
            check(name+" native source bytes/mode/mtime unchanged",fingerprint(p)==initial[p])
        batch_paths=[paths[x] for x in ("tie-low.pdf","eight-max.pdf","nine-lines.pdf","half-minus-one.pdf","modal-plus-two.pdf","multi-control.pdf")]
        prior_batch_paths=[paths[x] for x in ("uniform-prior.pdf","token-prior.pdf","phrase-prior.pdf","two-line-prior.pdf","blank-prior.pdf")]
        qualifier_batch_paths=[p for name,p in paths.items() if CASES[name]["group"]=="qualifier"]
        split_batch_paths=[p for name,p in paths.items() if name in SPLIT_FULL]
        split_mixed_paths=[paths[x] for x in ("split-middle.pdf","tie-low.pdf","split-range.pdf","multi-control.pdf","phrase-prior.pdf","nine-lines.pdf")]
        assert len(split_batch_paths)==8 and len(split_mixed_paths)==6
        over_limit_paths=batch_paths+prior_batch_paths
        assert len(batch_paths)==6 and len(prior_batch_paths)==5 and len(qualifier_batch_paths)==10 and len(over_limit_paths)==11
        nb=batch(batch_paths);report["native_batch"]=nb
        check("native mixed batch exact physical text/images, proof-limited changes only",
              not error(nb) and nb["content"]==expected_batch(batch_paths,image_map) and "structuredContent" not in nb)
        np=batch(prior_batch_paths);report["native_prior_batch"]=np
        check("native prior-control batch exact historic public behavior",
              not error(np) and np["content"]==expected_batch(prior_batch_paths,image_map) and "structuredContent" not in np)
        nq=batch(qualifier_batch_paths);report["native_qualifier_batch"]=nq
        check("native all ten qualifying paragraphs batch exact",
              not error(nq) and nq["content"]==expected_batch(qualifier_batch_paths,image_map) and "structuredContent" not in nq)
        for label,selected in (("split",split_batch_paths),("split-mixed",split_mixed_paths)):
            result=batch(selected);report["native_"+label+"_batch"]=result
            check("native "+label+" exact batch with all proven page texts/images",
                  not error(result) and result["content"]==expected_batch(selected,image_map) and "structuredContent" not in result)
        no=batch(over_limit_paths);report["native_over_limit_batch"]=no
        check("native exact eleven-file preview cap refusal unchanged",
              no=={"content":[tblock("preview limit 10 files")],"isError":True})
        first_error=batch([outside,*over_limit_paths[:10]])
        check("eleven-file cap before outside per-file access",first_error==no)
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
        denied_target=root/"readonly-must-not-create.txt"
        denied=invoke("write_file",{"path":str(denied_target),"content":"synthetic read-only refusal"})
        report["negative"]["readonly_write"]=denied
        check("read-only device denies harmless synthetic create",error(denied) and not denied_target.exists())
        check("strict negatives preserve sources and alias",
              all(fingerprint(p)==v for p,v in negative_initial.items()) and os.readlink(alias)=="../outside.pdf")
        check("native recovery exact actual frozen split paragraph",
              read(paths["split-middle.pdf"])["content"]==content(paths["split-middle.pdf"],1,[1],SPLIT_FULL["split-middle.pdf"],[[]]))
        check("native recovery retains excluded nine-line control exact old body",
              read(paths["nine-lines.pdf"])["content"]==content(paths["nine-lines.pdf"],1,[1],BASELINE_FULL["nine-lines.pdf"],[[]]))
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
