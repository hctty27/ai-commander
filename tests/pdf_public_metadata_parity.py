"""Actual frozen PDF public metadata baseline. Synthetic only; markdown residual stays independent."""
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
import zipfile
import xml.etree.ElementTree as ET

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
assert MODE in ("baseline", "candidate")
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


MAX_BYTES = 1024 * 1024
PAGES = ["Alpha", "Beta"]
# title, author, XMP title, XMP creator. None means absent, "" means
# explicitly present empty /Info string. UTF-16 is used for the unusual case.
CASES = {
    "none.pdf": (None, None, None, None),
    "title.pdf": ("Title marker", None, None, None),
    "author.pdf": (None, "Author marker", None, None),
    "both.pdf": ("Info title", "Info author", None, None),
    "unusual (7 pages), Title path.pdf": ("中文🙂 (9 pages) \n, Author: unusual", "作者 (2 pages) \nTitle: unusual", None, None),
    "xmp.pdf": (None, None, "XMP title marker", "XMP creator marker"),
    "conflict.pdf": ("Conflicting Info title", "Conflicting Info author", "Conflicting XMP title", "Conflicting XMP creator"),
    "empty.pdf": ("", "", None, None),
}

def literal(value):
    # Ordinary ASCII /Info strings; encode Unicode explicitly per PDF format.
    try:
        b = value.encode("ascii")
    except UnicodeEncodeError:
        return b"<" + (b"\xfe\xff" + value.encode("utf-16-be")).hex().upper().encode("ascii") + b">"
    return b"(" + b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"

def content_stream(data, extra=b""):
    return b"<< /Length " + str(len(data)).encode() + b" " + extra + b" >>\nstream\n" + data + b"\nendstream"

def pdf_bytes(case):
    title, author, xtitle, xauthor = case
    objects = [
        b"", # Catalog assigned after optional metadata object.
        b"<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 7 0 R >> >> /Contents 4 0 R >>",
        content_stream(b"BT /F1 12 Tf 72 700 Td (Alpha) Tj ET"),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 7 0 R >> >> /Contents 6 0 R >>",
        content_stream(b"BT /F1 12 Tf 72 700 Td (Beta) Tj ET"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
    ]
    info_ref = b""
    if title is not None or author is not None:
        dictionary = b"<<"
        if title is not None:
            dictionary += b" /Title " + literal(title)
        if author is not None:
            dictionary += b" /Author " + literal(author)
        objects.append(dictionary+b" >>")
        info_ref = f" /Info {len(objects)} 0 R".encode()
    metadata_ref = b""
    if xtitle is not None or xauthor is not None:
        # Namespace URIs and literal XMP content only. No entity declarations,
        # external documents or executable content.
        import html
        xmp = ('<x:xmpmeta xmlns:x="adobe:ns:meta/">'
               '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
               '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/">')
        if xtitle is not None:
            xmp += '<dc:title><rdf:Alt><rdf:li xml:lang="x-default">' + html.escape(xtitle) + '</rdf:li></rdf:Alt></dc:title>'
        if xauthor is not None:
            xmp += '<dc:creator><rdf:Seq><rdf:li>' + html.escape(xauthor) + '</rdf:li></rdf:Seq></dc:creator>'
        xmp += "</rdf:Description></rdf:RDF></x:xmpmeta>"
        ET.fromstring(xmp)
        objects.append(content_stream(xmp.encode("utf-8"), b"/Type /Metadata /Subtype /XML"))
        metadata_ref = f" /Metadata {len(objects)} 0 R".encode()
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R" + metadata_ref + b" >>"
    data = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(f"{i} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref = len(data)
    data.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:
        data.extend(f"{off:010d} 00000 n \n".encode())
    data.extend(b"trailer\n<< /Size " + str(len(offsets)).encode() + b" /Root 1 0 R" + info_ref
                + b" >>\nstartxref\n" + str(xref).encode() + b"\n%%EOF\n")
    assert len(data) < 65536
    return bytes(data)

def make(p, data):
    p.write_bytes(data)
    p.chmod(0o640)
    os.utime(p, ns=(1600000000000000000, 1600000000000000000))

def fingerprint(p):
    return (hashlib.sha256(p.read_bytes()).hexdigest(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns)

def tblock(text):
    return {"type":"text", "text":text}

def summary(p, case, embedded):
    ti, au, _, _ = case
    s = "PDF file: " + str(p)
    if embedded and au:
        s += ", Author: " + au
    if embedded and ti:
        s += ", Title: " + ti
    return s + " (2 pages) \n"

def expected(p, case, embedded, native_body, selection="full"):
    # Preserve the known independent markdown residual exactly rather than
    # trimming or asserting a false page-body match.
    suffix = "" if native_body else " \n\n\n"
    numbers = {"full":[1,2], "limited":[2], "only":[]}[selection]
    return [tblock(summary(p,case,embedded)),
            *[tblock(f"<!-- Page: {n} -->\n{PAGES[n-1]}{suffix}") for n in numbers]]

def expected_info(p, case, embedded, parsed=True):
    lines = [
        f"size: {p.stat().st_size}",
        "created: <ISO timestamp>", "modified: <ISO timestamp>", "accessed: <ISO timestamp>",
        "isDirectory: false", "isFile: true", "permissions: 640", "fileType: binary",
        "isPdf: true", "totalPages: " + ("2" if parsed else "undefined"),
    ]
    if parsed and embedded:
        for label, val in [("title",case[0]),("author",case[1])]:
            if val:
                lines.extend((label + ": " + val).splitlines())
    return lines

def ui_meta(p):
    return {"fileName":p.name, "filePath":str(p), "fileType":"unsupported"}

def expected_batch(paths, native_body):
    # Original and native batch headers expose page count but never the
    # read_file summary metadata. Exact body residual remains explicit.
    suffix = "" if native_body else " \n\n\n"
    items = [tblock("\n".join(f"{p}: PDF file with 2 pages" for p in paths))]
    for p in paths:
        items.extend([tblock(f"\n--- {p} contents: ---\n"), *[tblock(v+suffix) for v in PAGES]])
    return items

def expected_physical(case):
    title,author,xtitle,xauthor=case
    return {"topTitlePresent":False,"topAuthorPresent":False,
            "infoTitlePresent":title is not None,"infoAuthorPresent":author is not None,
            "infoTitle":title,"infoAuthor":author,"xmpTitle":xtitle,
            "xmpCreator":[xauthor] if xauthor is not None else None,"pages":2}

def internal_metadata(case):
    ti,au,_,_=case
    data={"isPdf":True,"totalPages":2}
    if ti is not None:
        data["title"]=ti
    if au is not None:
        data["author"]=au
    return data

def worker(data, op, **kwargs):
    payload = {"op":op,"pdf":base64.b64encode(data).decode("ascii"),**kwargs}
    # Direct invocation of the same isolated worker mode used by the
    # product, with empty environment and no host paths/credentials.
    child=subprocess.run([str(BIN/"agent"),"--internal-pdf-worker"],input=json.dumps(payload).encode(),
                         capture_output=True,check=True,timeout=15,cwd="/",env={})
    assert len(child.stdout)<=2*1024*1024
    return json.loads(child.stdout)

def read(p, upstream=False, ui=False, selection="full"):
    args={"path":str(p)}
    if ui:
        args["origin"]="ui"
    if selection=="limited":
        args.update(offset=1,length=1)
    elif selection=="only":
        args["length"]=0
    return invoke("read_file",args,original=upstream)

def info(p, upstream=False):
    return invoke("get_file_info",{"path":str(p)},original=upstream)

def batch(paths, upstream=False):
    return invoke("read_multiple_files",{"paths":[str(p) for p in paths]},original=upstream)

def native_result_ok(r, values):
    return not error(r) and r["content"]==values

report={"mode":MODE,"original_commit":sha,"ordinary":{},"negative":{}}
with tempfile.TemporaryDirectory(prefix="aic-pdf-public-metadata-") as td:
    lab=pathlib.Path(td)
    root=lab/"allowed"
    root.mkdir()
    paths={}
    initial={}
    for name,case in CASES.items():
        p=root/name
        make(p,pdf_bytes(case))
        paths[name]=p
        initial[p]=fingerprint(p)
    outside=lab/"outside.pdf"
    make(outside,pdf_bytes(("OUTSIDE_SECRET_SYNTHETIC", "OUTSIDE_AUTHOR_SYNTHETIC",None,None)))
    alias=root/"outside-alias.pdf"
    alias.symlink_to("../outside.pdf")
    malformed=root/"malformed.pdf"
    make(malformed,b"%PDF-1.7\ninvalid synthetic PDF\n")
    oversize=root/"oversize.pdf"
    sample=paths["both.pdf"].read_bytes()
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
        warm=paths["none.pdf"]
        transient=("Error: Can't read none.pdf yet: Desktop Commander is still "
                   "loading its PDF reading support (it starts right after launch). Try again in a few seconds.")
        deadline=time.monotonic()+30
        while True:
            result=read(warm,True)
            if not error(result):
                report["warm"]=result
                warm_expected=expected(warm,CASES[warm.name],False,False)
                if result["content"] != warm_expected:
                    print("ORIGINAL_WARM_ACTUAL_EXPECTED",json.dumps({"actual":result,"expected":warm_expected},ensure_ascii=False),flush=True)
                check("actual frozen PDF package ready exact page bodies",result["content"]==warm_expected)
                break
            assert text(result)==transient,result
            assert time.monotonic()<deadline,"frozen PDF readiness deadline"
            time.sleep(1)
        check("original warm source unchanged",fingerprint(warm)==initial[warm])
        # This separate compiled-handler/parser probe tests actual frozen
        # PDFJS structure; it is not used to synthesize expected values.
        out=subprocess.run(["node",str(pathlib.Path(__file__).with_name("pdf_public_metadata_probe.mjs")),
                            str(UPSTREAM),json.dumps([str(p) for p in paths.values()])],
                           env={**env,"HOME":str(home)},check=True,timeout=90,capture_output=True,text=True)
        observations=json.loads(next(line[len("AIC_PDF_PHYSICAL_UI "):] for line in out.stdout.splitlines()
                                     if line.startswith("AIC_PDF_PHYSICAL_UI ")))
        check("actual frozen parser/UI returned every fixture",len(observations)==len(paths))
        for (name,p), observation in zip(paths.items(),observations):
            case=CASES[name]
            physical=observation["physical"]
            actual_ui=observation["ui"]
            vals={sel:read(p,True,False,sel) for sel in ("full","only","limited")}
            wire_ui=read(p,True,True)
            meta=info(p,True)
            report["ordinary"][name]={"physical":physical,"original":vals,"original_ui":actual_ui,
                                      "original_wire_ui":wire_ui,"original_info":meta}
            check(name+" actual frozen underlying nested metadata exact, root title/author absent",physical==expected_physical(case))
            for sel,r in vals.items():
                check(name+" actual frozen "+sel+" exact summary and markdown",
                      native_result_ok(r,expected(p,case,False,False,sel)) and "structuredContent" not in r)
            check(name+" actual compiled and wire UI exact public summary/page body/caller metadata",
                  native_result_ok(actual_ui,expected(p,case,False,False)) and actual_ui.get("structuredContent")==ui_meta(p)
                  and native_result_ok(wire_ui,expected(p,case,False,False))
                  and ("structuredContent" not in wire_ui or wire_ui["structuredContent"]==actual_ui["structuredContent"]))
            check(name+" actual frozen public get_info exact no embedded title/author",info_view(meta)==expected_info(p,case,False))
            check(name+" original parser and tools preserve source",fingerprint(p)==initial[p])
        # Exact batch shape control includes metadata and no-metadata copies;
        # separate page markdown gap is still explicitly retained.
        batch_paths=[paths["none.pdf"],paths["both.pdf"]]
        original_batch=batch(batch_paths,True)
        report["original_batch"]=original_batch
        check("actual frozen batch exact page markdown",native_result_ok(original_batch,expected_batch(batch_paths,False)))
        print("PASS all original-first gates",flush=True)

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
            case=CASES[name]
            record=report["ordinary"][name]
            vals={sel:read(p,False,False,sel) for sel in ("full","only","limited")}
            ui=read(p,False,True)
            meta=info(p)
            record.update(native=vals,native_ui=ui,native_info=meta)
            for sel,r in vals.items():
                reference=record["original"][sel]
                check(name+" native "+sel+" exact selected summary and unchanged markdown",
                      native_result_ok(r,expected(p,case,MODE=="baseline",True,sel)) and "structuredContent" not in r)
                check(name+" native "+sel+" metadata equality only if expected",
                      (r["content"][0]==reference["content"][0])==
                      (MODE!="baseline" or not (case[0] or case[1])))
                if sel!="only":
                    check(name+" native "+sel+" existing markdown residual explicitly differs",
                          r["content"][1:]!=reference["content"][1:])
            check(name+" native UI exact selected metadata and unchanged markdown/caller metadata",
                  native_result_ok(ui,expected(p,case,MODE=="baseline",True)) and ui.get("structuredContent")==ui_meta(p))
            check(name+" native public get_info exact selected fields",info_view(meta)==expected_info(p,case,MODE=="baseline"))
            check(name+" native info equality only if expected",
                  (info_view(meta)==info_view(record["original_info"]))==
                  (MODE!="baseline" or not (case[0] or case[1])))
            data=p.read_bytes()
            physical=worker(data,"Metadata")
            direct=worker(data,"Read",offset=0,length=2)
            record.update(native_internal_metadata=physical,native_default_read=direct)
            check(name+" native internal worker metadata still retains embedded /Info",
                  physical=={"status":"Ok","result":internal_metadata(case)})
            # The default internal presentation is also the URL caller's
            # shared worker default: preserve its existing header and page
            # payload. No network URL fetch is triggered in this isolated job.
            check(name+" native default worker/URL presentation unchanged",
                  direct=={"status":"Ok","result":{"content":expected("URL",case,True,True)}})
            check(name+" native all probes preserve bytes mode and mtime",fingerprint(p)==initial[p])
        nat_batch=batch(batch_paths)
        report["native_batch"]=nat_batch
        check("native exact unchanged batch markdown residual",
              native_result_ok(nat_batch,expected_batch(batch_paths,True)) and nat_batch["content"]!=original_batch["content"])
        for label,p in [("outside",outside),("outside-link",alias)]:
            vals={"read":read(p,False),"ui":read(p,False,True),"info":info(p),"batch":batch([p])}
            report["negative"][label]=vals
            check(label+" native strict read/UI/info denied without metadata leakage",
                  all(error(vals[k]) and "structuredContent" not in vals[k] for k in ("read","ui","info"))
                  and "OUTSIDE_SECRET_SYNTHETIC" not in json.dumps(vals) and "OUTSIDE_AUTHOR_SYNTHETIC" not in json.dumps(vals))
            check(label+" native batch only per-file denial",
                  not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
        for label,p in [("malformed",malformed),("oversize",oversize)]:
            vals={"read":read(p,False),"ui":read(p,False,True),"info":info(p),"batch":batch([p])}
            report["negative"][label]=vals
            check(label+" native parser/byte controls unchanged",
                  error(vals["read"]) and error(vals["ui"]) and "structuredContent" not in vals["ui"]
                  and not error(vals["batch"]) and len(vals["batch"]["content"])==1 and text(vals["batch"]).startswith(f"{p}: Error - "))
            check(label+" native bounded metadata fallback remains exact",info_view(vals["info"])==expected_info(p,(None,None,None,None),False,False))
            if label=="oversize":
                check("native oversized exact file byte refusal",all("file exceeds bounded read size" in text(vals[k]) for k in ("read","ui","batch")))
                check("native oversized exact worker input refusal",worker(p.read_bytes(),"Metadata")["status"]=="Error")
        check("strict negatives preserve all sources and outside symlink",
              all(fingerprint(p)==v for p,v in negative_initial.items()) and os.readlink(alias)=="../outside.pdf")
        check("native recovery after refusals",native_result_ok(read(paths["both.pdf"]),
              expected(paths["both.pdf"],CASES["both.pdf"],MODE=="baseline",True)))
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
