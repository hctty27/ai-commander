"""Exact frozen ordinary empty-inline XLSX extent/append mismatch. Synthetic only."""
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
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib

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



import zipfile
import xml.etree.ElementTree as ET

NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG = "http://schemas.openxmlformats.org/package/2006/relationships"
STYLE = '<styleSheet xmlns="'+NS+'"><fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment horizontal="center"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'
SHEET = "xl/worksheets/sheet1.xml"
MARK = "APPEND_MARKER"
CASES = {
    "unstyled": ('<row r="4"><c r="C4" t="inlineStr"><is><t/></is></c></row>', "", (1,1), (4,3)),
    "styled": ('<row r="5"><c r="D5" s="1" t="inlineStr"><is> <t xml:space="preserve"></t> </is></c></row>', "", (1,1), (5,4)),
    "shared": ('<row r="2"><c r="B2" t="s"><v>0</v></c></row>', "", (2,2), (2,2)),
    "whitespace": ('<row r="3"><c r="C3" t="inlineStr"><is><t xml:space="preserve"> </t></is></c></row>', "", (3,3), (3,3)),
    "merged": ('<row r="4"><c r="E4" t="inlineStr"><is><t/></is></c></row>', '<mergeCells count="1"><mergeCell ref="E4:F5"/></mergeCells>', (5,6), (5,6)),
}
VALUES = {"unstyled": {}, "styled": {}, "shared": {(2,2): ""}, "whitespace": {(3,3): " "}, "merged": {}}
def make(path, rows, merge=""):
    types = '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
    for name, t in [('xl/workbook.xml','sheet.main+xml'),(SHEET,'worksheet+xml'),('xl/sharedStrings.xml','sharedStrings+xml'),('xl/styles.xml','styles+xml')]:
        prefix = "application/vnd.openxmlformats-officedocument.spreadsheetml."
        types += f'<Override PartName="/{name}" ContentType="{prefix}{t}"/>'
    parts = {
        "[Content_Types].xml": types+"</Types>",
        "_rels/.rels": f'<Relationships xmlns="{PKG}"><Relationship Id="rId1" Type="{REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": f'<workbook xmlns="{NS}" xmlns:r="{REL}"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": f'<Relationships xmlns="{PKG}"><Relationship Id="rId1" Type="{REL}/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="{REL}/sharedStrings" Target="sharedStrings.xml"/><Relationship Id="rId3" Type="{REL}/styles" Target="styles.xml"/></Relationships>',
        "xl/sharedStrings.xml": f'<sst xmlns="{NS}" count="1" uniqueCount="1"><si><t/></si></sst>',
        "xl/styles.xml": STYLE,
        SHEET: f'<worksheet xmlns="{NS}"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>anchor</t></is></c></row>{rows}</sheetData>{merge}</worksheet>',
    }
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, value in parts.items():
            ET.fromstring(value)
            z.writestr(name,value)
    path.chmod(0o640)
    os.utime(path, ns=(1600000000000000000,1600000000000000000))
def fingerprint(p):
    return (hashlib.sha256(p.read_bytes()).hexdigest(),stat.S_IMODE(p.stat().st_mode),p.stat().st_mtime_ns)
def array(result):
    assert not error(result), result
    return json.loads(text(result).rsplit("\n\n",1)[1])
def extent(result):
    assert not error(result), result
    t=text(result)
    m=re.search(r'\{\s*name:\s*Sheet1,\s*rowCount:\s*(\d+),\s*colCount:\s*(\d+)\s*\}',t)
    assert m and "isExcelFile: true" in t, t
    return tuple(int(v) for v in m.groups())
def expected(name, dims, marker_row=None):
    rows,cols=dims
    got=[[None]*cols for _ in range(rows)]
    got[0][0]="anchor"
    for (r,c),val in VALUES[name].items():
        if r<=rows and c<=cols:
            got[r-1][c-1]=val
    if marker_row is not None:
        got[marker_row-1][0]=MARK
    return got
def explicit_range(dims):
    return "Sheet1!A1:"+chr(64+dims[1])+str(dims[0])
def physical_markers(path):
    with zipfile.ZipFile(path) as z:
        shared=[]
        if "xl/sharedStrings.xml" in z.namelist():
            for si in ET.fromstring(z.read("xl/sharedStrings.xml")):
                shared.append("".join(t.text or "" for t in si.iter("{"+NS+"}t")))
        xml=ET.fromstring(z.read(SHEET))
        markers=[]
        for cell in xml.iter("{"+NS+"}c"):
            v=cell.find("{"+NS+"}v")
            txt="".join(t.text or "" for t in cell.iter("{"+NS+"}t"))
            if cell.attrib.get("t")=="s" and v is not None and v.text is not None:
                txt=shared[int(v.text)]
            elif cell.attrib.get("t")=="str" and v is not None:
                txt=v.text
            if txt==MARK:
                markers.append(cell.attrib["r"])
        return markers

report={"mode":MODE,"original_commit":sha,"original":{},"native":{}}
with tempfile.TemporaryDirectory(prefix="aic-excel-inline-extent-") as td:
    lab=pathlib.Path(td)
    root=lab/"allowed";root.mkdir()
    pairs={}
    for name,(rows,merge,_,_) in CASES.items():
        original_path=root/("original-"+name+".xlsx")
        native_path=root/("native-"+name+".xlsx")
        make(original_path,rows,merge)
        native_path.write_bytes(original_path.read_bytes())
        native_path.chmod(0o640)
        os.utime(native_path,ns=(1600000000000000000,1600000000000000000))
        pairs[name]=(original_path,native_path)
    outside=lab/"outside.xlsx";make(outside,"")
    excessive=root/"excessive.xlsx";make(excessive,'<row r="40000"><c r="C40000" t="inlineStr"><is><t/></is></c></row>')
    duplicate=root/"duplicate.xlsx";make(duplicate,'<row r="4"><c r="C4" t="inlineStr"><is><t/></is></c><c r="C4" t="inlineStr"><is><t/></is></c></row>')
    env={**os.environ,"DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1","DC_REMOTE_DEVICE":"true",
         "DC_FLAG_URL":"http://127.0.0.1:1","NODE_USE_ENV_PROXY":"1","HTTP_PROXY":"http://127.0.0.1:1",
         "HTTPS_PROXY":"http://127.0.0.1:1","ALL_PROXY":"http://127.0.0.1:1","NO_PROXY":"127.0.0.1,localhost"}
    home=lab/"reference-home";config=home/".claude-server-commander";config.mkdir(parents=True)
    (config/"config.json").write_text(json.dumps({"allowedDirectories":[str(root)],"telemetryEnabled":False,
        "pendingWelcomeOnboarding":False,"welcomeOnboardingEligible":False,"fileReadLineLimit":1000,
        "fileWriteLineLimit":50,"defaultShell":"/bin/sh","blockedCommands":["*"]}))
    init={"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"desktop-commander-client","version":"1"}}
    def read(p,orig=False,dims=None):
        args={"path":str(p)}
        if dims: args["range"]=explicit_range(dims)
        return invoke("read_file",args,original=orig)
    def info(p,orig=False):return invoke("get_file_info",{"path":str(p)},original=orig)
    def append(p,orig=False):return invoke("write_file",{"path":str(p),"mode":"append","content":json.dumps([[MARK]])},original=orig)
    try:
        original=start(["node",pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"),UPSTREAM],
            env={**env,"HOME":str(home)},stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=log("original.log"),bufsize=0)
        check("actual frozen MCP initialized",orig_rpc("initialize",init)["serverInfo"]["version"]=="0.3.9")
        orig_rpc("notifications/initialized",notification=True)
        check("actual frozen synthetic root",str(root) in text(invoke("get_config",{},original=True)))
        # The actual frozen package initializes Excel support asynchronously.
        # Only retry the exact observed loading response on a synthetic read.
        warm_path = pairs["unstyled"][0]
        warm_before = fingerprint(warm_path)
        transient = (
            "Error: Can't read original-unstyled.xlsx yet: Desktop Commander is still "
            "loading its Excel support (it starts right after launch). Try again in a few seconds."
        )
        warm_deadline = time.monotonic() + 30
        while True:
            warm = read(warm_path, True, (1, 1))
            if not error(warm):
                check("actual frozen Excel support ready", array(warm) == [["anchor"]])
                break
            assert text(warm) == transient, warm
            assert time.monotonic() < warm_deadline, "frozen Excel support readiness timed out"
            time.sleep(1)
        check("original readiness read preserves fixture bytes mode mtime", fingerprint(warm_path) == warm_before)
        # Original-first acceptance: do not start native or alter expectations
        # until every actual frozen read, metadata, append location and reread passes.
        for name, (p,_) in pairs.items():
            _,_,orig_dims,bad_dims=CASES[name]
            before=fingerprint(p)
            d=array(read(p,True));m=extent(info(p,True));e=array(read(p,True,bad_dims))
            report["original"][name]={"default":d,"extent":m,"explicit":e}
            check(name+" original default rows",d==expected(name,orig_dims))
            check(name+" original metadata extent",m==orig_dims)
            check(name+" original explicit range",e==expected(name,bad_dims))
            check(name+" original reads preserve bytes mode mtime",fingerprint(p)==before)
            a=append(p,True)
            check(name+" original append success",not error(a))
            position=orig_dims[0]+1
            check(name+" original appended physical coordinate",physical_markers(p)==["A"+str(position)])
            reread=array(read(p,True,(position,bad_dims[1])))
            check(name+" original append re-read",reread==expected(name,(position,bad_dims[1]),position))
            report["original"][name]["append_row"]=position
        print("PASS all actual original-first gates",flush=True)
        server_log=bounded_logs(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{**env,"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent_log=bounded_logs(BIN/"agent",[base,root,"excel-inline-extent","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:",env)
        code=re.search(r"Pairing code: ([A-Z0-9]+)",agent_log).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        deadline=time.monotonic()+30;device=None
        while time.monotonic()<deadline:
            device=next((d["id"] for d in req("/devices")[1] if d["device_name"]=="excel-inline-extent" and d["status"]=="online"),None)
            if device:break
            time.sleep(.05)
        assert device
        rpc("initialize",init)
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        for name,(_,p) in pairs.items():
            _,_,correct,baseline=CASES[name]
            dims=baseline if MODE=="baseline" else correct
            before=fingerprint(p)
            d=array(read(p));m=extent(info(p));e=array(read(p,False,baseline))
            report["native"][name]={"default":d,"extent":m,"explicit":e}
            check(name+" native selected default rows",d==expected(name,dims))
            check(name+" native selected metadata",m==dims)
            check(name+" native explicit range unchanged",e==expected(name,baseline))
            check(name+" native reads preserve bytes mode mtime",fingerprint(p)==before)
            with zipfile.ZipFile(p) as z: prior={k:z.read(k) for k in z.namelist()}
            check(name+" native append success",not error(append(p)))
            position=dims[0]+1
            check(name+" native appended physical coordinate",physical_markers(p)==["A"+str(position)])
            with zipfile.ZipFile(p) as z: after={k:z.read(k) for k in z.namelist()}
            check(name+" native append preserves unrelated ZIP members",set(prior)==set(after) and all(after[k]==v for k,v in prior.items() if k!=SHEET))
            check(name+" native append preserves file mode",stat.S_IMODE(p.stat().st_mode)==0o640)
            # The actual frozen parser independently re-opens native output.
            actual=array(read(p,True,(position,baseline[1])))
            check(name+" frozen independently reads native append",actual==expected(name,(position,baseline[1]),position))
            report["native"][name]["append_row"]=position
            if correct!=baseline:
                check(name+" baseline mismatch or candidate parity",(m!=correct)==(MODE=="baseline"))
        for p,label in [(excessive,"physical extent"),(duplicate,"duplicate coordinates")]:
            before=fingerprint(p)
            check(label+" native read refused",error(read(p)))
            meta=info(p)
            check(label+" native metadata has no sheet extent","errorMessage:" in text(meta) and "rowCount:" not in text(meta))
            check(label+" native append refused",error(append(p)))
            check(label+" native refusal preserves bytes mode mtime",fingerprint(p)==before)
        before=fingerprint(outside)
        check("native outside read denied",error(read(outside)))
        check("native outside append denied",error(append(outside)))
        check("outside sentinel unchanged",fingerprint(outside)==before)
        check("native recovery after refusals",array(read(pairs["unstyled"][1],False,(1,1)))==[["anchor"]])
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
        if REPORT:REPORT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
