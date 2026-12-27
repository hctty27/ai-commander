"""Actual original and native MCP shared-formula cache display parity."""
import json
import os
import pathlib
import re
import secrets
import subprocess
import tempfile
import time
import sys
import urllib.error
import urllib.request

BIN = pathlib.Path(os.environ.get("AIC_XLSX_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug"))
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
owner = secrets.token_urlsafe(32)
session = None
protocol = "2025-11-25"
seq = 0
procs = []
logs = []


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


def poll(fn, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = fn()
        if result:
            return result
        time.sleep(.05)
    raise AssertionError("expected fixture state did not appear")


def req(path, body=None, auth=owner, mcp=False):
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Bearer " + auth
    if mcp:
        headers["Accept"] = "application/json, text/event-stream"
        if session:
            headers["Mcp-Session-Id"] = session
        if body.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = protocol
    request = urllib.request.Request(
        base + path,
        data=None if body is None else json.dumps(body).encode(),
        headers=headers,
    )
    try:
        response = HTTP.open(request, timeout=10)
    except urllib.error.HTTPError as e:
        response = e
    with response:
        raw = response.read().decode()
        if raw.startswith(("event:", "data:")):
            vals = [json.loads(v[5:].strip()) for v in raw.splitlines() if v.startswith("data:")]
            parsed = next((v for v in reversed(vals) if "result" in v or "error" in v), {})
        else:
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {"text": raw}
        return response.status, parsed, response.headers


def rpc(method, params):
    global seq, session, protocol
    seq += 1
    st, b, h = req("/mcp", {"jsonrpc": "2.0", "id": seq, "method": method, "params": params}, mcp=True)
    assert st == 200 and "result" in b, (st, b)
    if h.get("Mcp-Session-Id"):
        session = h["Mcp-Session-Id"]
    if method == "initialize":
        protocol = b["result"]["protocolVersion"]
    return b["result"]


def result_for(call_id):
    r = rpc("tools/call", {"name": "get_tool_result", "arguments": {"call_id": call_id}})
    return r.get("structuredContent", {}).get("result")


def call(name, args):
    r = rpc("tools/call", {"name": name, "arguments": args})
    call_id = r.get("structuredContent", {}).get("call_id")
    return poll(lambda: result_for(call_id)) if call_id and name != "get_tool_result" else r


def start(exe, args, marker, env=None):
    path = lab / ("proc-" + str(len(procs)) + ".log")
    f = path.open("w")
    p = subprocess.Popen([str(exe), *map(str, args)], stdout=f, stderr=subprocess.STDOUT,
                         env={**os.environ, **(env or {})})
    logs.append(f)
    procs.append(p)

    def ready():
        out = path.read_text()
        assert p.poll() is None, out
        return out if marker in out else None

    return p, poll(ready)



import base64
import io
import zipfile

def members(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {n:archive.read(n) for n in archive.namelist()}

def mutate(data, change, unsafe=False):
    with zipfile.ZipFile(io.BytesIO(data)) as original:
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as output:
            for info in original.infolist():
                b=original.read(info.filename)
                if info.filename=="xl/worksheets/sheet1.xml":
                    b=change(b.decode("utf-8")).encode("utf-8")
                output.writestr(info,b)
            if unsafe:
                output.writestr("../outside-shared-formula.txt","not extracted")
        return buf.getvalue()

def replace_one(xml,old,new):
    assert old in xml,old
    return xml.replace(old,new,1)

def test_fixture(root, device, call, check, fixture, mode):
    initial=base64.b64decode(fixture["initial"],validate=True)
    original_parts=members(initial)
    before_xml=original_parts["xl/worksheets/sheet1.xml"].decode("utf-8")
    assert 'ref="B2:D4"' in before_xml and 'r="C3"><f t="shared" si="0"/>' in before_xml
    fn=root/"fixture.xlsx";fn.write_bytes(initial);fn.chmod(0o640)
    alt=root/"fixture.xlsm";alt.write_bytes(initial);alt.chmod(0o640)
    unicode_bytes=base64.b64decode(fixture["unicodeInitial"],validate=True)
    unicode_file=root/"unicode.xlsx";unicode_file.write_bytes(unicode_bytes);unicode_file.chmod(0o640)
    def invoke(tool,**args):return call(tool,{"deviceId":device,**args})
    def read_cases(p):
        result=[]
        for params in fixture["cases"]:
            r=invoke("read_file",path=str(p),**params)
            assert not r.get("isError"),(p.name,params,r)
            result.append(r["content"][0]["text"].replace(str(p),"<FILE>"))
        return result
    def rows(text):
        return json.loads(text.split("\n\n")[-1])
    actual=read_cases(fn)
    alternate=read_cases(alt)
    check("XLSX and ordinary XLSM extension read same workbook semantics",actual==alternate)
    check("read-only workbook bytes and permissions unchanged",fn.read_bytes()==initial and alt.read_bytes()==initial and fn.stat().st_mode&0o777==0o640 and alt.stat().st_mode&0o777==0o640)
    if mode=="baseline":
        print("BASELINE RECT",json.dumps(rows(actual[0]),ensure_ascii=False),flush=True)
        check("baseline rectangular shared formula follower cache display differs from original",actual[0]!=fixture["original"][0])
        check("baseline vertical/horizontal shared and ordinary formula controls match original",actual[4:]==fixture["original"][4:])
        bad=invoke("read_file",path=str(unicode_file),sheet="Shared Rect",range="F2:F4")
        print("BASELINE UNICODE",json.dumps(bad,ensure_ascii=False),flush=True)
        check("baseline invalid UTF8 from unnecessary Unicode shared formula expansion",bad.get("isError") is True and "fail to convert cell name" in bad["content"][0]["text"] and unicode_file.read_bytes()==unicode_bytes)
        return
    for i,(got,want) in enumerate(zip(actual,fixture["original"])):
        check("candidate exact original read including typed caches, pagination and controls "+str(i),got==want)
    check("candidate Unicode shared formula cache output exact without translation",read_cases(unicode_file)==fixture["original"] and unicode_file.read_bytes()==unicode_bytes and unicode_file.stat().st_mode&0o777==0o640)
    def edit(path,range,content):
        return invoke("edit_block",file_path=str(path),range=range,content=content)
    for cell in ["B2","C3","D4"]:
        r=edit(fn,"'Shared Rect'!"+cell,[[99]])
        check("complex shared formula edit remains refused "+cell,r.get("isError") is True and fn.read_bytes()==initial)
    r=edit(fn,"'Shared Rect'!A1",[["changed neighbor"]])
    check("ordinary neighboring cell still edits",not r.get("isError"))
    after=members(fn.read_bytes())
    check("all unrelated ZIP members remain exact",set(after)==set(original_parts) and all(v==after[k] for k,v in original_parts.items() if k!="xl/worksheets/sheet1.xml"))
    # Exact unchanged original formula XML and caches, not a rewritten/evaluated formula.
    cell_xml=lambda b: [m.group(0) for m in re.finditer(rb'<c\b[^>]*>.*?</c>',b,re.S) if b'<f' in m.group(0)]
    check("every shared and ordinary formula/cache XML unchanged",cell_xml(after["xl/worksheets/sheet1.xml"])==cell_xml(original_parts["xl/worksheets/sheet1.xml"]))
    check("post-edit exact original read output",read_cases(fn)==fixture["after"] and fn.stat().st_mode&0o777==0o640)

    # Each mutation independently based on the original valid archive; no large expansion is executed.
    invalid={
        "missing-si":lambda x:replace_one(x,'<f t="shared" si="0"/>','<f t="shared"/>'),
        "nonnumeric-si":lambda x:replace_one(x,'<f t="shared" si="0"/>','<f t="shared" si="bad"/>'),
        "orphan-si":lambda x:replace_one(x,'<f t="shared" si="0"/>','<f t="shared" si="57"/>'),
        "outside-ref":lambda x:replace_one(x,'ref="B2:D4"','ref="B2:B4"'),
        "huge-ref":lambda x:replace_one(x,'ref="B2:D4"','ref="B2:XFD1048576"'),
        "invalid-ref":lambda x:replace_one(x,'ref="B2:D4"','ref="B2:XFE4"'),
        "duplicate-master":lambda x:replace_one(x,'<f t="shared" si="0"/>','<f t="shared" ref="C2:C4" si="0">1</f>'),
        "master-outside-ref":lambda x:replace_one(x,'ref="B2:D4"','ref="C2:D4"'),
        "follower-with-text":lambda x:replace_one(x,'<f t="shared" si="0"/>','<f t="shared" si="0">1</f>'),
        "malformed-xml":lambda x:replace_one(x,'A2*2</f>','A2*2</wrong>'),
    }
    for name,mod in invalid.items():
        p=root/(name+".xlsx")
        raw=mutate(initial,mod);p.write_bytes(raw)
        r=invoke("read_file",path=str(p),sheet="Shared Rect",range="B2:D4")
        assert r.get("isError") is True,(name,r)
        check("invalid shared formula/ref/XML refused unchanged "+name,p.read_bytes()==raw)
    p=root/"unsafe.xlsx";raw=mutate(initial,lambda x:x,True);p.write_bytes(raw)
    r=invoke("read_file",path=str(p),sheet="Shared Rect",range="B2:D4")
    check("unsafe ZIP member refused unchanged",r.get("isError") is True and p.read_bytes()==raw and not (root.parent/"outside-shared-formula.txt").exists())
    check("valid workbook still reads after refused inputs",read_cases(fn)==fixture["after"])
    check("no staged leftovers",all(not p.name.startswith(".ai-commander-") for p in root.iterdir()))

def main():
    global lab,base
    mode=sys.argv[1]
    if mode=="seed-windows":
        # The existing disposable Windows standard-account harness calls
        # this only for its newly-created synthetic Allowed directory.
        root=pathlib.Path(sys.argv[2])
        fixture=json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
        initial=base64.b64decode(fixture["initial"],validate=True)
        for ext in ("xlsx","xlsm"):
            (root/("shared-fixture."+ext)).write_bytes(initial)
        (root/"unicode-shared.xlsx").write_bytes(base64.b64decode(fixture["unicodeInitial"],validate=True))
        (root/"invalid-shared.xlsx").write_bytes(mutate(initial,
            lambda x:replace_one(x,'ref="B2:D4"','ref="B2:B4"')))
        return
    assert mode in ("baseline","candidate")
    fixture=json.loads(pathlib.Path(sys.argv[2] if len(sys.argv)>2 else pathlib.Path(__file__).with_name("excel_shared_formula_fixture.json")).read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="aic-shared-formula-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
        try:
            server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
            base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
            agent,out=start(BIN/"agent",[base,root,"shared-formula-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
            code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
            assert req("/device/approve",{"user_code":code})[0]==200
            device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="shared-formula-fixture" and d["status"]=="online"),None))
            rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"shared-formula-fixture","version":"1"}})
            req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
            test_fixture(root,device,call,check,fixture,mode)
        finally:
            for proc in reversed(procs):
                proc.terminate()
                try:proc.wait(4)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
            for log in logs:log.close()

if __name__=="__main__":
    main()
