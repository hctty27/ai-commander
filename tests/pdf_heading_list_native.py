"""Native regression of actual stage56 original-first CI52005810500/job160796398893.
Synthetic report and checklist fixtures; exact public response bodies from actual timestamps.
No upstream checkout or external network required.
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




def line(text, y, size=12, font="F1", x=72):
    return (text,y,size,font,x)
paragraph=[
    line("The server records each accepted request.",644),
    line("All records are retained for thirty days.",628),
    line("The operator can inspect the daily totals.",612),
    line("Failures are counted separately.",596),
]
heading=[
    line("Service overview",710,24,"F2"),line("Current status",670,16,"F2"),*paragraph,
    line("Next steps",548,16,"F2"),line("Review the report before the weekly meeting.",522),
    line("Archive the completed tasks in the project folder.",506),
]
checklist=[
    line("Deployment checklist",710,24,"F2"),line("Before deployment",670,16,"F2"),
    line("Verify the current configuration.",644),line("1. Inspect the service logs.",612,12,"F1",86),
    line("2. Confirm the database is ready.",596,12,"F1",86),
    line("3. Run the smoke tests.",580,12,"F1",86),line("After deployment",536,16,"F2"),
    line("Check the public endpoint.",510),line("Record the result in the release notes.",494),
]
all_normal=[(t,y,12,"F1",x) for t,y,s,f,x in heading]
bold_only=[(t,y,12,f,x) for t,y,s,f,x in heading]
size_only=[(t,y,s,"F1",x) for t,y,s,f,x in heading]
def pdf_bytes(pages, remap=False, matrix=False, crop=False, inherit_rotate=False):
    objects=["",""]
    def add(s):
        objects.append(s)
        return len(objects)
    regular=add("<< /Type /Font /Subtype /Type1 /BaseFont /"+("Courier" if remap else "Helvetica")+" /Encoding /WinAnsiEncoding >>")
    bold=add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    kids=[]
    for rows in pages:
        streams=[]
        for text,y,size,font,x in rows:
            assert all(32<=ord(c)<=126 for c in text)
            text=re.sub(r"([\\\\()])",r"\\\1",text)
            transform="1 0 1 1" if matrix else "1 0 0 1"
            streams.append(f"BT /{font} {size} Tf {transform} {x} {y} Tm ({text}) Tj ET")
        stream="\n".join(streams)+"\n"
        cid=add(f"<< /Length {len(stream.encode('ascii'))} >>\nstream\n{stream}endstream")
        geometry=" /CropBox [0 0 600 780]" if crop else ""
        kids.append(add(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {regular} 0 R /F2 {bold} 0 R >> >> /Contents {cid} 0 R{geometry} >>"))
    objects[0]="<< /Type /Catalog /Pages 2 0 R >>"
    objects[1]="<< /Type /Pages /Kids ["+" ".join(f"{k} 0 R" for k in kids)+f"] /Count {len(kids)}"+(" /Rotate 90" if inherit_rotate else "")+" >>"
    body="%PDF-1.4\n"
    offsets=[]
    for i,obj in enumerate(objects,1):
        offsets.append(len(body.encode("ascii")))
        body+=f"{i} 0 obj\n{obj}\nendobj\n"
    xref=len(body.encode("ascii"))
    body+=f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n"
    body+="".join(f"{off:010d} 00000 n \n" for off in offsets)
    body+=f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
    return body.encode("ascii")

FIXTURES={
    "heading-report.pdf":[heading],
    "deployment-checklist.pdf":[checklist],
    "uniform-control.pdf":[all_normal],
    "bold-only-control.pdf":[bold_only],
    "size-only-control.pdf":[size_only],
    "two-page-report.pdf":[heading,checklist],
}
GOLD=json.loads(r'''{"heading-report.pdf:full":["<!-- Page: 1 -->\n# Service overview \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"heading-report.pdf:first":["<!-- Page: 1 -->\n# Service overview \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"heading-report.pdf:tail":["<!-- Page: 1 -->\n# Service overview \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"heading-report.pdf:zero":[],"heading-report.pdf:past":[],"deployment-checklist.pdf:full":["<!-- Page: 1 -->\n# Deployment checklist \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n"],"deployment-checklist.pdf:first":["<!-- Page: 1 -->\n# Deployment checklist \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n"],"deployment-checklist.pdf:tail":["<!-- Page: 1 -->\n# Deployment checklist \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n"],"deployment-checklist.pdf:zero":[],"deployment-checklist.pdf:past":[],"uniform-control.pdf:full":["<!-- Page: 1 -->\nService overview \n\nCurrent status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\nNext steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"uniform-control.pdf:first":["<!-- Page: 1 -->\nService overview \n\nCurrent status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\nNext steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"uniform-control.pdf:tail":["<!-- Page: 1 -->\nService overview \n\nCurrent status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\nNext steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"uniform-control.pdf:zero":[],"uniform-control.pdf:past":[],"bold-only-control.pdf:full":["<!-- Page: 1 -->\n**Service overview** \n\n**Current status** \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n**Next steps** \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"bold-only-control.pdf:first":["<!-- Page: 1 -->\n**Service overview** \n\n**Current status** \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n**Next steps** \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"bold-only-control.pdf:tail":["<!-- Page: 1 -->\n**Service overview** \n\n**Current status** \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n**Next steps** \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"bold-only-control.pdf:zero":[],"bold-only-control.pdf:past":[],"size-only-control.pdf:full":["<!-- Page: 1 -->\n# Service overview \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"size-only-control.pdf:first":["<!-- Page: 1 -->\n# Service overview \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"size-only-control.pdf:tail":["<!-- Page: 1 -->\n# Service overview \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"size-only-control.pdf:zero":[],"size-only-control.pdf:past":[],"two-page-report.pdf:full":["<!-- Page: 1 -->\n# Service overview \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n","<!-- Page: 2 -->\n# Deployment checklist \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n"],"two-page-report.pdf:first":["<!-- Page: 1 -->\n# Service overview \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n"],"two-page-report.pdf:tail":["<!-- Page: 2 -->\n# Deployment checklist \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n"],"two-page-report.pdf:zero":[],"two-page-report.pdf:past":[]}''')
# Old native fallback responses were exactly equal to candidate in the same CI,
# from SHA-256 verified artifact 17935315277. They are NOT original goldens.
CONTROL_GOLD=json.loads(r'''{"unsupported-font.pdf:full":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"unsupported-font.pdf:first":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"unsupported-font.pdf:tail":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"unsupported-matrix.pdf:full":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"unsupported-matrix.pdf:first":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"unsupported-matrix.pdf:tail":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"inherited-rotation.pdf:full":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"inherited-rotation.pdf:first":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"inherited-rotation.pdf:tail":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"nondefault-crop.pdf:full":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"nondefault-crop.pdf:first":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"nondefault-crop.pdf:tail":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"unsupported-size.pdf:full":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"unsupported-size.pdf:first":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"unsupported-size.pdf:tail":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"unsupported-list.pdf:full":["<!-- Page: 1 -->\nDeployment checklist\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n8. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes."],"unsupported-list.pdf:first":["<!-- Page: 1 -->\nDeployment checklist\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n8. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes."],"unsupported-list.pdf:tail":["<!-- Page: 1 -->\nDeployment checklist\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n8. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes."],"unsupported-indent.pdf:full":["<!-- Page: 1 -->\nDeployment checklist\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes."],"unsupported-indent.pdf:first":["<!-- Page: 1 -->\nDeployment checklist\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes."],"unsupported-indent.pdf:tail":["<!-- Page: 1 -->\nDeployment checklist\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes."],"mixed-selected.pdf:full":["<!-- Page: 1 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 2 -->\nService overview\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."]}''')
HASHES=json.loads(r'''{"heading-report.pdf":"2576a4fe5751caa473cb060b2b63d53e5f9b030effb9f7c1dbf560272769ee43","deployment-checklist.pdf":"5b2430997f022eefb9379db0135a039bbf8633cf2f86b93a20a55171f59d3d0a","uniform-control.pdf":"eb117e89b32d604741d8bdd427dbebacf88b3d24183a7cd4b0486d6f5f0390dc","bold-only-control.pdf":"8729b0f7d25e6a9a9802aa6d441fcc2101973c94cd1e9d1d64df1e80f3cbd800","size-only-control.pdf":"acebf8247081529708926f7579245b47faa14504af9c58cab976d496d18706fc","two-page-report.pdf":"a96cc69bbf7c3796cb2a3c6057d5d27cb875538dc257478485f918a7805df307","unsupported-font.pdf":"cc2df9c1b28333c9c37625f6854629b67962047932abe08156982c6f20b12fec","unsupported-matrix.pdf":"6a40e4bae6fbacd2e116eea020901f708b3f551affa4055ced7b043e8e4ed4f2","inherited-rotation.pdf":"8ac5ff36e211fa65590cec077fff689ae0dccb3205b72dc7922eae9654a0bb83","nondefault-crop.pdf":"8ad5a5e02803773a56b4e61bf37637a15818ff5c1d5b96da9996d048a5d9d1a9","unsupported-size.pdf":"6a9fd2ecbbc528f7cabb5bdb36ae0eda804341cf80cab9a75d9ea46e1b6eeeb6","unsupported-list.pdf":"71df16269468e4ed168140e7e6c5d0adb9a7b8406a33e410556fd04be3b80eb3","unsupported-indent.pdf":"8cc9667113fcdd1a19492440c396452d463faafdb74b8501c9c98b71607f8769","mixed-selected.pdf":"db09642a82819973320cf705dd19362c3364c62d02bb1fc9b15747b207109ad5"}''')
CONTROLS={
    "unsupported-font.pdf":([heading],{"remap":True}),
    "unsupported-matrix.pdf":([heading],{"matrix":True}),
    "inherited-rotation.pdf":([heading],{"inherit_rotate":True}),
    "nondefault-crop.pdf":([heading],{"crop":True}),
    "unsupported-size.pdf":([[(t,y,18 if i==1 else size,f,x) for i,(t,y,size,f,x) in enumerate(heading)]],{}),
    "unsupported-list.pdf":([[("8. Confirm the database is ready." if i==4 else t,y,size,f,x) for i,(t,y,size,f,x) in enumerate(checklist)]],{}),
    "unsupported-indent.pdf":([[(t,y,size,f,100 if i==4 else x) for i,(t,y,size,f,x) in enumerate(checklist)]],{}),
    "mixed-selected.pdf":([heading,all_normal],{}),
}
def selections(n):
    return {
        "full":{},
        "first":{"offset":0,"length":1},
        "tail":{"offset":-1,"length":1},
        "zero":{"offset":0,"length":0},
        "past":{"offset":n+1,"length":1},
    }
def tblock(value):
    return {"type":"text","text":value}
def fingerprint(p):
    st=p.stat()
    return hashlib.sha256(p.read_bytes()).hexdigest(),stat.S_IMODE(st.st_mode),st.st_mtime_ns,st.st_dev,st.st_ino
with tempfile.TemporaryDirectory(prefix="aic-pdf-report-native-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
    paths={};initial={}
    for name,pages in FIXTURES.items():
        p=root/name
        p.write_bytes(pdf_bytes(pages));p.chmod(0o640)
        assert p.stat().st_size<8192
        paths[name]=p;initial[p]=fingerprint(p)
    for name,(pages,options) in CONTROLS.items():
        p=root/name
        p.write_bytes(pdf_bytes(pages,**options));p.chmod(0o640)
        paths[name]=p;initial[p]=fingerprint(p)
    check("all 14 fixture bytes match actual isolated CI hashes",set(paths)==set(HASHES) and all(initial[p][0]==HASHES[name] for name,p in paths.items()))
    env={**os.environ}
    init={"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"desktop-commander-client","version":"1"}}
    try:
        server_log=bounded_logs(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{**env,"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent_log=bounded_logs(BIN/"agent",[base,root,"pdf-report-readonly","--state-dir",lab/"agent-state"],"Pairing code:",env)
        code=re.search(r"Pairing code: ([A-Z0-9]+)",agent_log).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        deadline=time.monotonic()+30
        device=None
        while time.monotonic()<deadline:
            device=next((d["id"] for d in req("/devices")[1] if d["device_name"]=="pdf-report-readonly" and d["status"]=="online"),None)
            if device:break
            time.sleep(.05)
        assert device
        rpc("initialize",init)
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        seen=set()
        for name in FIXTURES:
            p=paths[name]
            total=len(FIXTURES[name])
            for kind,args in selections(total).items():
                label=name+":"+kind
                actual=invoke("read_file",{"path":str(p),**args})
                expected={"content":[tblock(f"PDF file: {p} ({total} pages) \n"),*[tblock(body) for body in GOLD[label]]]}
                check(label+" exact frozen original public wire",actual==expected)
                seen.add(label)
        check("all 30 captured original layouts exercised",seen==set(GOLD) and len(seen)==30)
        controls_seen=set()
        for name,(pages,_) in CONTROLS.items():
            p=paths[name]
            total=len(pages)
            for kind,args in selections(total).items():
                label=name+":"+kind
                if label not in CONTROL_GOLD:continue
                actual=invoke("read_file",{"path":str(p),**args})
                expected={"content":[tblock(f"PDF file: {p} ({total} pages) \n"),*[tblock(body) for body in CONTROL_GOLD[label]]]}
                check(label+" exact prior native fallback wire",actual==expected)
                controls_seen.add(label)
        check("all 22 captured fallback layouts exercised",controls_seen==set(CONTROL_GOLD) and len(controls_seen)==22)
        check("synthetic PDF bytes, identity, mode, mtime unchanged",all(fingerprint(p)==before for p,before in initial.items()))
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
