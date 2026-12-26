"""Native regression of actual stage57 original-first CI52016291544/job160829997447.
Synthetic report and checklist fixtures; exact public response bodies from actual timestamps.
No upstream checkout or external network required.
"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import subprocess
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

def pdf_bytes(pages, inherited_rotate=False, inherited_resources=False, malformed_last=False):
    objects=["",""]
    def add(s):
        objects.append(s)
        return len(objects)
    regular=add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    bold=add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    resources=f"/Resources << /Font << /F1 {regular} 0 R /F2 {bold} 0 R >> >>"
    kids=[]
    for i,rows in enumerate(pages):
        streams=[]
        for text,y,size,font,x in rows:
            assert all(32<=ord(c)<=126 for c in text)
            text=re.sub(r"([\\()])",r"\\\1",text)
            streams.append(f"BT /{font} {size} Tf 1 0 0 1 {x} {y} Tm ({text}) Tj ET")
        stream="\n".join(streams)+"\n"
        if malformed_last and i==len(pages)-1:
            stream="BT /F1 12 Tf 1 0 0 1 72 710 Tm (unclosed string Tj ET\n"
        cid=add(f"<< /Length {len(stream.encode('ascii'))} >>\nstream\n{stream}endstream")
        kid_resources="" if inherited_resources else resources+" "
        kids.append(add(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] {kid_resources}/Contents {cid} 0 R >>"))
    objects[0]="<< /Type /Catalog /Pages 2 0 R >>"
    objects[1]="<< /Type /Pages /Kids ["+" ".join(f"{k} 0 R" for k in kids)+f"] /Count {len(kids)}"+(" /Rotate 90" if inherited_rotate else "")+(" "+resources if inherited_resources else "")+" >>"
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

def repeat(n,rows_at):
    return [[(t+" "+str(i+1) if j==0 else t,y,s,f,x) for j,(t,y,s,f,x) in enumerate(rows_at(i))] for i in range(n)]

def alternating(i):
    return heading if i%2==0 else checklist

FIXTURES={
    "four-page-control.pdf":(repeat(4,alternating),{}),
    "five-page-report.pdf":(repeat(5,alternating),{}),
    "twelve-page-report.pdf":(repeat(12,alternating),{}),
    "twenty-page-report.pdf":(repeat(20,alternating),{}),
    "mixed-inventory-long.pdf":(repeat(12,lambda i:alternating(i) if 3<=i<=6 else all_normal),{}),
    "inherited-rotate-long.pdf":(repeat(5,alternating),{"inherited_rotate":True}),
    "inherited-resources-long.pdf":(repeat(5,alternating),{"inherited_resources":True}),
    "malformed-unselected-long.pdf":(repeat(5,alternating),{"malformed_last":True}),
}
# Actual artifact17937993620, 20 frozen reference wires and 33 old-native controls.
GOLD=json.loads(r'''{"bodies":["<!-- Page: 1 -->\n# Service overview 1 \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n","<!-- Page: 3 -->\n# Service overview 3 \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n","<!-- Page: 4 -->\n# Deployment checklist 4 \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n","<!-- Page: 2 -->\n# Deployment checklist 2 \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n","<!-- Page: 5 -->\n# Service overview 5 \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n","<!-- Page: 1 -->\nService overview 1\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 2 -->\nDeployment checklist 2\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes.","<!-- Page: 3 -->\nService overview 3\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 4 -->\nDeployment checklist 4\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes.","<!-- Page: 5 -->\nService overview 5\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 7 -->\n# Service overview 7 \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n","<!-- Page: 12 -->\n# Deployment checklist 12 \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n","<!-- Page: 6 -->\n# Deployment checklist 6 \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n","<!-- Page: 8 -->\n# Deployment checklist 8 \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n","<!-- Page: 10 -->\n# Deployment checklist 10 \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n","<!-- Page: 11 -->\n# Service overview 11 \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n","<!-- Page: 6 -->\nDeployment checklist 6\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes.","<!-- Page: 7 -->\nService overview 7\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 8 -->\nDeployment checklist 8\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes.","<!-- Page: 9 -->\nService overview 9\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 10 -->\nDeployment checklist 10\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes.","<!-- Page: 11 -->\nService overview 11\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 12 -->\nDeployment checklist 12\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes.","<!-- Page: 20 -->\n# Deployment checklist 20 \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n","<!-- Page: 9 -->\n# Service overview 9 \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n","<!-- Page: 18 -->\n# Deployment checklist 18 \n\n## Before deployment \n\nVerify the current configuration. \n\n1. Inspect the service logs. \n\n2. Confirm the database is ready. \n\n3. Run the smoke tests. \n\n## After deployment \n\nCheck the public endpoint. Record the result in the release notes. \n\n\n","<!-- Page: 19 -->\n# Service overview 19 \n\n## Current status \n\nThe server records each accepted request. All records are retained for thirty days. The operator can inspect the daily totals. Failures are counted separately. \n\n## Next steps \n\nReview the report before the weekly meeting. Archive the completed tasks in the project folder. \n\n\n","<!-- Page: 13 -->\nService overview 13\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 14 -->\nDeployment checklist 14\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes.","<!-- Page: 15 -->\nService overview 15\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 16 -->\nDeployment checklist 16\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes.","<!-- Page: 17 -->\nService overview 17\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 18 -->\nDeployment checklist 18\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes.","<!-- Page: 19 -->\nService overview 19\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 20 -->\nDeployment checklist 20\nBefore deployment\nVerify the current configuration.\n1. Inspect the service logs.\n2. Confirm the database is ready.\n3. Run the smoke tests.\nAfter deployment\nCheck the public endpoint.\nRecord the result in the release notes.","<!-- Page: 12 -->\nService overview 12\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 2 -->\nService overview 2\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 8 -->\nService overview 8\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder.","<!-- Page: 10 -->\nService overview 10\nCurrent status\nThe server records each accepted request.\nAll records are retained for thirty days.\nThe operator can inspect the daily totals.\nFailures are counted separately.\nNext steps\nReview the report before the weekly meeting.\nArchive the completed tasks in the project folder."],"entries":{"four-page-control.pdf:first":["PDF file: <ROOT>/four-page-control.pdf (4 pages) \n",[0]],"four-page-control.pdf:middle":["PDF file: <ROOT>/four-page-control.pdf (4 pages) \n",[1]],"four-page-control.pdf:tail":["PDF file: <ROOT>/four-page-control.pdf (4 pages) \n",[2]],"four-page-control.pdf:first-two":["PDF file: <ROOT>/four-page-control.pdf (4 pages) \n",[0,3]],"four-page-control.pdf:middle-four":["PDF file: <ROOT>/four-page-control.pdf (4 pages) \n",[0,3,1,2]],"four-page-control.pdf:last-three":["PDF file: <ROOT>/four-page-control.pdf (4 pages) \n",[3,1,2]],"four-page-control.pdf:zero":["PDF file: <ROOT>/four-page-control.pdf (4 pages) \n",[]],"four-page-control.pdf:past":["PDF file: <ROOT>/four-page-control.pdf (4 pages) \n",[]],"four-page-control.pdf:full":["PDF file: <ROOT>/four-page-control.pdf (4 pages) \n",[0,3,1,2]],"five-page-report.pdf:first":["PDF file: <ROOT>/five-page-report.pdf (5 pages) \n",[0]],"five-page-report.pdf:middle":["PDF file: <ROOT>/five-page-report.pdf (5 pages) \n",[1]],"five-page-report.pdf:tail":["PDF file: <ROOT>/five-page-report.pdf (5 pages) \n",[4]],"five-page-report.pdf:first-two":["PDF file: <ROOT>/five-page-report.pdf (5 pages) \n",[0,3]],"five-page-report.pdf:middle-four":["PDF file: <ROOT>/five-page-report.pdf (5 pages) \n",[0,3,1,2]],"five-page-report.pdf:last-three":["PDF file: <ROOT>/five-page-report.pdf (5 pages) \n",[1,2,4]],"five-page-report.pdf:zero":["PDF file: <ROOT>/five-page-report.pdf (5 pages) \n",[]],"five-page-report.pdf:past":["PDF file: <ROOT>/five-page-report.pdf (5 pages) \n",[]],"five-page-report.pdf:full":["PDF file: <ROOT>/five-page-report.pdf (5 pages) \n",[5,6,7,8,9]],"twelve-page-report.pdf:first":["PDF file: <ROOT>/twelve-page-report.pdf (12 pages) \n",[0]],"twelve-page-report.pdf:middle":["PDF file: <ROOT>/twelve-page-report.pdf (12 pages) \n",[10]],"twelve-page-report.pdf:tail":["PDF file: <ROOT>/twelve-page-report.pdf (12 pages) \n",[11]],"twelve-page-report.pdf:first-two":["PDF file: <ROOT>/twelve-page-report.pdf (12 pages) \n",[0,3]],"twelve-page-report.pdf:middle-four":["PDF file: <ROOT>/twelve-page-report.pdf (12 pages) \n",[4,12,10,13]],"twelve-page-report.pdf:last-three":["PDF file: <ROOT>/twelve-page-report.pdf (12 pages) \n",[14,15,11]],"twelve-page-report.pdf:zero":["PDF file: <ROOT>/twelve-page-report.pdf (12 pages) \n",[]],"twelve-page-report.pdf:past":["PDF file: <ROOT>/twelve-page-report.pdf (12 pages) \n",[]],"twelve-page-report.pdf:full":["PDF file: <ROOT>/twelve-page-report.pdf (12 pages) \n",[5,6,7,8,9,16,17,18,19,20,21,22]],"twenty-page-report.pdf:first":["PDF file: <ROOT>/twenty-page-report.pdf (20 pages) \n",[0]],"twenty-page-report.pdf:middle":["PDF file: <ROOT>/twenty-page-report.pdf (20 pages) \n",[15]],"twenty-page-report.pdf:tail":["PDF file: <ROOT>/twenty-page-report.pdf (20 pages) \n",[23]],"twenty-page-report.pdf:first-two":["PDF file: <ROOT>/twenty-page-report.pdf (20 pages) \n",[0,3]],"twenty-page-report.pdf:middle-four":["PDF file: <ROOT>/twenty-page-report.pdf (20 pages) \n",[24,14,15,11]],"twenty-page-report.pdf:last-three":["PDF file: <ROOT>/twenty-page-report.pdf (20 pages) \n",[25,26,23]],"twenty-page-report.pdf:zero":["PDF file: <ROOT>/twenty-page-report.pdf (20 pages) \n",[]],"twenty-page-report.pdf:past":["PDF file: <ROOT>/twenty-page-report.pdf (20 pages) \n",[]],"twenty-page-report.pdf:full":["PDF file: <ROOT>/twenty-page-report.pdf (20 pages) \n",[5,6,7,8,9,16,17,18,19,20,21,22,27,28,29,30,31,32,33,34]],"mixed-inventory-long.pdf:first":["PDF file: <ROOT>/mixed-inventory-long.pdf (12 pages) \n",[5]],"mixed-inventory-long.pdf:middle":["PDF file: <ROOT>/mixed-inventory-long.pdf (12 pages) \n",[10]],"mixed-inventory-long.pdf:tail":["PDF file: <ROOT>/mixed-inventory-long.pdf (12 pages) \n",[35]],"mixed-inventory-long.pdf:first-two":["PDF file: <ROOT>/mixed-inventory-long.pdf (12 pages) \n",[5,36]],"mixed-inventory-long.pdf:middle-four":["PDF file: <ROOT>/mixed-inventory-long.pdf (12 pages) \n",[9,16,17,37]],"mixed-inventory-long.pdf:last-three":["PDF file: <ROOT>/mixed-inventory-long.pdf (12 pages) \n",[38,21,35]],"mixed-inventory-long.pdf:zero":["PDF file: <ROOT>/mixed-inventory-long.pdf (12 pages) \n",[]],"mixed-inventory-long.pdf:past":["PDF file: <ROOT>/mixed-inventory-long.pdf (12 pages) \n",[]],"mixed-inventory-long.pdf:full":["PDF file: <ROOT>/mixed-inventory-long.pdf (12 pages) \n",[5,36,7,8,9,16,17,37,19,38,21,35]],"mixed-inventory-long.pdf:homogeneous-middle":["PDF file: <ROOT>/mixed-inventory-long.pdf (12 pages) \n",[2,4,12,10]],"mixed-inventory-long.pdf:mixed-selected":["PDF file: <ROOT>/mixed-inventory-long.pdf (12 pages) \n",[7,8]],"inherited-rotate-long.pdf:first":["PDF file: <ROOT>/inherited-rotate-long.pdf (5 pages) \n",[5]],"inherited-rotate-long.pdf:first-two":["PDF file: <ROOT>/inherited-rotate-long.pdf (5 pages) \n",[5,6]],"inherited-resources-long.pdf:first":["PDF file: <ROOT>/inherited-resources-long.pdf (5 pages) \n",[5]],"inherited-resources-long.pdf:first-two":["PDF file: <ROOT>/inherited-resources-long.pdf (5 pages) \n",[5,6]],"malformed-unselected-long.pdf:first":["PDF file: <ROOT>/malformed-unselected-long.pdf (5 pages) \n",[5]],"malformed-unselected-long.pdf:first-two":["PDF file: <ROOT>/malformed-unselected-long.pdf (5 pages) \n",[5,6]]}}''')
HASHES=json.loads(r'''{"four-page-control.pdf":"d43c6f1b0b310b5ebc4ec79791e23bd4532260029ea957dbd50721403e6230c4","five-page-report.pdf":"053b0e2616798dc813bb712462a6eb4a2900316d6ed6ed2a89d4fb678f728d69","twelve-page-report.pdf":"5fdd55d053bc5a8972ea646b52a7d4dedbf62bf1f90a1d607189beb20a75ae6a","twenty-page-report.pdf":"783ad9280f97e294919649d0c8944a09c4434e13212ad88a9ea375b770976801","mixed-inventory-long.pdf":"2845ac16a957e1b2752874eaac6f428c106f28e7f1c6915f6fc87b8026a040f8","inherited-rotate-long.pdf":"d4cff201d358dd06a69c0d3735096c0f197a8471626a3f8765bb223a4407a175","inherited-resources-long.pdf":"f7e9ca677ff13f40232d21d77d4714e1a0e1452099ac618cc6c3837495924fc6","malformed-unselected-long.pdf":"7100c659bbbd3949f59db22b6248d12406477d33eba8a3945fda6d4ddd233ae6"}''')
QUALIFY=set(json.loads(r'''["five-page-report.pdf:first","five-page-report.pdf:middle","five-page-report.pdf:tail","five-page-report.pdf:first-two","five-page-report.pdf:middle-four","five-page-report.pdf:last-three","twelve-page-report.pdf:first","twelve-page-report.pdf:middle","twelve-page-report.pdf:tail","twelve-page-report.pdf:first-two","twelve-page-report.pdf:middle-four","twelve-page-report.pdf:last-three","twenty-page-report.pdf:first","twenty-page-report.pdf:middle","twenty-page-report.pdf:tail","twenty-page-report.pdf:first-two","twenty-page-report.pdf:middle-four","twenty-page-report.pdf:last-three","mixed-inventory-long.pdf:middle","mixed-inventory-long.pdf:homogeneous-middle"]'''))

def selections(n):
    middle=n//2
    return {
        "first":{"offset":0,"length":1},
        "middle":{"offset":middle,"length":1},
        "tail":{"offset":-1,"length":1},
        "first-two":{"offset":0,"length":2},
        "middle-four":{"offset":max(0,middle-2),"length":4},
        "last-three":{"offset":-3,"length":3},
        "zero":{"offset":0,"length":0},
        "past":{"offset":n+1,"length":1},
        "full":{},
        "homogeneous-middle":{"offset":3,"length":4},
        "mixed-selected":{"offset":2,"length":2},
    }

def tblock(value):
    return {"type":"text","text":value}

def fingerprint(p):
    st=p.stat()
    return hashlib.sha256(p.read_bytes()).hexdigest(),stat.S_IMODE(st.st_mode),st.st_mtime_ns,st.st_dev,st.st_ino

with tempfile.TemporaryDirectory(prefix="aic-pdf-long-report-native-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
    paths={};initial={}
    for name,(pages,options) in FIXTURES.items():
        p=root/name
        p.write_bytes(pdf_bytes(pages,**options));p.chmod(0o640)
        assert p.stat().st_size<64*1024
        paths[name]=p;initial[p]=fingerprint(p)
    check("all 8 fixture bytes match actual isolated CI hashes",set(paths)==set(HASHES) and all(initial[p][0]==HASHES[name] for name,p in paths.items()))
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
        seen=set();exact=0;controls=0
        for label,(header,indexes) in GOLD["entries"].items():
            name,kind=label.split(":")
            args=selections(len(FIXTURES[name][0]))[kind]
            actual=invoke("read_file",{"path":str(paths[name]),**args})
            expected={"content":[tblock(header.replace("<ROOT>",str(root))),*[tblock(GOLD["bodies"][idx]) for idx in indexes]]}
            qual=label in QUALIFY
            check(label+(" exact frozen original wire" if qual else " unchanged old-native wire"),actual==expected)
            seen.add(label)
            if qual:exact+=1
            else:controls+=1
        check("all 53 actual captured cases exercised",seen==set(GOLD["entries"]) and exact==20 and controls==33)
        check("synthetic PDF bytes, identity, mode, mtime unchanged",all(fingerprint(p)==before for p,before in initial.items()))
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
