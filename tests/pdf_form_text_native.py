"""Permanent bounded native Form-text gate. Expectations observed in frozen v0.3.9."""
import base64
import json
import os
import pathlib
import subprocess
from pdf_form_text_fixtures import make_cases, make_native_controls, make_visibility_controls, make_report_visibility_controls

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()
EXE = BIN / ("agent.exe" if os.name == "nt" else "agent")

def call(data, op, **args):
    p=subprocess.run([str(EXE),"--internal-pdf-worker"],input=json.dumps({"op":op,"pdf":base64.b64encode(data).decode(),**args}).encode(),
                     capture_output=True,check=True,timeout=20)
    assert len(p.stdout)<=2*1024*1024
    return json.loads(p.stdout)

def bodies(result):
    assert result["status"]=="Ok",result
    return [block["text"].split("\n",1)[1] for block in result["result"]["content"][1:] if block["type"]=="text"]

def check(label, cond):
    assert cond,label
    print("PASS",label,flush=True)

# Exact actual frozen bodies for ordinary supported visible Forms. Existing
# unsupported controls keep the native legacy output; default URL worker
# retains its old behavior for every Form case.
GOLD={
    "form.pdf":["Nested form text \n\n\n"],
    "nested.pdf":["Nested service metrics Completed jobs: 42 \n\n\n"],
    "resource-scope.pdf":["Private font resource scope \n\n\n"],
    "invoked-vs-unused.pdf":["Invoked form label \n\n\n"],
    "transformed.pdf":["Service request ready \n\n\n"],
    "flat-report.pdf":["# Template report header \n\nTotal requests: 1234 Service status: normal \n\n\n"],
    "hex-report.pdf":["# Service ticket summary \n\nTicket code: R-41 Owner: local support \n\nClosed: routine check \n\n**Result: service ready** \n\n\n"],
    "repeated.pdf":[""],
    "clipped.pdf":[""],
    "invisible.pdf":[""],
    "direct-mixed.pdf":["Direct heading\nDirect footer"],
    "unused-only.pdf":["Visible page without form"],
    "selected.pdf":["Selected first direct page","Selected middle form text \n\n\n","Selected last direct page"],
    "form-image.pdf":[""],
    "direct.pdf":["Direct page content \n\n\n"],
}
cases=make_cases()
assert cases.keys()==GOLD.keys()
for name, case in cases.items():
    data,n=case["bytes"],case["pages"]
    local=call(data,"Read",offset=0,length=n,presentation="LegacyLocal")
    default=call(data,"Read",offset=0,length=n)
    check(name+" exact local body",bodies(local)==GOLD[name])
    if name in ("form.pdf","nested.pdf","resource-scope.pdf","invoked-vs-unused.pdf","transformed.pdf","flat-report.pdf","hex-report.pdf","repeated.pdf","clipped.pdf","invisible.pdf","form-image.pdf"):
        check(name+" unchanged default body",bodies(default)==[""])
    check(name+" native metadata",call(data,"Metadata")["result"]["totalPages"]==n)
    check(name+" no hidden/uninvoked resource exposure", "UNINVOKED_FORM_SENTINEL_SYNTHETIC" not in json.dumps(local))
    if name=="form-image.pdf":
        check("image blocks unchanged",[v for v in local["result"]["content"] if v["type"]=="image"]==[v for v in default["result"]["content"] if v["type"]=="image"])
selected=cases["selected.pdf"]["bytes"]
for start,count,expected in [(1,1,GOLD["selected.pdf"][1:2]),(-1,1,GOLD["selected.pdf"][2:]),(0,2,GOLD["selected.pdf"][:2]),(3,1,[]),(0,0,[])]:
    check(f"selected range {start}:{count}",bodies(call(selected,"Read",offset=start,length=count,presentation="LegacyLocal"))==expected)
for name,(data,_) in make_native_controls().items():
    result=call(data,"Read",offset=0,length=1,presentation="LegacyLocal")
    encoded=json.dumps(result)
    check(name+" graph bounded with prior diagnostic",result["status"]=="Error" or "PDF image extraction incomplete:" in encoded)
    check(name+" graph marker excluded",all(mark not in encoded for mark in ("UNINVOKED_FORM_SENTINEL_SYNTHETIC","DEEP_FORM_SENTINEL_SYNTHETIC","EXPANDED_FORM_SENTINEL_SYNTHETIC")))
for name,data in {**make_visibility_controls(),**make_report_visibility_controls()}.items():
    result=call(data,"Read",offset=0,length=1,presentation="LegacyLocal")
    check(name+" visibility/source grammar control",all(marker not in json.dumps(result) for marker in ("Hidden form marker","Hidden body label","Hidden item status","Hidden entry text","Hidden final value")))
check("worker recovery after malformed and over-cap Forms",bodies(call(cases["form.pdf"]["bytes"],"Read",offset=0,length=1,presentation="LegacyLocal"))==GOLD["form.pdf"])
