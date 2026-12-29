"""Validated raster write_file exact bytes against upstream with bounded Linux worker."""
import hashlib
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

BIN = pathlib.Path(os.environ.get("AIC_BMP_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug"))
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


def run(exe, *args):
    return subprocess.run([str(exe), *map(str, args)], capture_output=True, text=True, timeout=90)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()



import base64
import struct

MASKS=(0xf800,0x07e0,0x001f)
def code(*b):return bytes(b)
def patch(data,offset,value):return data[:offset]+value+data[offset+len(value):]
def sized(data):return patch(data,2,struct.pack("<I",len(data)))
def encode(b):return base64.b64encode(b).decode()
def decode(s):return base64.b64decode(s,validate=True)

def pack565(rows,top_down=False,zero_size=False,pad=b"\xa5\x5a",masks=MASKS,compression=3,bpp=16,extra=b"",colors=0,important=0):
    w,h=len(rows[0]),len(rows)
    assert all(len(row)==w for row in rows)
    rowpad=(-2*w)%4
    data=b"".join(struct.pack("<"+"H"*w,*row)+pad[:rowpad] for row in (rows if top_down else reversed(rows)))
    offset=66+len(extra)
    return (b"BM"+struct.pack("<IHHI",offset+len(data),0,0,offset)+
            struct.pack("<IiiHHIIiiII",40,w,-h if top_down else h,1,bpp,compression,
                        0 if zero_size else len(data),0,0,colors,important)+struct.pack("<III",*masks)+extra+data)

def rgb(rows,rounding=True):
    # Independently compute normalized channel intensities, not decoder lookup tables.
    def scale(n,maxv):
        return (n*255+(maxv//2 if rounding else 0))//maxv
    return bytes(c for row in rows for x in row for c in
                 (scale((x>>11)&31,31),scale((x>>5)&63,63),scale(x&31,31)))

def row_fixtures():
    return {
        "odd-bottom-up.bmp":([[0xf800,0x07e0,0x001f],[0xffff,0,0x8410]],False,False),
        "odd-top-down.bmp":([[0xf800,0x07e0,0x001f],[0xffff,0,0x8410]],True,False),
        "even-bottom-up.bmp":([[0x001f,0xf800],[0x07e0,0xffff]],False,False),
        "even-top-down.bmp":([[0x07e0,0xffff],[0x001f,0xf800]],True,False),
        "zero-image-size.bmp":([[0x1234,0xabcd,0xdef0],[0x1111,0x2222,0x3333]],False,True),
        "one-pixel-pad.bmp":([[0x5aab]],False,False),
        "rounding-levels.bmp":([[0x1800,0x0160,0x0003,0xeffe],[0x4000,0x0200,0x0008,0x7bef]],False,False),
    }

def fixtures():
    return {name:(pack565(rows,top_down=top,zero_size=zero),len(rows[0]),len(rows),rgb(rows))
            for name,(rows,top,zero) in row_fixtures().items()}

def exhaustive_rows():
    return [[y*256+x for x in range(256)] for y in range(256)]

def solid_bmp(w,h):
    return pack565([[0xf800]*w]*h)

def malformed(valid):
    seed=valid["odd-bottom-up.bmp"][0]
    rows=[[0xf800,0x07e0,0x001f]]
    small=pack565(rows)
    return {
        "mask-overlap.bmp":pack565(rows,masks=(0xf800,0x07e0,0x07e0)),
        "mask-noncontiguous.bmp":pack565(rows,masks=(0xf400,0x07e0,0x001f)),
        "mask-too-wide.bmp":pack565(rows,masks=(0x1f800,0x07e0,0x001f)),
        "mask-zero.bmp":pack565(rows,masks=(0xf800,0x07e0,0)),
        # Valid RGB555 is covered by the grouped standard bitfields suite;
        # retain malformed/truncated raster refusal at this prior boundary.
        "malformed-rgb555-truncated.bmp":sized(pack565(rows,masks=(0x7c00,0x03e0,0x001f))[:-1]),
        "unsupported-bgr565.bmp":pack565(rows,masks=(0x001f,0x07e0,0xf800)),
        "unsupported-32-bit.bmp":pack565(rows,bpp=32),
        "unsupported-alpha.bmp":pack565(rows,extra=struct.pack("<I",0xf000)),
        "unsupported-alpha-compression.bmp":pack565(rows,compression=6),
        "unsupported-color-table.bmp":pack565(rows,extra=code(0,0,0,0),colors=1),
        "unsupported-important.bmp":pack565(rows,important=1),
        "unsupported-gap.bmp":pack565(rows,extra=code(0,0)),
        "unsupported-dib52.bmp":patch(small,14,struct.pack("<I",52)),
        "truncated-masks.bmp":sized(small[:64]),
        "wrong-offset.bmp":patch(seed,10,struct.pack("<I",62)),
        "wrong-image-size.bmp":patch(seed,34,struct.pack("<I",1)),
        "wrong-file-size.bmp":patch(seed,2,struct.pack("<I",len(seed)-1)),
        "reserved-file.bmp":patch(seed,6,code(1,0)),
        "trailing-payload.bmp":sized(seed+b"trailer"),
        "truncated-padding.bmp":sized(seed[:-1]),
        "truncated-pixel-word.bmp":sized(seed[:-3]),
        "wrong-planes.bmp":patch(seed,26,struct.pack("<H",2)),
        "negative-width.bmp":patch(seed,18,struct.pack("<i",-3)),
        "zero-height.bmp":patch(seed,22,struct.pack("<i",0)),
        "axis-limit.bmp":patch(seed,18,struct.pack("<i",4097)),
        "min-height.bmp":patch(seed,22,struct.pack("<i",-2147483648)),
        "pixel-limit.bmp":patch(patch(seed,18,struct.pack("<i",2000)),22,struct.pack("<i",1001)),
        "byte-limit.bmp":solid_bmp(1000,350), # 700,000 raster bytes plus headers
    }

def manifest(path):
    valid=fixtures()
    result={name:{"data":encode(b),"w":w,"h":h,"rgb":encode(rgb)} for name,(b,w,h,rgb) in valid.items()}
    path.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")

def local_pixels():
    from PIL import Image
    import io
    fixtures_by_row=row_fixtures()
    fixtures_by_row["exhaustive.bmp"]=(exhaustive_rows(),False,False)
    for name,(rows,top,zero) in fixtures_by_row.items():
        im=Image.open(io.BytesIO(pack565(rows,top_down=top,zero_size=zero))).convert("RGB")
        actual=im.tobytes()
        expected=rgb(rows,rounding=False)
        nearest=rgb(rows)
        assert im.size==(len(rows[0]),len(rows))
        assert actual==expected,(name,"Pillow exact floor-scaled RGB mismatch",actual.hex()[:100],expected.hex()[:100])
        max_delta=max((abs(a-b) for a,b in zip(actual,nearest)),default=0)
        check("independent Pillow exact floor-scaled RGB "+name,max_delta<=1)
        print("OBSERVATION nearest versus Pillow max channel difference",name,max_delta)

def main():
    global lab,base
    mode=sys.argv[1]
    if mode=="fixture":
        manifest(pathlib.Path(sys.argv[2])); return
    if mode=="pixels":
        local_pixels();return
    assert mode in ("baseline","candidate")
    valid=fixtures()
    invalid=malformed(valid)
    # Distinct old valid ordinary little BMP for every rewrite/refusal.
    old=b"BM"+struct.pack("<IHHI",58,0,0,54)+struct.pack("<IiiHHIIiiII",40,1,1,1,24,0,4,0,0,0,0)+code(0,0,255,0)
    with tempfile.TemporaryDirectory(prefix="aic-bmp-rgb565-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
        cases={n:(b,None) for n,(b,_,_,_) in valid.items()}
        cases.update({"rewrite.bmp":(valid["odd-top-down.bmp"][0],"rewrite"),
                      "empty.bmp":(valid["odd-bottom-up.bmp"][0],"rewrite"),
                      "axis-at-limit.bmp":(solid_bmp(4096,1),None),
                      "near-byte-limit.bmp":(solid_bmp(349,999),None),
                      "exhaustive.bmp":(pack565(exhaustive_rows()),None)})
        success=set(cases)
        cases.update({n:(b,"rewrite") for n,b in invalid.items()})
        cases.update({"keep.bmp":(valid["odd-bottom-up.bmp"][0],None),"append.bmp":(valid["odd-bottom-up.bmp"][0],"append"),"wrong-existing.bmp":(valid["odd-bottom-up.bmp"][0],"rewrite")})
        initial={n:old for n in invalid}
        initial.update({"rewrite.bmp":old,"empty.bmp":b"","keep.bmp":old,"append.bmp":old,"wrong-existing.bmp":b"not BMP"})
        for name,b in initial.items():
            p=root/name;p.write_bytes(b);p.chmod(0o640)
        outside=lab/"outside.bmp";outside.write_bytes(old)
        (root/"escape.bmp").symlink_to(outside)
        try:
            _,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
            base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
            _,out=start(BIN/"agent",[base,root,"bmp-rgb565-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
            pair=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
            assert req("/device/approve",{"user_code":pair})[0]==200
            device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="bmp-rgb565-fixture" and d["status"]=="online"),None))
            rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"bmp-rgb565-fixture","version":"1"}})
            req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
            for name,(data,write_mode) in cases.items():
                p=root/name;args={"deviceId":device,"path":str(p),"content":encode(data)}
                if write_mode is not None:args["mode"]=write_mode
                response=call("write_file",args)
                if mode=="candidate" and name in success:
                    assert not response.get("isError"),(name,response)
                    check("exact compressed BMP bytes "+name,p.read_bytes()==data)
                    check("safe ordinary file mode "+name,p.stat().st_mode&0o777==(0o640 if name in initial else 0o600))
                    read=call("read_file",{"deviceId":device,"path":str(p)})
                    assert not read.get("isError"),read
                    im=next(c for c in read["content"] if c["type"]=="image")
                    check("MCP raw BMP read exact "+name,im["mimeType"]=="image/bmp" and decode(im["data"])==data)
                else:
                    assert response.get("isError") is True,(name,response)
                    unchanged=p.read_bytes()==initial[name] and p.stat().st_mode&0o777==0o640 if name in initial else not p.exists()
                    check(("baseline valid RGB565 refused " if mode=="baseline" and name in success else "malformed or guarded write refused unchanged ")+name,unchanged)
            for p in [root/"escape.bmp",outside]:
                r=call("write_file",{"deviceId":device,"path":str(p),"content":encode(valid["odd-bottom-up.bmp"][0]),"mode":"rewrite"})
                check("outside or symlink denied "+p.name,r.get("isError") is True and outside.read_bytes()==old and (root/"escape.bmp").is_symlink())
            check("no staging leftovers",all(not p.name.startswith(".ai-commander-") for p in root.iterdir()))
        finally:
            for p in reversed(procs):
                p.terminate()
                try:p.wait(4)
                except subprocess.TimeoutExpired:p.kill();p.wait()
            for f in logs:f.close()

if __name__=="__main__":main()
