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

COLORS=[(0,0,0),(255,0,0),(0,255,0),(0,0,255),(255,255,255)]
ALT=[(50,100,150)]+COLORS[1:]

def bmp_rle4(w,h,stream,colors=COLORS,declared=None,compression=2,bpp=4,gap=b""):
    palette=b"".join(bytes((b,g,r,0)) for r,g,b in colors)
    offset=54+len(palette)+len(gap)
    return (b"BM"+struct.pack("<IHHI",offset+len(stream),0,0,offset)+
        struct.pack("<IiiHHIIiiII",40,w,h,1,bpp,compression,len(stream),0,0,
                    len(colors) if declared is None else declared,0)+palette+gap+stream)

def code(*b): return bytes(b)
def patch(data,offset,value): return data[:offset]+value+data[offset+len(value):]
def encode(b):return base64.b64encode(b).decode()
def decode(s):return base64.b64decode(s,validate=True)
def pixels(rows,colors=COLORS):return bytes(v for row in rows for i in row for v in colors[i])

def packed(indices,unused=15,pad=0):
    n=len(indices)
    raw=bytes((indices[i]<<4)|(indices[i+1] if i+1<n else unused) for i in range(0,n,2))
    return raw+(bytes([pad]) if len(raw)%2 else b"")

def fixtures():
    mixed=code(7,0x12,0,0,0,7,0x31,0x23,0x41,0x0f,0,0,1,0x4f,0,3,0x21,0x3f,3,0x20,0,1)
    sparse=code(0,2,2,0,2,0x11,0,2,1,1,1,0x2f,0,0,0,3,0x34,0x1f,0,1)
    vertical=code(0,2,1,2,3,0x22,0,0,5,0x11,0,1)
    fullpalette=COLORS+[(0,0,0)]*10+[(255,255,255)]
    indices=[i%5 for i in range(255)]
    return {
        "mixed.bmp":(bmp_rle4(7,3,mixed),7,3,pixels([[4,2,1,3,2,0,2],[3,1,2,3,4,1,0],[1,2,1,2,1,2,1]])),
        "delta.bmp":(bmp_rle4(6,3,sparse),6,3,pixels([[3,4,1,0,0,0],[0,0,0,0,0,2],[0,0,1,1,0,0]])),
        "vertical.bmp":(bmp_rle4(5,4,vertical),5,4,pixels([[1]*5,[0,2,2,2,0],[0]*5,[0]*5])),
        "nonblack-full.bmp":(bmp_rle4(4,1,code(0,4,0x01,0x23,0,0,0,1),ALT),4,1,pixels([[0,1,2,3]],ALT)),
        "odd-word-pad.bmp":(bmp_rle4(5,1,code(0,5)+packed([1,2,3,4,0],pad=0xa5)+code(0,1)),5,1,pixels([[1,2,3,4,0]])),
        "even-word-pad.bmp":(bmp_rle4(6,1,code(0,6)+packed([1,2,3,4,1,2],pad=0x9b)+code(0,1)),6,1,pixels([[1,2,3,4,1,2]])),
        "single-used-high.bmp":(bmp_rle4(1,1,code(1,0x2f,0,1)),1,1,pixels([[2]])),
        "default-palette.bmp":(bmp_rle4(258,1,code(255,0xf1,0,3,0xf1,0x2e,0,0,0,1),fullpalette,0),258,1,pixels([[15 if i%2==0 else 1 for i in range(255)]+[15,1,2]],fullpalette)),
        "absolute-max.bmp":(bmp_rle4(255,1,code(0,255)+packed(indices)+code(0,1)),255,1,pixels([indices])),
        "eol-skip.bmp":(bmp_rle4(4,3,code(2,0x11,0,0,0,0,0,4,0x12,0x34,0,0,0,1)),4,3,pixels([[1,2,3,4],[0]*4,[1,1,0,0]])),
        "early-eob.bmp":(bmp_rle4(3,2,code(1,0x3f,0,1)),3,2,pixels([[0,0,0],[3,0,0]])),
        "empty-eob.bmp":(bmp_rle4(2,2,code(0,1)),2,2,pixels([[0,0],[0,0]])),
    }

def solid_bmp(w,h):
    count,rest=divmod(w,255)
    row=code(255,0x11)*count+(code(rest,0x11) if rest else b"")+code(0,0)
    return bmp_rle4(w,h,row*h+code(0,1))

def malformed(valid):
    seed=valid["mixed.bmp"][0]
    off=struct.unpack_from("<I",seed,10)[0]
    return {
        "encoded-overrun.bmp":bmp_rle4(4,1,code(5,0x12,0,1)),
        "absolute-overrun.bmp":bmp_rle4(3,1,code(0,4,0x12,0x34,0,1)),
        "invalid-used-high.bmp":bmp_rle4(1,1,code(1,0xf1,0,1)),
        "invalid-used-low.bmp":bmp_rle4(2,1,code(2,0x1f,0,1)),
        "invalid-absolute-high.bmp":bmp_rle4(3,1,code(0,3,0x12,0xf0,0,1)),
        "invalid-absolute-low.bmp":bmp_rle4(3,1,code(0,3,0x1f,0x20,0,1)),
        "delta-x-overrun.bmp":bmp_rle4(4,1,code(0,2,5,0,0,1)),
        "delta-y-overrun.bmp":bmp_rle4(4,1,code(0,2,0,1,0,1)),
        "delta-edge.bmp":bmp_rle4(4,1,code(0,2,4,0,0,1)),
        "truncated-delta.bmp":bmp_rle4(4,1,code(0,2,1)),
        "truncated-absolute.bmp":bmp_rle4(4,1,code(0,4,0x12)),
        "truncated-word-pad.bmp":bmp_rle4(5,1,code(0,5,0x12,0x34,0x0f)),
        "missing-word-pad.bmp":bmp_rle4(5,1,code(0,5,0x12,0x34,0x0f,0,1)),
        "missing-eob.bmp":bmp_rle4(4,1,code(4,0x12,0,0)),
        "rows-overrun.bmp":bmp_rle4(4,1,code(4,0x12,0,0,0,0,0,1)),
        "trailing-eob.bmp":bmp_rle4(4,1,code(4,0x12,0,1,0,0)),
        "wrong-compressed-size.bmp":patch(seed,34,struct.pack("<I",1)),
        "zero-compressed-size.bmp":patch(seed,34,struct.pack("<I",0)),
        "wrong-file-size.bmp":patch(seed,2,struct.pack("<I",len(seed)-1)),
        "reserved-file.bmp":patch(seed,6,code(1,0)),
        "wrong-offset.bmp":patch(seed,10,struct.pack("<I",off-1)),
        "palette-oversize.bmp":patch(seed,46,struct.pack("<I",17)),
        "palette-short.bmp":patch(seed,46,struct.pack("<I",6)),
        "palette-important.bmp":patch(seed,50,struct.pack("<I",6)),
        "palette-reserved.bmp":patch(seed,57,code(1)),
        "palette-gap.bmp":bmp_rle4(4,1,code(4,0x12,0,1),gap=b"gap"),
        "top-down-rle.bmp":bmp_rle4(4,-1,code(4,0x12,0,1)),
        "wrong-bpp.bmp":bmp_rle4(4,1,code(4,0x12,0,1),bpp=8),
        "unsupported-bitfields.bmp":bmp_rle4(4,1,code(4,0x12,0,1),compression=3,bpp=16),
        "unsupported-nonblack-skip.bmp":bmp_rle4(4,1,code(1,0x1f,0,1),ALT),
        "axis-limit.bmp":bmp_rle4(4097,1,code(0,1)),
        "pixel-limit.bmp":bmp_rle4(2000,1001,code(0,1)),
    }

def manifest(path):
    valid=fixtures()
    result={name:{"data":encode(b),"w":w,"h":h,"rgb":encode(rgb)} for name,(b,w,h,rgb) in valid.items()}
    path.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")

def local_pixels():
    from PIL import Image
    import io
    for name,(b,w,h,rgb) in fixtures().items():
        try:
            im=Image.open(io.BytesIO(b)).convert("RGB")
            assert im.size==(w,h) and im.tobytes()==rgb,(im.size,im.tobytes().hex()[:160],rgb.hex()[:160])
            check("independent Pillow exact decoded pixels "+name,True)
        except Exception as ex: print("PILLOW OBSERVATION",name,type(ex).__name__,str(ex))
    bad=malformed(fixtures())["unsupported-nonblack-skip.bmp"]
    try: print("PILLOW nonblack skipped RGB",Image.open(io.BytesIO(bad)).convert("RGB").tobytes().hex())
    except Exception as ex: print("PILLOW nonblack skip error",ex)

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
    with tempfile.TemporaryDirectory(prefix="aic-bmp-rle4-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
        cases={n:(b,None) for n,(b,_,_,_) in valid.items()}
        cases.update({"rewrite.bmp":(valid["delta.bmp"][0],"rewrite"),
                      "empty.bmp":(valid["mixed.bmp"][0],"rewrite"),
                      "axis-at-limit.bmp":(solid_bmp(4096,1),None),
                      "pixels-at-limit.bmp":(solid_bmp(2000,1000),None)})
        success=set(cases)
        cases.update({n:(b,"rewrite") for n,b in invalid.items()})
        cases.update({"keep.bmp":(valid["mixed.bmp"][0],None),"append.bmp":(valid["mixed.bmp"][0],"append"),"wrong-existing.bmp":(valid["mixed.bmp"][0],"rewrite")})
        initial={n:old for n in invalid}
        initial.update({"rewrite.bmp":old,"empty.bmp":b"","keep.bmp":old,"append.bmp":old,"wrong-existing.bmp":b"not BMP"})
        for name,b in initial.items():
            p=root/name;p.write_bytes(b);p.chmod(0o640)
        outside=lab/"outside.bmp";outside.write_bytes(old)
        (root/"escape.bmp").symlink_to(outside)
        try:
            _,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
            base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
            _,out=start(BIN/"agent",[base,root,"bmp-rle4-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
            pair=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
            assert req("/device/approve",{"user_code":pair})[0]==200
            device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="bmp-rle4-fixture" and d["status"]=="online"),None))
            rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"bmp-rle4-fixture","version":"1"}})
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
                    check(("baseline valid RLE4 refused " if mode=="baseline" and name in success else "malformed or guarded write refused unchanged ")+name,unchanged)
            for p in [root/"escape.bmp",outside]:
                r=call("write_file",{"deviceId":device,"path":str(p),"content":encode(valid["mixed.bmp"][0]),"mode":"rewrite"})
                check("outside or symlink denied "+p.name,r.get("isError") is True and outside.read_bytes()==old and (root/"escape.bmp").is_symlink())
            check("no staging leftovers",all(not p.name.startswith(".ai-commander-") for p in root.iterdir()))
        finally:
            for p in reversed(procs):
                p.terminate()
                try:p.wait(4)
                except subprocess.TimeoutExpired:p.kill();p.wait()
            for f in logs:f.close()

if __name__=="__main__":main()
