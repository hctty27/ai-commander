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

MASK555=(0x7c00,0x03e0,0x001f)
MASKX=(0x00ff0000,0x0000ff00,0x000000ff)
def code(*b):return bytes(b)
def patch(data,offset,value):return data[:offset]+value+data[offset+len(value):]
def sized(data):return patch(data,2,struct.pack("<I",len(data)))
def encode(b):return base64.b64encode(b).decode()
def decode(s):return base64.b64decode(s,validate=True)

def bitmap(rows,bpp,top_down=False,zero_size=False,pad=b"\xa5\x5a",masks=None,compression=3,header_bpp=None,extra=b"",colors=0,important=0):
    w,h=len(rows[0]),len(rows)
    assert bpp in (16,32) and all(len(row)==w for row in rows)
    rowpad=(-bpp//8*w)%4
    fmt="H" if bpp==16 else "I"
    data=b"".join(struct.pack("<"+fmt*w,*row)+pad[:rowpad] for row in (rows if top_down else reversed(rows)))
    offset=66+len(extra)
    if masks is None:masks=MASK555 if bpp==16 else MASKX
    return (b"BM"+struct.pack("<IHHI",offset+len(data),0,0,offset)+
            struct.pack("<IiiHHIIiiII",40,w,-h if top_down else h,1,bpp if header_bpp is None else header_bpp,compression,
                        0 if zero_size else len(data),0,0,colors,important)+struct.pack("<III",*masks)+extra+data)

def rgb(rows,bpp,rounding=True):
    if bpp==16:
        def scale(n):return (n*255+(15 if rounding else 0))//31
        return bytes(c for row in rows for v in row for c in (scale((v>>10)&31),scale((v>>5)&31),scale(v&31)))
    return bytes(c for row in rows for v in row for c in ((v>>16)&255,(v>>8)&255,v&255))

def row_fixtures():
    rows555=[[0x7c00,0x03e0,0x001f],[0xffff,0x8000,0xc210],[0x1234,0x9234,0x7fff]]
    rowsX=[[0xff123456,0x00123456,0x7fabcdef],[0x12ff0000,0x3400ff00,0x560000ff],[0x00ffffff,0xffffffff,0xa5000000]]
    return {
        "rgb555-odd-bottom-up.bmp":(rows555,16,False,False),
        "rgb555-odd-top-down.bmp":(rows555,16,True,False),
        "rgb555-even-bottom-up.bmp":([[0x7c00,0xfc00],[0x03e0,0x83e0],[0x001f,0x801f]],16,False,False),
        "rgb555-even-top-down.bmp":([[0x7c00,0xfc00],[0x001f,0x801f]],16,True,False),
        "rgb555-zero-size.bmp":([[0xc210,0x4210,0x7fff]],16,False,True),
        "rgb555-one-pixel.bmp":([[0x9234]],16,False,False),
        "bgrx-odd-bottom-up.bmp":(rowsX,32,False,False),
        "bgrx-odd-top-down.bmp":(rowsX,32,True,False),
        "bgrx-even-bottom-up.bmp":([[0x00123456,0xff123456],[0x7f000000,0x00ffffff]],32,False,False),
        "bgrx-even-top-down.bmp":([[0x7f123456,0x09123456],[0x12345678,0xabffffff]],32,True,False),
        "bgrx-zero-size.bmp":([[0x00abcdef,0xffabcdef,0x7fabcdef]],32,True,True),
        "bgrx-one-pixel.bmp":([[0xdeadbeef]],32,False,False),
    }

def fixtures():
    return {name:(bitmap(rows,bpp,top_down=top,zero_size=zero),len(rows[0]),len(rows),rgb(rows,bpp),bpp)
            for name,(rows,bpp,top,zero) in row_fixtures().items()}

def exhaustive555():
    return [[y*256+x for x in range(256)] for y in range(256)]

def exhaustiveX(channel):
    fixed=[0x57,0x9b,0xd3]
    rows=[]
    for hi in range(256):
        row=[]
        for level in range(256):
            color=fixed.copy();color[channel]=level
            row.append((hi<<24)|(color[0]<<16)|(color[1]<<8)|color[2])
        rows.append(row)
    return rows

def solid_bmp(w,h,bpp):
    return bitmap([[0xfc00 if bpp==16 else 0xbeff0000]*w]*h,bpp)

def malformed(valid):
    bad={}
    for name,bpp in (("rgb555",16),("bgrx",32)):
        seed=valid[name+"-odd-bottom-up.bmp"][0]
        row=[[0x1234,0xffff,0x001f]] if bpp==16 else [[0x12345678,0xabcdef01,0xff00ff00]]
        masks=MASK555 if bpp==16 else MASKX
        build=lambda **kw:bitmap(row,bpp,**kw)
        entries={
            "mask-overlap":build(masks=(masks[0],masks[1],masks[1])),
            "mask-noncontiguous":build(masks=(masks[0]^0x1000,masks[1],masks[2])) if bpp==16 else build(masks=(0x00f50000,masks[1],masks[2])),
            "mask-zero":build(masks=(masks[0],masks[1],0)),
            "mask-other":build(masks=(0x001f,0x03e0,0x7c00)) if bpp==16 else build(masks=(0xff000000,0x00ff0000,0x0000ff00)),
            "unsupported-alpha":build(extra=struct.pack("<I",0x8000 if bpp==16 else 0xff000000)),
            "unsupported-alpha-compression":build(compression=6),
            "unsupported-color-table":build(extra=code(0,0,0,0),colors=1),
            "unsupported-important":build(important=1),
            "unsupported-gap":build(extra=code(0,0)),
            "unsupported-dib52":patch(seed,14,struct.pack("<I",52)),
            "truncated-masks":sized(seed[:64]),
            "wrong-offset":patch(seed,10,struct.pack("<I",62)),
            "wrong-image-size":patch(seed,34,struct.pack("<I",1)),
            "wrong-file-size":patch(seed,2,struct.pack("<I",len(seed)-1)),
            "reserved-file":patch(seed,6,code(1,0)),
            "trailing-payload":sized(seed+b"x"),
            "truncated-raster":sized(seed[:-1]),
            "wrong-planes":patch(seed,26,struct.pack("<H",2)),
            "negative-width":patch(seed,18,struct.pack("<i",-3)),
            "zero-height":patch(seed,22,struct.pack("<i",0)),
            "axis-limit":patch(seed,18,struct.pack("<i",4097)),
            "min-height":patch(seed,22,struct.pack("<i",-2147483648)),
            "pixel-limit":patch(patch(seed,18,struct.pack("<i",2000)),22,struct.pack("<i",1001)),
            "byte-limit":solid_bmp(1000,350 if bpp==16 else 175,bpp),
        }
        if bpp==16:
            entries["mask-too-wide"]=build(masks=(0x17c00,0x03e0,0x001f))
            entries["truncated-pad"]=sized(seed[:-2])
        else:
            entries["unsupported-mask101010"]=build(masks=(0x3ff00000,0x000ffc00,0x000003ff))
            entries["unsupported-bitdepth"]=build(header_bpp=24)
        bad.update({name+"-"+k+".bmp":v for k,v in entries.items()})
    return bad

def manifest(path):
    result={name:{"data":encode(b),"w":w,"h":h,"rgb":encode(rgb_bytes),"bpp":bpp}
            for name,(b,w,h,rgb_bytes,bpp) in fixtures().items()}
    path.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")

def local_pixels():
    from PIL import Image
    import io
    rows=row_fixtures()
    rows["rgb555-exhaustive.bmp"]=(exhaustive555(),16,False,False)
    for c in range(3):
        rows["bgrx-exhaustive-"+str(c)+".bmp"]=(exhaustiveX(c),32,False,False)
    for name,(data,bpp,top,zero) in rows.items():
        im=Image.open(io.BytesIO(bitmap(data,bpp,top_down=top,zero_size=zero))).convert("RGB")
        actual=im.tobytes();expected=rgb(data,bpp,rounding=False);nearest=rgb(data,bpp)
        assert im.size==(len(data[0]),len(data)) and actual==expected,(name,actual.hex()[:100],expected.hex()[:100])
        max_delta=max((abs(a-b) for a,b in zip(actual,nearest)),default=0)
        check("independent Pillow exact RGB "+name,max_delta<=(1 if bpp==16 else 0))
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
    with tempfile.TemporaryDirectory(prefix="aic-bmp-standard_bitfields-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
        cases={n:(b,None) for n,(b,_,_,_,_) in valid.items()}
        cases.update({"rgb555-rewrite.bmp":(valid["rgb555-odd-top-down.bmp"][0],"rewrite"),
                      "rgb555-empty.bmp":(valid["rgb555-odd-bottom-up.bmp"][0],"rewrite"),
                      "bgrx-rewrite.bmp":(valid["bgrx-odd-top-down.bmp"][0],"rewrite"),
                      "bgrx-empty.bmp":(valid["bgrx-odd-bottom-up.bmp"][0],"rewrite"),
                      "rgb555-axis-at-limit.bmp":(solid_bmp(4096,1,16),None),
                      "bgrx-axis-at-limit.bmp":(solid_bmp(4096,1,32),None),
                      "rgb555-near-byte-limit.bmp":(solid_bmp(349,999,16),None),
                      "bgrx-near-byte-limit.bmp":(solid_bmp(174,1005,32),None),
                      "rgb555-exhaustive.bmp":(bitmap(exhaustive555(),16),None),
                      "bgrx-exhaustive.bmp":(bitmap(exhaustiveX(2),32,top_down=True),None)})
        success=set(cases)
        cases.update({n:(b,"rewrite") for n,b in invalid.items()})
        cases.update({"keep.bmp":(valid["rgb555-odd-bottom-up.bmp"][0],None),"append.bmp":(valid["rgb555-odd-bottom-up.bmp"][0],"append"),"wrong-existing.bmp":(valid["rgb555-odd-bottom-up.bmp"][0],"rewrite")})
        initial={n:old for n in invalid}
        initial.update({"rgb555-rewrite.bmp":old,"rgb555-empty.bmp":b"","bgrx-rewrite.bmp":old,"bgrx-empty.bmp":b"","keep.bmp":old,"append.bmp":old,"wrong-existing.bmp":b"not BMP"})
        for name,b in initial.items():
            p=root/name;p.write_bytes(b);p.chmod(0o640)
        outside=lab/"outside.bmp";outside.write_bytes(old)
        (root/"escape.bmp").symlink_to(outside)
        try:
            _,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
            base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
            _,out=start(BIN/"agent",[base,root,"bmp-standard_bitfields-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
            pair=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
            assert req("/device/approve",{"user_code":pair})[0]==200
            device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="bmp-standard_bitfields-fixture" and d["status"]=="online"),None))
            rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"bmp-standard_bitfields-fixture","version":"1"}})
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
                    check(("baseline valid standard bitfields refused " if mode=="baseline" and name in success else "malformed or guarded write refused unchanged ")+name,unchanged)
            for p in [root/"escape.bmp",outside]:
                r=call("write_file",{"deviceId":device,"path":str(p),"content":encode(valid["rgb555-odd-bottom-up.bmp"][0]),"mode":"rewrite"})
                check("outside or symlink denied "+p.name,r.get("isError") is True and outside.read_bytes()==old and (root/"escape.bmp").is_symlink())
            check("no staging leftovers",all(not p.name.startswith(".ai-commander-") for p in root.iterdir()))
        finally:
            for p in reversed(procs):
                p.terminate()
                try:p.wait(4)
                except subprocess.TimeoutExpired:p.kill();p.wait()
            for f in logs:f.close()

if __name__=="__main__":main()
