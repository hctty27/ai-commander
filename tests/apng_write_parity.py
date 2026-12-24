"""Actual frozen upstream and isolated native APNG write_file differential."""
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

BIN = pathlib.Path(os.environ.get("AIC_APNG_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug"))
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
import struct
import zlib
import io

SIG = b"\x89PNG\r\n\x1a\n"
PASSES = [(0,0,8,8),(4,0,8,8),(0,4,4,8),(2,0,4,4),(0,2,2,4),(1,0,2,2),(0,1,1,2)]


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def ihdr(w,h,depth=8,color=6,interlace=0):
    return chunk(b"IHDR",struct.pack(">IIBBBBB",w,h,depth,color,0,0,interlace))


def rgba_stream(w,h,color,interlace=0):
    layout=PASSES if interlace else [(0,0,1,1)]
    rows=[]
    for x,y,dx,dy in layout:
        cols=len(range(x,w,dx))
        if cols:
            rows.extend(b"\0"+color*cols for _ in range(y,h,dy))
    return zlib.compress(b"".join(rows))


def packed_stream(w,h,value,interlace=0):
    layout=PASSES if interlace else [(0,0,1,1)]
    rows=[]
    for x,y,dx,dy in layout:
        cols=len(range(x,w,dx))
        if cols:
            row=bytearray((cols+3)//4)
            for i in range(cols):
                row[i//4] |= value << (6-2*(i%4))
            rows.extend(b"\0"+row for _ in range(y,h,dy))
    return zlib.compress(b"".join(rows))


def control(seq,w,h,x=0,y=0,dispose=0,blend=0,delay=(1,10)):
    return chunk(b"fcTL",struct.pack(">IIIIIHHBB",seq,w,h,x,y,*delay,dispose,blend))


def parts(data):
    assert data.startswith(SIG)
    pos=len(SIG)
    result=[]
    while pos < len(data):
        size,kind=struct.unpack(">I4s",data[pos:pos+8])
        result.append((kind,data[pos+8:pos+8+size]))
        pos+=12+size
    assert pos==len(data)
    return result


def build(parts_list):
    return SIG+b"".join(chunk(k,v) for k,v in parts_list)


def replace(data, kind, index, transform):
    entries=parts(data)
    matching=[i for i,(k,v) in enumerate(entries) if k==kind]
    i=matching[index]
    entries[i]=(kind,transform(entries[i][1]))
    return build(entries)


def make(w,h,frames,default=None,depth=8,color=6,interlace=0,palette=(),split=False):
    # frame tuple: (width,height,x,y,disposal,blend,already-compressed stream)
    out=[ihdr(w,h,depth,color,interlace),*palette,
         chunk(b"acTL",struct.pack(">II",len(frames),0))]
    seq=0
    if default is not None:
        out.extend([chunk(b"IDAT",default[:2]),chunk(b"IDAT",b""),chunk(b"IDAT",default[2:])] if split else [chunk(b"IDAT",default)])
    for index,(fw,fh,x,y,disposal,blend,compressed) in enumerate(frames):
        out.append(control(seq,fw,fh,x,y,disposal,blend))
        seq+=1
        if index==0 and default is None:
            out.extend([chunk(b"IDAT",compressed[:3]),chunk(b"IDAT",b""),chunk(b"IDAT",compressed[3:])] if split else [chunk(b"IDAT",compressed)])
        else:
            pieces=[compressed[:3],b"",compressed[3:]] if split else [compressed]
            for piece in pieces:
                out.append(chunk(b"fdAT",struct.pack(">I",seq)+piece))
                seq+=1
    return SIG+b"".join(out)+chunk(b"IEND",b"")


def fixtures():
    red=b"\xff\x00\x00\xff"
    green=b"\x00\xff\x00\x80"
    blue=b"\x00\x00\xff\xff"
    white=b"\xff\xff\xff\xff"
    static=SIG+ihdr(2,2)+chunk(b"IDAT",rgba_stream(2,2,red))+chunk(b"IEND",b"")
    included=make(2,2,[(2,2,0,0,0,0,rgba_stream(2,2,red)),
                       (1,1,1,1,1,1,rgba_stream(1,1,green)),
                       (2,1,0,0,2,0,rgba_stream(2,1,blue))],split=True)
    independent=make(3,2,[(3,2,0,0,0,0,rgba_stream(3,2,blue)),
                          (1,1,2,1,0,0,rgba_stream(1,1,green))],
                      default=rgba_stream(3,2,white),split=True)
    single=make(2,2,[(2,2,0,0,0,0,rgba_stream(2,2,red))])
    interlaced=make(3,3,[(3,3,0,0,0,0,rgba_stream(3,3,red,1)),
                          (2,1,1,1,0,0,rgba_stream(2,1,blue,1))],interlace=1)
    sixteen=make(2,2,[(2,2,0,0,0,0,rgba_stream(2,2,b"\xff\xff\x00\x00\x00\x00\xff\xff")),
                      (2,2,0,0,0,0,rgba_stream(2,2,b"\x00\x00\x00\x00\xff\xff\xff\xff"))],depth=16)
    # Indexed color, 2-bit packed rows. Two palette entries; unused padding bits are zero.
    palette=(chunk(b"PLTE",b"\xff\x00\x00\x00\x00\xff"),chunk(b"tRNS",b"\xff\x80"))
    indexed=make(2,2,[(2,2,0,0,0,0,zlib.compress(b"\0\x00\0\x00")),
                        (2,2,0,0,0,0,zlib.compress(b"\0\x50\0\x50"))],depth=2,color=3,palette=palette)
    indexed_adam7=make(3,3,[(3,3,0,0,0,0,packed_stream(3,3,1,1)),
                              (2,2,1,1,0,0,packed_stream(2,2,0,1))],
                         depth=2,color=3,interlace=1,palette=palette)
    first_control=parts(single)
    first_control[1],first_control[2]=first_control[2],first_control[1]
    fctl_first=build(first_control)
    # Keep one byte after IEND; a later-frame CRC error with otherwise valid framing.
    entries=parts(included)
    last_fdat=max(i for i,(k,v) in enumerate(entries) if k==b"fdAT")
    before_fdat=SIG+b"".join(chunk(k,v) for k,v in entries[:last_fdat])
    crc_bad=chunk(*entries[last_fdat])
    bad_crc=before_fdat+crc_bad[:-1]+bytes([crc_bad[-1]^1])+b"".join(chunk(k,v) for k,v in entries[last_fdat+1:])
    simple=make(2,2,[(2,2,0,0,0,0,rgba_stream(2,2,red)),(2,2,0,0,0,0,rgba_stream(2,2,blue))])
    bad_default=replace(independent,b"IDAT",0,lambda v:b"\x00"*len(v))
    repeated_control=build(entries[:2]+[entries[1]]+entries[2:])
    missing_frame=replace(simple,b"acTL",0,lambda v:struct.pack(">II",3,0))
    # Width 2000 × 1000, separate default plus four frame canvases exceeds cumulative budget;
    # streams are small sentinel data and should be refused before inflating.
    big=make(2000,1000,[(1,1,0,0,0,0,rgba_stream(1,1,blue))]*4,default=zlib.compress(b"\0"))
    many=make(1,1,[(1,1,0,0,0,0,rgba_stream(1,1,red))]*33)
    no_pixels=replace(simple,b"fdAT",0,lambda v:v[:4])
    invalid = {
        "trailing.png":included+b"extra",
        "late-crc.png":bad_crc,
        "sequence.png":replace(simple,b"fdAT",0,lambda v:struct.pack(">I",42)+v[4:]),
        "late-zlib.png":replace(simple,b"fdAT",0,lambda v:v[:4]+b"broken"),
        "late-trunc.png":replace(simple,b"fdAT",0,lambda v:v[:-3]),
        "late-adler.png":replace(simple,b"fdAT",0,lambda v:v[:-1]+bytes([v[-1]^1])),
        "late-extra-raster.png":replace(simple,b"fdAT",0,lambda v:v[:4]+zlib.compress(b"\0"+blue*2+b"\0"+blue*2+b"\0")),
        "late-filter.png":replace(simple,b"fdAT",0,lambda v:v[:4]+zlib.compress(b"\x05"+blue*2+b"\0"+blue*2)),
        "late-zlib-tail.png":replace(simple,b"fdAT",0,lambda v:v+b"hidden"),
        "default-zlib.png":bad_default,
        "default-zlib-tail.png":replace(simple,b"IDAT",0,lambda v:v+b"hidden"),
        "default-small.png":replace(simple,b"fcTL",0,lambda v:v[:4]+struct.pack(">I",1)+v[8:]),
        "bounds.png":replace(simple,b"fcTL",1,lambda v:v[:12]+struct.pack(">I",0xffffffff)+v[16:]),
        "dispose.png":replace(simple,b"fcTL",1,lambda v:v[:24]+b"\x03"+v[25:]),
        "blend.png":replace(simple,b"fcTL",1,lambda v:v[:25]+b"\x02"),
        "duplicate-actl.png":repeated_control,
        "missing-actl.png":build([(k,v) for k,v in parts(simple) if k!=b"acTL"]),
        "misordered-idat.png":build(entries[:4]+[(b"tEXt",b"Note\0split")]+entries[4:]),
        "missing-frame.png":missing_frame,
        "no-pixels.png":no_pixels,
        "frame-cap.png":many,
        "canvas-cap.png":big,
        "palette-index.png":replace(indexed,b"fdAT",0,lambda v:v[:4]+zlib.compress(b"\0\xa0\0\xa0")),
        "adam7-index.png":replace(indexed_adam7,b"fdAT",0,lambda v:v[:4]+packed_stream(2,2,2,1)),
    }
    valid={"included.png":included,"independent.png":independent,"single.png":single,
           "interlaced.png":interlaced,"sixteen.png":sixteen,"indexed.png":indexed,
           "indexed-adam7.png":indexed_adam7,"fctl-first.png":fctl_first,"static.png":static}
    return static, valid, invalid


def verify_pillow(valid):
    # Independent real APNG decoder validates synthetic fixtures (local oracle).
    from PIL import Image
    expected={"included.png":(3,False),"independent.png":(3,True),"single.png":(1,False),
              "interlaced.png":(2,False),"sixteen.png":(2,False),"indexed.png":(2,False),
              "fctl-first.png":(1,False),"static.png":(1,False)}
    for name, data in valid.items():
        if name in ("interlaced.png","indexed-adam7.png"):
            # Pillow's APNG interlaced path fails on valid Adam7 frames
            # ("function takes at most 3 arguments"), so use ffmpeg here.
            with tempfile.TemporaryDirectory(prefix="aic-adam7-") as td:
                f=pathlib.Path(td)/"test.png"
                f.write_bytes(data)
                r=subprocess.run(["ffmpeg","-hide_banner","-v","error","-i",str(f),"-f","framemd5","-"],capture_output=True,timeout=10)
            assert r.returncode==0,(name,r.stderr)
            frame_lines=[line for line in r.stdout.decode().splitlines() if line.strip() and not line.startswith("#")]
            assert len(frame_lines)==2,frame_lines
            check("independent FFmpeg decodes both interlaced APNG frames "+name,True)
            continue
        img=Image.open(io.BytesIO(data))
        frames, default=expected[name]
        assert img.n_frames==frames and bool(img.info.get("default_image",False))==default, (name,img.n_frames,img.info)
        for i in range(frames):
            img.seek(i)
            img.load()
        if name=="independent.png":
            img.seek(0)
            assert img.convert("RGBA").getpixel((0,0))==(255,255,255,255)
            img.seek(1)
            assert img.convert("RGBA").getpixel((0,0))==(0,0,255,255)
        check("independent Pillow decodes all synthetic valid frames "+name,True)


def test_original(upstream, lab, valid):
    refroot=lab/"original";refroot.mkdir()
    home=lab/"original-home";home.mkdir()
    config=home/".claude-server-commander";config.mkdir()
    (config/"config.json").write_text(json.dumps({"allowedDirectories":[str(refroot)],"telemetryEnabled":False,"fileWriteLineLimit":50}))
    cases=lab/"cases.json";out=lab/"original.json"
    cases.write_text(json.dumps({name:[base64.b64encode(data).decode(),"rewrite"] for name,data in valid.items()}))
    script = pathlib.Path(__file__).with_name("upstream_image_write_parity.mjs")
    r=subprocess.run(["node",str(script),"reference",str(pathlib.Path(upstream).resolve()),str(refroot),str(cases),str(out)],
        env={**os.environ,"HOME":str(home),"DO_NOT_TRACK":"1","DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1"},capture_output=True,text=True,timeout=90)
    assert r.returncode==0,(r.stdout,r.stderr)
    original=json.loads(out.read_text())
    for name,data in valid.items():
        check("frozen original writes exact APNG/PNG bytes "+name,
              not original[name].get("isError") and (refroot/name).read_bytes()==data)


def main():
    global lab,base
    mode=sys.argv[1]
    assert mode in ("baseline","candidate")
    static,valid,invalid=fixtures()
    if "--pillow" in sys.argv: verify_pillow(valid)
    with tempfile.TemporaryDirectory(prefix="aic-apng-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
        upstream=next((arg for arg in sys.argv[2:] if arg!="--pillow"),None)
        if upstream:test_original(upstream,lab,valid)
        for name in list(valid)+list(invalid):
            (root/name).write_bytes(static)
            (root/name).chmod(0o640)
        try:
            server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
            base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
            agent,out=start(BIN/"agent",[base,root,"apng-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
            code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
            assert req("/device/approve",{"user_code":code})[0]==200
            device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="apng-fixture" and d["status"]=="online"),None))
            rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"apng-fixture","version":"1"}})
            req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
            def write(name,data,mode="rewrite"):
                return call("write_file",{"deviceId":device,"path":str(name),"content":base64.b64encode(data).decode(),"mode":mode})
            for name,data in valid.items():
                r=write(name,data)
                p=root/name
                if mode=="baseline" and name!="static.png":
                    check("seventh rejects valid APNG unchanged "+name,
                        r.get("isError") is True and "animated PNG not supported" in r["content"][0]["text"] and p.read_bytes()==static and p.stat().st_mode&0o777==0o640)
                else:
                    assert not r.get("isError"),(name,r)
                    check("exact native APNG/PNG bytes and permissions "+name,p.read_bytes()==data and p.stat().st_mode&0o777==0o640)
                    read=call("read_file",{"deviceId":device,"path":name})
                    img=next((c for c in read["content"] if c["type"]=="image"),None)
                    check("actual MCP read returns exact original bytes "+name,img is not None and base64.b64decode(img["data"])==data)
            if mode=="candidate":
                for name,data in invalid.items():
                    r=write(name,data)
                    p=root/name
                    assert r.get("isError") is True,(name,r)
                    check("invalid APNG refuses unchanged "+name,r.get("isError") is True and p.read_bytes()==static and p.stat().st_mode&0o777==0o640)
                    if name in ("frame-cap.png","canvas-cap.png"):
                        check("explicit APNG cumulative resource bound "+name,"cumulative pixel limit" in r["content"][0]["text"])
                write_new=write("new.png",valid["included.png"])
                check("new APNG exact bytes and private mode",not write_new.get("isError") and (root/"new.png").read_bytes()==valid["included.png"] and (root/"new.png").stat().st_mode&0o777==0o600)
                bad_new=write("invalid-new.png",invalid["late-zlib.png"])
                check("invalid APNG cannot create new file",bad_new.get("isError") is True and not (root/"invalid-new.png").exists())
                append=write("new.png",valid["independent.png"],"append")
                check("APNG append remains refused",append.get("isError") is True and (root/"new.png").read_bytes()==valid["included.png"])
                outside=lab/"outside.png";outside.write_bytes(static)
                (root/"escape.png").symlink_to(outside)
                for f in [outside,root/"escape.png"]:
                    r=write(f,valid["included.png"])
                    check("APNG cannot escape capability root "+f.name,r.get("isError") is True and outside.read_bytes()==static and (root/"escape.png").is_symlink())
                good_after=write("native-after.png",valid["independent.png"])
                check("worker survives negative fixtures",not good_after.get("isError") and (root/"native-after.png").read_bytes()==valid["independent.png"])
            check("no staged leftovers",all(not p.name.startswith(".ai-commander-") for p in root.iterdir()))
        finally:
            for proc in reversed(procs):
                proc.terminate()
                try:proc.wait(4)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
            for log in logs:log.close()


if __name__=="__main__":
    main()
