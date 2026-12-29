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

BIN = pathlib.Path(__file__).resolve().parents[1] / "target/debug"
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
import zlib

mode=sys.argv[1]
assert mode in ("baseline","candidate")
fixture_file=pathlib.Path(sys.argv[3]) if len(sys.argv)>3 else pathlib.Path(__file__).with_name("image_write_fixture.json")
fixture=json.loads(fixture_file.read_text())
assets=json.loads(pathlib.Path(__file__).with_name("pdf_markdown_assets.json").read_text())
def decode(s):return base64.b64decode(s,validate=True)
def encode(b):return base64.b64encode(b).decode()
png=decode(assets["alpha_png"])
jpeg=decode(fixture["jpeg"])
progressive=decode(fixture["progressive"])
webp=decode(fixture["webp"])
lossy=decode(fixture["lossy"])
oldjpeg=decode(assets["blue_jpeg"])
def png_chunk(kind,data):return struct.pack(">I",len(data))+kind+data+struct.pack(">I",zlib.crc32(kind+data))
def tiny_png():
    return b"\x89PNG\r\n\x1a\n"+png_chunk(b"IHDR",struct.pack(">IIBBBBB",1,1,8,2,0,0,0))+png_chunk(b"IDAT",zlib.compress(b"\0\xff\x00\x00"))+png_chunk(b"IEND",b"")
def oversized_png(w,h):
    return b"\x89PNG\r\n\x1a\n"+png_chunk(b"IHDR",struct.pack(">IIBBBBB",w,h,8,2,0,0,0))+png_chunk(b"IDAT",zlib.compress(b"\0"))+png_chunk(b"IEND",b"")
def bmp_image(w=1,h=1,bpp=24,pixels=b"\0\0\xff\0",palette=b"",compression=0):
    offset=54+len(palette)
    return b"BM"+struct.pack("<IHHI",offset+len(pixels),0,0,offset)+struct.pack("<IiiHHIIiiII",40,w,h,1,bpp,compression,len(pixels),0,0,len(palette)//4,0)+palette+pixels
bmp=bmp_image()
bmp_blue=bmp_image(pixels=b"\xff\0\0\0")
bmp_top_down=bmp_image(w=2,h=-2,pixels=(b"\0\0\xff\xff\0\0\0\0")*2)
bmp_indexed=bmp_image(bpp=8,palette=b"\0\0\0\0\xff\xff\xff\0",pixels=b"\1\0\0\0")
bmp_32=bmp_image(bpp=32,pixels=b"\xff\0\0\xff")
def bmp_patch(data,offset,patch):
    return data[:offset]+patch+data[offset+len(patch):]
gif=decode(fixture["gif"])
gif_frame_start=gif.index(b"\x21\xf9\x04")
gif_header=gif[:gif_frame_start]
gif_frame=gif[gif_frame_start:-1]
gif_animated=gif_header+b"\x21\xff\x0bNETSCAPE2.0\x03\x01\x00\x00\x00"+gif_frame+gif_frame+b"\x3b"
gif_cropped=gif_header[:6]+struct.pack("<HH",4,4)+gif_header[10:]+gif_frame[:9]+struct.pack("<HH",1,1)+gif_frame[13:]+b"\x3b"
# Structurally framed but invalid LZW code after clear in the *second* image.
gif_bad_second=gif_header+gif_frame+gif_frame[:-3]+b"\x7c\x01\x00\x3b"
gif_too_many=gif_header+gif_frame*33+b"\x3b"
gif_too_many_pixels=gif_header[:6]+struct.pack("<HH",2000,1000)+gif_header[10:]+gif_frame*5+b"\x3b"
gif_too_wide=gif_header[:6]+struct.pack("<HH",5000,2)+gif_header[10:]+gif_frame+b"\x3b"
gif_bad_bounds=gif_header+gif_frame[:9]+struct.pack("<HH",1,0)+gif_frame[13:]+b"\x3b"
gif_one_header=gif_header[:6]+struct.pack("<HH",1,1)+gif_header[10:]
gif_one_frame=gif_frame[:13]+struct.pack("<HH",1,1)+gif_frame[17:19]
def one_gif(codes):
    return gif_one_header+gif_one_frame+bytes([len(codes)])+codes+b"\0\x3b"
gif_padded=one_gif(b"\x4c\xff")
gif_no_eoi=one_gif(b"\x0c")
gif_extra_pixel=one_gif(b"\x4c\x0a")
gif_extra_compressed=one_gif(b"\x4c\x01\xff")
gif_bad_index=one_gif(b"\x54\x01")
gif_rewrite=gif_header+b"\x21\xfe\x01x\x00"+gif_frame+b"\x3b"
animated=decode(fixture["animated"])
def wp_chunk(kind,data,padding=b"\0"):
    return kind+struct.pack("<I",len(data))+data+(padding if len(data)%2 else b"")
def u24(val):return val.to_bytes(3,"little")
def wp_frame(chunks,w=2,h=2,x=0,y=0,duration=50,flags=0):
    return wp_chunk(b"ANMF",u24(x//2)+u24(y//2)+u24(w-1)+u24(h-1)+u24(duration)+bytes([flags])+chunks)
def wp_animation(frames,w=2,h=2,alpha=False,tail=b""):
    vp8x=bytes([0x12 if alpha else 2])+b"\0"*3+u24(w-1)+u24(h-1)
    payload=b"WEBP"+wp_chunk(b"VP8X",vp8x)+wp_chunk(b"ANIM",b"\0"*6)+b"".join(frames)+tail
    return b"RIFF"+struct.pack("<I",len(payload))+payload
vp8l=webp[12:]
vp8=lossy[12:]
assert vp8l[:4]==b"VP8L" and vp8[:4]==b"VP8 "
vp8l_payload=vp8l[8:8+struct.unpack("<I",vp8l[4:8])[0]]
wp_static_frame=wp_frame(vp8l)
wp_lossy=wp_animation([wp_frame(vp8,flags=1),wp_frame(vp8,duration=70,flags=2)])
raw_alpha=wp_chunk(b"ALPH",b"\0\0\x80\xff\x40")
compressed_alpha=wp_chunk(b"ALPH",b"\1"+vp8l_payload[5:])
wp_alpha=wp_animation([wp_frame(raw_alpha+vp8),wp_frame(compressed_alpha+vp8,duration=60,flags=2)],alpha=True)
wp_crop=wp_animation([wp_frame(vp8l,flags=1),wp_frame(vp8,x=2,y=2,flags=2)],w=4,h=4)
wp_bad_second=wp_animation([wp_static_frame,wp_frame(wp_chunk(b"VP8L",vp8l_payload[:5]+b"\xff\xff"))])
wp_bad_alpha_dims=wp_animation([wp_frame(raw_alpha+vp8),wp_frame(wp_chunk(b"ALPH",b"\0\xff\xff")+vp8,w=1,h=2)],alpha=True)
wp_bad_alpha_order=wp_animation([wp_frame(raw_alpha+vp8),wp_frame(raw_alpha+vp8l)],alpha=True)
wp_bad_alpha_padding=wp_animation([wp_frame(wp_chunk(b"ALPH",b"\0\0\x80\xff\x40",padding=b"\x01")+vp8)],alpha=True)
wp_frame_trailing=wp_animation([wp_static_frame,wp_frame(vp8l+wp_chunk(b"JUNK",b""))])
wp_top_trailing=wp_animation([wp_static_frame],tail=wp_chunk(b"JUNK",b""))
wp_frame_bounds=wp_animation([wp_static_frame,wp_frame(vp8l,x=2)])
wp_frame_cap=wp_animation([wp_static_frame]*33)
wp_pixel_cap=wp_animation([wp_static_frame]*5,w=2000,h=1000)
wp_dim_cap=wp_animation([wp_static_frame],w=5000,h=2)
cases={
    "create.png":(png,None),"create.jpg":(jpeg,None),"create.jpeg":(progressive,None),
    "create.webp":(webp,None),"lossy.webp":(lossy,None),
    "rewrite.png":(png,"rewrite"),"rewrite.jpg":(jpeg,"rewrite"),"rewrite.webp":(webp,"rewrite"),
    "empty.png":(png,None),
    "keep.png":(png,None),"append.jpg":(jpeg,"append"),
    "bad.png":(png[:16],"rewrite"),"bad.jpg":(jpeg[:-4],"rewrite"),"bad.webp":(webp[:-1],"rewrite"),
    "wrong.png":(jpeg,"rewrite"),"trailing.png":(png+b"trailer","rewrite"),
    "trailing.jpg":(jpeg+b"trailer\xff\xd9","rewrite"),
    "dimension.png":(oversized_png(5000,1),"rewrite"),"pixels.png":(oversized_png(2000,2000),"rewrite"),
    "animated.webp":(animated,"rewrite"),
    "animated-lossy.webp":(wp_lossy,None),"animated-alpha.webp":(wp_alpha,None),"animated-crop.webp":(wp_crop,None),
    "animated-bad-second.webp":(wp_bad_second,"rewrite"),"animated-alpha-dims.webp":(wp_bad_alpha_dims,"rewrite"),
    "animated-alpha-order.webp":(wp_bad_alpha_order,"rewrite"),"animated-alpha-padding.webp":(wp_bad_alpha_padding,"rewrite"),
    "animated-frame-trailing.webp":(wp_frame_trailing,"rewrite"),"animated-top-trailing.webp":(wp_top_trailing,"rewrite"),
    "animated-bounds.webp":(wp_frame_bounds,"rewrite"),"animated-frames.webp":(wp_frame_cap,"rewrite"),
    "animated-pixels.webp":(wp_pixel_cap,"rewrite"),"animated-dimension.webp":(wp_dim_cap,"rewrite"),
    "create.gif":(gif,None),"rewrite.gif":(gif_rewrite,"rewrite"),
    "animated.gif":(gif_animated,None),"cropped.gif":(gif_cropped,None),"padded.gif":(gif_padded,None),
    "no-eoi.gif":(gif_no_eoi,"rewrite"),"extra-pixel.gif":(gif_extra_pixel,"rewrite"),
    "extra-compressed.gif":(gif_extra_compressed,"rewrite"),"bad-index.gif":(gif_bad_index,"rewrite"),
    "keep.gif":(gif_rewrite,None),"append.gif":(gif_rewrite,"append"),
    "truncated.gif":(gif[:-1],"rewrite"),"trailing.gif":(gif+b"trailer","rewrite"),
    "bad-second.gif":(gif_bad_second,"rewrite"),"frames.gif":(gif_too_many,"rewrite"),
    "pixels.gif":(gif_too_many_pixels,"rewrite"),"dimension.gif":(gif_too_wide,"rewrite"),
    "bounds.gif":(gif_bad_bounds,"rewrite"),"wrong.gif":(png,"rewrite"),
    "wrong-existing.gif":(gif,"rewrite"),
    "create.bmp":(bmp,None),"rewrite.bmp":(bmp_blue,"rewrite"),
    "top-down.bmp":(bmp_top_down,None),"indexed.bmp":(bmp_indexed,None),"32-bit.bmp":(bmp_32,None),
    "keep.bmp":(bmp_blue,None),"append.bmp":(bmp_blue,"append"),
    "short.bmp":(bmp[:-1],"rewrite"),"trailing.bmp":(bmp+b"trailer","rewrite"),
    "size.bmp":(bmp_patch(bmp,2,struct.pack("<I",0)),"rewrite"),
    "offset.bmp":(bmp_patch(bmp,10,struct.pack("<I",12)),"rewrite"),
    "dimension.bmp":(bmp_patch(bmp,18,struct.pack("<i",5000)),"rewrite"),
    "wrong.bmp":(png,"rewrite"),"compressed.bmp":(bmp_image(compression=1),"rewrite"),
    "palette.bmp":(bmp_patch(bmp_indexed,46,struct.pack("<I",256)),"rewrite"),
    "wrong-existing.bmp":(bmp,"rewrite"),
    "wrong-existing.png":(png,"rewrite"),
}
success={"create.png","create.jpg","create.jpeg","create.webp","lossy.webp","rewrite.png","rewrite.jpg","rewrite.webp","empty.png","create.bmp","rewrite.bmp","top-down.bmp","indexed.bmp","32-bit.bmp","create.gif","rewrite.gif","animated.gif","cropped.gif","padded.gif","animated.webp","animated-lossy.webp","animated-alpha.webp","animated-crop.webp"}
initial={
    "rewrite.png":tiny_png(),"rewrite.jpg":oldjpeg,"rewrite.webp":lossy,
    "empty.png":b"","keep.png":tiny_png(),"append.jpg":oldjpeg,
    "bad.png":tiny_png(),"bad.jpg":oldjpeg,"bad.webp":lossy,"wrong.png":tiny_png(),
    "trailing.png":tiny_png(),"trailing.jpg":oldjpeg,"dimension.png":tiny_png(),"pixels.png":tiny_png(),
    "animated.webp":lossy,
    **{name:lossy for name in ("animated-bad-second.webp","animated-alpha-dims.webp","animated-alpha-order.webp","animated-alpha-padding.webp","animated-frame-trailing.webp","animated-top-trailing.webp","animated-bounds.webp","animated-frames.webp","animated-pixels.webp","animated-dimension.webp")},
    **{name:gif for name in ("rewrite.gif","keep.gif","append.gif","truncated.gif","trailing.gif","bad-second.gif","no-eoi.gif","extra-pixel.gif","extra-compressed.gif","bad-index.gif","frames.gif","pixels.gif","dimension.gif","bounds.gif","wrong.gif")},
    "wrong-existing.gif":b"not a GIF sentinel",
    **{name:bmp for name in ("rewrite.bmp","keep.bmp","append.bmp","short.bmp","trailing.bmp","size.bmp","offset.bmp","dimension.bmp","wrong.bmp","compressed.bmp","palette.bmp")},
    "wrong-existing.bmp":b"not a BMP sentinel",
    "wrong-existing.png":b"non-image data sentinel","invalid-b64.png":tiny_png(),
    "over.png":tiny_png(),"overencoded.png":tiny_png(),"binary.dat":b"\0binary sentinel",
}
def seed(root):
    root.mkdir()
    for name,data in initial.items():
        p=root/name;p.write_bytes(data);p.chmod(0o640)
def snapshot(root,name):
    p=root/name
    return p.read_bytes() if p.exists() else None
with tempfile.TemporaryDirectory(prefix="aic-image-write-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";seed(root)
    outside=lab/"outside.png";outside.write_bytes(tiny_png())
    (root/"escape.png").symlink_to(outside)
    if len(sys.argv)>2:
        refroot=lab/"upstream-allowed";seed(refroot)
        home=lab/"upstream-home";home.mkdir()
        conf=home/".claude-server-commander";conf.mkdir()
        (conf/"config.json").write_text(json.dumps({"allowedDirectories":[str(refroot)],"telemetryEnabled":False,"fileWriteLineLimit":50}))
        cases_file=lab/"cases.json";cases_file.write_text(json.dumps({name:[encode(data),m] for name,(data,m) in cases.items()}))
        expected_path=lab/"reference.json"
        run_ref=subprocess.run(["node",str(pathlib.Path(__file__).with_name("upstream_image_write_parity.mjs")),"reference",str(pathlib.Path(sys.argv[2]).resolve()),str(refroot),str(cases_file),str(expected_path)],
            env={**os.environ,"HOME":str(home),"DO_NOT_TRACK":"1"},capture_output=True,text=True,timeout=60)
        assert run_ref.returncode==0,(run_ref.stdout,run_ref.stderr)
        expected=json.loads(expected_path.read_text())
        for name,(data,m) in cases.items():
            if name in ("keep.png","append.jpg","keep.bmp","append.bmp","keep.gif","append.gif"):
                check("original refuses "+name,expected[name].get("isError") is True and snapshot(refroot,name)==initial[name])
            else:
                check("original writes supplied bytes "+name,not expected[name].get("isError") and snapshot(refroot,name)==data)
    else:
        refroot=None
    try:
        server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent,out=start(BIN/"agent",[base,root,"image-write-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="image-write-fixture" and d["status"]=="online"),None))
        rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"image-write-fixture","version":"1"}})
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        def invoke(name,args):
            return call(name,{"deviceId":device,**args})
        def write(name,content,mode=None):
            args={"path":str(name),"content":content}
            if mode is not None:args["mode"]=mode
            return invoke("write_file",args)
        for name,(data,write_mode) in cases.items():
            response=write(root/name,encode(data),write_mode)
            if mode=="candidate" and name in success:
                assert not response.get("isError"),(name,response)
                check("candidate exact SHA256 and original supplied image "+name,sha(root/name)==hashlib.sha256(data).hexdigest() and snapshot(root,name)==data)
                check("safe ordinary permissions "+name,(root/name).stat().st_mode&0o777==(0o640 if name in initial else 0o600))
                read=invoke("read_file",{"path":str(root/name)})
                assert not read.get("isError"),read
                img=next(c for c in read["content"] if c["type"]=="image")
                check("MCP reads same exact image bytes "+name,decode(img["data"])==data)
            else:
                assert response.get("isError") is True,(name,response)
                check(("baseline unsupported " if mode=="baseline" and name in success else "refusal preserves bytes ")+name,snapshot(root,name)==initial.get(name))
                if mode=="candidate" and name in ("dimension.png","pixels.png","dimension.bmp","dimension.gif","animated-dimension.webp","animated-alpha-dims.webp"):
                    check("explicit dimension bound "+name,"dimension" in response["content"][0]["text"])
                if mode=="candidate" and name in ("frames.gif","pixels.gif"):
                    check("explicit GIF animation bound "+name,"cumulative pixel limit" in response["content"][0]["text"])
                if mode=="candidate" and name in ("animated-frames.webp","animated-pixels.webp"):
                    check("explicit WebP animation bound "+name,"cumulative pixel limit" in response["content"][0]["text"])
        if mode=="candidate":
            for name,content in [("invalid-b64.png","not valid base64!"),("over.png",encode(b"x"*700001)),("overencoded.png",encode(b"x"*700004))]:
                response=write(root/name,content,"rewrite")
                check("malformed/overlimit input rejected "+name,response.get("isError") is True and snapshot(root,name)==initial[name])
            for name in (root/"escape.png",outside):
                response=write(name,encode(png),"rewrite")
                check("image write denied outside/symlink "+name.name,response.get("isError") is True and outside.read_bytes()==tiny_png() and (root/"escape.png").is_symlink())
            denied=write(root/"binary.dat",encode(png),"rewrite")
            check("Base64 writer cannot replace arbitrary binary",denied.get("isError") is True and snapshot(root,"binary.dat")==initial["binary.dat"])
        check("no staged leftovers",all(not p.name.startswith(".ai-commander-") for p in root.iterdir()))
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try:proc.wait(4)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        for log in logs:log.close()
