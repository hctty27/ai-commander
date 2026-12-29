#!/usr/bin/env python3
"""Native PE resource verification on the disposable Windows build runner.
No executable is launched and no interactive Explorer session is simulated.
"""
import ctypes as C
from ctypes import wintypes as W
import hashlib, pathlib, struct, sys

assert sys.platform=="win32"
ICON=pathlib.Path("assets/ai-commander.ico")
raw=ICON.read_bytes()
assert len(raw)==33181 and hashlib.sha256(raw).hexdigest()=="bcee3f57103121405089966a244429b954893e7fff60141b6f429e1c3a9f827b"
assert struct.unpack_from("<HHH",raw)==(0,1,9)
expected={}
for i in range(9):
    w,h,colors,zero,planes,bpp,n,off=struct.unpack_from("<BBBBHHII",raw,6+i*16)
    size=w or 256
    assert (h or 256)==size and bpp==32 and zero==0 and size not in expected
    png=raw[off:off+n]
    assert len(png)==n and png[:8]==b"\x89PNG\r\n\x1a\n"
    assert struct.unpack_from(">II",png,16)==(size,size)
    expected[size]=png
assert set(expected)=={16,20,24,32,40,48,64,128,256}
print("PASS selected exact ICO SHA256 and nine PNG resolutions",sorted(expected))
P=C.c_void_p
I=C.c_int
D=W.DWORD
def bind(dll,name,args,result):
    f=getattr(dll,name);f.argtypes=args;f.restype=result;return f
k=C.WinDLL("kernel32",use_last_error=True)
u=C.WinDLL("user32",use_last_error=True)
g=C.WinDLL("gdi32",use_last_error=True)
load=bind(k,"LoadLibraryExW",[W.LPCWSTR,P,D],P)
free=bind(k,"FreeLibrary",[P],W.BOOL)
find=bind(k,"FindResourceW",[P,P,P],P)
size_res=bind(k,"SizeofResource",[P,P],D)
load_res=bind(k,"LoadResource",[P,P],P)
lock=bind(k,"LockResource",[P],P)
load_icon=bind(u,"LoadIconW",[P,P],P)
load_image=bind(u,"LoadImageW",[P,P,W.UINT,I,I,W.UINT],P)
destroy=bind(u,"DestroyIcon",[P],W.BOOL)
class ICONINFO(C.Structure):
    _fields_=[("fIcon",W.BOOL),("xHotspot",D),("yHotspot",D),("hbmMask",P),("hbmColor",P)]
class BITMAP(C.Structure):
    _fields_=[("bmType",W.LONG),("bmWidth",W.LONG),("bmHeight",W.LONG),("bmWidthBytes",W.LONG),("bmPlanes",W.WORD),("bmBitsPixel",W.WORD),("bmBits",P)]
iconinfo=bind(u,"GetIconInfo",[P,C.POINTER(ICONINFO)],W.BOOL)
getobject=bind(g,"GetObjectW",[P,I,P],I)
delete=bind(g,"DeleteObject",[P],W.BOOL)
def resource(module,name,kind):
    ref=find(module,P(name),P(kind))
    assert ref,("missing resource",kind,name,C.get_last_error())
    n=size_res(module,ref)
    data=lock(load_res(module,ref))
    assert n and data
    return C.string_at(data,n)

def verify(exe,subsystem):
    path=pathlib.Path(exe).resolve()
    data=path.read_bytes()
    off=struct.unpack_from("<I",data,0x3c)[0]
    assert data[:2]==b"MZ" and data[off:off+4]==b"PE\0\0"
    assert struct.unpack_from("<H",data,off+4)==(0x8664,) and struct.unpack_from("<H",data,off+24)==(0x20b,)
    assert struct.unpack_from("<H",data,off+24+68)==(subsystem,)
    # Load resources only, never execute DLL/EXE code.
    module=load(str(path),None,0x2|0x20)
    assert module,("native resource image open failed",C.get_last_error())
    try:
        group=resource(module,101,14) # RT_GROUP_ICON
        assert struct.unpack_from("<HHH",group)==(0,1,9) and len(group)==6+14*9
        observed=set()
        for i in range(9):
            w,h,_,zero,planes,bpp,n,rid=struct.unpack_from("<BBBBHHIH",group,6+14*i)
            sz=w or 256
            assert sz not in observed and (h or 256)==sz and sz in expected and zero==0
            assert len(expected[sz])==n
            assert resource(module,rid,3)==expected[sz] # exact individual RT_ICON payload bytes
            observed.add(sz)
        assert observed==set(expected)
        # Native shared default icon API, matching the tray's window class.
        assert load_icon(module,P(101)),("LoadIconW group 101 failed",C.get_last_error())
        # Native LoadImageW matching tray API. Private handles here solely
        # for independent bitmap size validation; destroy after each check.
        for sz in sorted(observed):
            handle=load_image(module,P(101),1,sz,sz,0)
            assert handle,("LoadImageW failed",sz,C.get_last_error())
            try:
                info=ICONINFO()
                assert iconinfo(handle,C.byref(info)) and info.fIcon and info.hbmColor and info.hbmMask
                try:
                    bm=BITMAP()
                    assert getobject(info.hbmColor,C.sizeof(bm),C.byref(bm))==C.sizeof(bm)
                    assert (bm.bmWidth,bm.bmHeight)==(sz,sz),(sz,bm.bmWidth,bm.bmHeight)
                finally:
                    assert delete(info.hbmColor) and delete(info.hbmMask)
            finally:
                assert destroy(handle)
    finally:
        assert free(module)
    print("PASS",path.name,"PE subsystem",subsystem,"resource group101, all nine exact PNG payloads and native HICON sizes",hashlib.sha256(data).hexdigest())
verify(sys.argv[1],3)
verify(sys.argv[2],2)
