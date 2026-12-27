"""Native Windows file-info timestamp regression; exact positive NTFS fixtures.
Run only as the disposable standard account, no frozen/Node dependency.
"""
import datetime
import json
import math
import os
import pathlib
import subprocess
import sys

base=pathlib.Path(sys.argv[1])
sid=sys.argv[2]
root=base/"Allowed"
report=base/"standard-report.txt"
ps=pathlib.Path(os.environ["SystemRoot"])/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
def emit(msg):
    with report.open("a",encoding="utf-8") as f:
        f.write(msg+"\n")
def fixtures(check=False):
    cmd=[str(ps),"-NoProfile","-NonInteractive","-File",str(base/"timestamp-fixtures.ps1"),"-Base",str(base),"-ExpectedSid",sid]
    if check: cmd.append("-Check")
    result=subprocess.run(cmd,cwd=base,capture_output=True,text=True,timeout=30,check=True)
    return json.loads(result.stdout)
def stamp(ns):
    sec,nano=divmod(int(ns),1_000_000_000)
    assert 0<=sec<=0xffffffff
    ms=float(sec)*1000.0+float(nano)/1_000_000.0
    low=math.floor(ms)
    rounded=low+int(ms-low>=0.5)
    epoch=datetime.datetime(1970,1,1,tzinfo=datetime.timezone.utc)
    return (epoch+datetime.timedelta(milliseconds=rounded)).isoformat(timespec="milliseconds").replace("+00:00","Z")
def identity(p):
    st=p.stat()
    return st.st_dev,st.st_ino,st.st_size,st.st_mode,st.st_mtime_ns,st.st_atime_ns
try:
    expected=fixtures()
    assert len(expected)==16
    emit("PASS actual fresh standard account and exact NTFS fixture timestamps")
    paths=[pathlib.Path(x["path"]) for x in expected]
    before=[identity(p) for p in paths]
    outside=base/"outside.txt"
    requests=[{"name":"get_file_info","args":{"path":str(p)}} for p in paths+[outside,paths[0]]]
    result=subprocess.run([str(base/"file_view_candidate.exe"),str(root)],cwd=base,input=json.dumps(requests),capture_output=True,text=True,timeout=30,check=True)
    wires=json.loads(result.stdout)
    assert len(wires)==len(requests)
    gold=[]
    for x,p in zip(expected,paths):
        created,modified,accessed=map(stamp,x["ns"])
        body=(f"size: 11\ncreated: {json.dumps(created)}\nmodified: {json.dumps(modified)}\naccessed: {json.dumps(accessed)}"
              "\nisDirectory: false\nisFile: true\npermissions: 666\nfileType: text"
              "\nlineCount: 2\nlastLine: 1\nappendPosition: 2")
        gold.append({"content":[{"type":"text","text":body}]})
    for p,w,g in zip(paths,wires,gold):
        assert w==g,(p.name,w,g)
        emit("PASS complete Native Windows timestamp wire "+p.name)
    assert wires[-2].get("isError") is True and "SYNTHETIC_OUTSIDE_TOKEN" not in json.dumps(wires[-2])
    assert wires[-1]==gold[0]
    emit("PASS strict outside denial and recovery")
    assert fixtures(True)==expected
    assert [identity(p) for p in paths]==before
    assert all(p.read_bytes()==b"alpha\nbeta\n" for p in paths)
    assert outside.read_bytes()==b"SYNTHETIC_OUTSIDE_TOKEN"
    emit("PASS timestamp, identity, mode and source bytes unchanged")
except Exception as exc:
    emit("FAIL "+repr(exc)[:4000])
    raise
