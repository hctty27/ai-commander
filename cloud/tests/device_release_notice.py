"""Actual installed agent transport, explicit build release tag and owner dashboard REST."""
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target/debug"
OWNER = secrets.token_urlsafe(32)
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def request(path, payload=None, token=OWNER):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    q=urllib.request.Request(base+path, headers=headers,
        data=None if payload is None else json.dumps(payload).encode())
    try:
        response=HTTP.open(q, timeout=5)
    except urllib.error.HTTPError as exc:
        response=exc
    with response:
        return response.status, json.loads(response.read())

def poll(fn):
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        result=fn()
        if result:
            return result
        time.sleep(.05)
    raise AssertionError("fixture timeout")

def launch(binary, args, marker, env=None):
    log=lab/f"proc-{len(procs)}.log"
    f=log.open("w")
    p=subprocess.Popen([str(binary),*map(str,args)], stdout=f, stderr=subprocess.STDOUT,
        env={**os.environ,**(env or {})})
    procs.append((p,f))
    def ready():
        out=log.read_text()
        assert p.poll() is None,out
        return out if marker in out else None
    return p,poll(ready)

def check(label, condition):
    assert condition,label
    print("PASS",label,flush=True)

expected="v0.1.0-preview.0"
actual_platform={"linux":"linux","win32":"windows"}[sys.platform]
procs=[]
with tempfile.TemporaryDirectory(prefix="aic-release-notice-") as td:
    lab=Path(td)
    files=lab/"allowed"
    files.mkdir()
    try:
        _,out=launch(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",
                    {"AIC_TEST_OWNER_TOKEN":OWNER})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",out).group(0)
        args=[base,files,"version-fixture","--state-dir",lab/"agent-state"]
        p,out=launch(BIN/"agent",args,"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        check("pair locally approved",request("/device/approve",{"user_code":code})[0]==200)
        def online():
            return next((d for d in request("/devices")[1] if d["status"]=="online"),None)
        row=poll(online)
        expected_online={"id":row["id"],"device_name":"version-fixture","status":"online","platform":actual_platform,"release_version":expected}
        check("actual compiled build tag and platform reach owner REST, no fabricated metadata",row==expected_online)
        check("anonymous REST blocked",request("/devices",token=None)[0]==401)
        check("wrong token REST blocked",request("/devices",token=secrets.token_urlsafe(32))[0]==401)
        p.terminate();p.wait(timeout=10)
        offline=poll(lambda:next((d for d in request("/devices")[1] if d["status"]=="offline"),None))
        expected_offline={"id":row["id"],"device_name":"version-fixture","status":"offline","platform":actual_platform}
        last=offline.get("last_connection_event_at_unix_seconds")
        check("offline has retained connection event observation",isinstance(last,int) and 0<last<=int(time.time()))
        expected_offline["last_connection_event_at_unix_seconds"]=last
        check("offline retains actual authenticated platform, no fabricated version or private metadata",offline==expected_offline)
        p,out=launch(BIN/"agent",args,"ready")
        resumed=poll(online)
        check("version and identity survive legitimate resume, no new pairing",resumed==expected_online and "Pairing code:" not in out)
        check("revocation still works",request("/device/revoke",{"device_id":row["id"]})[0]==200)
        check("revoked device excluded",request("/devices")[1]==[])
    finally:
        for p,f in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
            f.close()
