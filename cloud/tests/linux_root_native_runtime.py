#!/usr/bin/env python3
"""Actual native Linux-root fixture for the signed owner relay test.
The elevated worker must run only in a disposable network-isolated container
with an explicit root-created nonce marker; never on a user's host.
"""
import hashlib, json, os, pathlib, re, select, shutil, stat, subprocess, sys, time, urllib.parse

MODE="full_linux_root_v1"
READY=b"Verified native OS-user runtime ready (foreground session)."
MARKER=pathlib.Path("/run/aic-disposable-root-proof")
def safe_marker():
    assert pathlib.Path("/.dockerenv").is_file(), "disposable container required"
    m=MARKER.lstat()
    assert stat.S_ISREG(m.st_mode) and m.st_uid==0 and m.st_gid==0 and not m.st_mode&0o022
    nonce=MARKER.read_text().strip()
    assert re.fullmatch("[a-f0-9]{32}",nonce)
    # No routed interface in the disposable --network none container.
    routes=pathlib.Path("/proc/net/route").read_text().splitlines()[1:]
    assert not any(line.split()[1]=="00000000" for line in routes if line.split())
    return nonce

def bounded_until(proc, pattern, seconds=20):
    data=b"";end=time.monotonic()+seconds
    while time.monotonic()<end:
        ready,_,_=select.select([proc.stdout],[],[],max(0,end-time.monotonic()))
        assert ready,"native marker deadline"
        chunk=os.read(proc.stdout.fileno(),4096)
        assert chunk and len(data)+len(chunk)<=8192,"bounded native marker unavailable"
        data+=chunk
        match=re.search(pattern,data,re.MULTILINE)
        if match:return match,data
    raise AssertionError("native marker deadline")

def worker(issuer,ca,agent):
    assert os.getuid()==os.geteuid()==os.getgid()==os.getegid()==0
    nonce=safe_marker()
    uri=urllib.parse.urlsplit(issuer)
    assert uri.scheme=="https" and uri.hostname in ("localhost","127.0.0.1") and uri.port
    agent=pathlib.Path(agent).resolve(strict=True)
    ca=pathlib.Path(ca).resolve(strict=True)
    assert agent.name=="agent" and agent.is_file() and ca.is_file()
    base=pathlib.Path("/run/aic-root-proof-"+nonce)
    m=base.lstat()
    assert stat.S_ISDIR(m.st_mode) and m.st_uid==0 and m.st_gid==0 and stat.S_IMODE(m.st_mode)==0o700
    assert not list(base.iterdir()),"fresh exact root fixture required"
    cwd=base/"cwd";sibling=base/"sibling";prefix=base/"prefix"
    cwd.mkdir(mode=0o700);sibling.mkdir(mode=0o700)
    sentinel=sibling/"root-only.txt";content="synthetic root-only "+nonce
    sentinel.write_text(content);sentinel.chmod(0)
    env={**os.environ,"AIC_TLS_CA":str(ca)}
    name="synthetic-root-native"
    checksum=hashlib.sha256(agent.read_bytes()).hexdigest()
    def emit(**obj): print(json.dumps(obj),flush=True)
    def receive(expected):
        raw=sys.stdin.buffer.readline(1024)
        assert raw and len(raw)<1024 and json.loads(raw)=={"step":expected}
    def call(binary,args,success=True,marker=None):
        p=subprocess.run([str(binary),*args],env=env,capture_output=True,timeout=20)
        assert (p.returncode==0)==success and (marker is None or marker in p.stdout+p.stderr), "native command status"
        return p.stdout+p.stderr
    proc=None
    try:
        call(agent,["install","--prefix",str(prefix),"--sha256",checksum,"--relay",issuer,
                    "--root",str(cwd),"--name",name,"--access-mode","linux-root",
                    "--confirm-linux-root-access","--allow-remote-https"],marker=b"Verified dormant OS-user installation")
        installed=prefix/"agent";launch=prefix/"launch.json";paired=prefix/"os-user-pair.json"
        local=json.loads(launch.read_bytes());launch_raw=launch.read_bytes()
        expected={"access_mode":"linux-root","consent_version":1,"consent_subject":"uid:0","cwd":str(cwd),"relay_origin":issuer}
        assert local["version"]==4 and local["os_user_grant"]==expected
        assert local["allow_write"] is False and local["commands"]==[] and not local.get("review_commands") and not local.get("additional_roots")
        assert set(x.name for x in prefix.iterdir())=={"agent","launch.json"}
        assert hashlib.sha256(installed.read_bytes()).hexdigest()==checksum
        # Generic/legacy operation is still refused even though UID/GID are 0.
        call(installed,["remote","--prefix",str(prefix)],False)
        proc=subprocess.Popen([str(installed),"remote","--pair-os-user","--prefix",str(prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
        match,observed=bounded_until(proc,rb"^Pairing code: ([A-F0-9]{12})\r?$")
        emit(step="pair",code=match.group(1).decode(),name=name)
        receive("approved")
        tail,_=proc.communicate(timeout=20)
        assert proc.returncode==0 and len(observed)+len(tail)<=8192 and b"Verified dormant pairing receipt saved." in observed+tail
        proc=None
        pair_raw=paired.read_bytes();saved=json.loads(pair_raw)
        grant=saved["access_grant"];token=saved["device_token"].encode();device=saved["device_id"]
        meta=paired.stat()
        assert saved["version"]==1 and saved["local_receipt"]==expected and grant["mode"]==MODE and grant["epoch"]==1
        assert token not in observed+tail and meta.st_uid==meta.st_gid==0 and stat.S_IMODE(meta.st_mode)==0o600 and meta.st_nlink==1
        pair_identity=(meta.st_dev,meta.st_ino,meta.st_uid,meta.st_gid,meta.st_mode,meta.st_mtime_ns,meta.st_nlink)
        verify=call(installed,["remote","--verify-os-user","--prefix",str(prefix)],marker=b"Dormant grant verified.")
        assert token not in verify
        emit(step="pending",device_id=device,grant_id=grant["grant_id"],client_digest=grant["client_id_digest"],sentinel=str(sentinel),prefix=str(prefix),cwd=str(cwd),content=content)
        receive("run")
        proc=subprocess.Popen([str(installed),"remote","--run-os-user","--prefix",str(prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
        _,observed=bounded_until(proc,re.escape(READY))
        assert token not in observed
        emit(step="ready")
        receive("revoked")
        tail,_=proc.communicate(timeout=20)
        assert proc.returncode==0 and token not in tail and b"runtime authorization revoked" in tail
        proc=None
        m=paired.stat()
        assert pair_raw==paired.read_bytes() and launch_raw==launch.read_bytes()
        assert (m.st_dev,m.st_ino,m.st_uid,m.st_gid,m.st_mode,m.st_mtime_ns,m.st_nlink)==pair_identity
        assert hashlib.sha256(installed.read_bytes()).hexdigest()==checksum
        assert sentinel.read_text()==content+"\nupdated" and sentinel.stat().st_uid==0
        assert (cwd/"terminal.txt").read_text()=="0\n0\n" and (cwd/"terminal.txt").stat().st_uid==0
        assert not (cwd/"blocked-root-proof").exists()
        assert set(x.name for x in prefix.iterdir())=={"agent","launch.json","os-user-pair.json"}
        emit(step="done")
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=8)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
        for x in (cwd,sibling,prefix):
            if x.exists(): shutil.rmtree(x)

def execute(issuer,ca_cert,agent,approve_pair,online,selected_tool,other_tool,revoke,check):
    """Invoke from authenticated signed owner fixture in disposable container.
    Tool callbacks have existing client_tool shape: (status, body, headers).
    """
    nonce=safe_marker()
    assert os.geteuid()!=0,"signed relay harness remains ordinary"
    proc=subprocess.Popen(["sudo","-n","--",sys.executable,str(pathlib.Path(__file__).resolve()),
                           "--worker",issuer,str(ca_cert),str(agent)],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
    def read_step(step,seconds=25):
        # Worker emits bounded single JSON lines; byte-wise read prevents
        # buffered reads swallowing the next status or blocking past deadline.
        line=b"";end=time.monotonic()+seconds
        while b"\n" not in line:
            remain=end-time.monotonic();assert remain>0,"root fixture status timeout"
            ready,_,_=select.select([proc.stdout],[],[],remain);assert ready,"root fixture status deadline"
            byte=os.read(proc.stdout.fileno(),1);assert byte and len(line)<8192,"root worker exited"
            line+=byte
        data=json.loads(line);assert data["step"]==step
        return data
    def send(step):
        proc.stdin.write((json.dumps({"step":step})+"\n").encode());proc.stdin.flush()
    def call(tool,args,success=True):
        st,body,_=selected_tool(tool,args)
        result=body.get("result",{})
        check("actual Linux-root "+tool+" exact status",st==200 and (result.get("isError") is not True)==success)
        return result
    def text(result):return "\n".join(x.get("text","") for x in result.get("content",[]))
    try:
        paired=read_step("pair");approve_pair(paired["code"],MODE);send("approved")
        pending=read_step("pending");device=pending["device_id"]
        check("actual v4 Linux-root remains pending before native ready",not online(device))
        call("read_file",{"deviceId":device,"path":pending["sentinel"]},False)
        send("run");read_step("ready")
        end=time.monotonic()+10
        while not online(device):assert time.monotonic()<end;time.sleep(.05)
        check("actual verified Linux-root typed native ReadyAck online",True)
        check("root-only synthetic absolute file read",pending["content"] in text(call("read_file",{"deviceId":device,"path":pending["sentinel"]})))
        st,body,_=other_tool("read_file",{"deviceId":device,"path":pending["sentinel"]})
        check("same-account authorized client can read root-mode device",st==200 and body["result"].get("isError") is not True and pending["content"] in text(body["result"]))
        call("read_file",{"deviceId":device,"path":pending["prefix"]+"/os-user-pair.json"},False)
        call("write_file",{"deviceId":device,"path":pending["sentinel"],"mode":"append","content":"\nupdated"})
        result=call("start_process",{"deviceId":device,"command":"id -u; id -g; id -u > terminal.txt; id -g >> terminal.txt","timeout_ms":1000})
        pid=result["structuredContent"]["pid"]
        assert isinstance(pid,int) and pid>0
        end=time.monotonic()+10
        while time.monotonic()<end:
            output=call("read_process_output",{"deviceId":device,"pid":pid,"offset":0,"length":100})
            if "0\n0" in text(output):break
            time.sleep(.05)
        else:raise AssertionError("root command exact output unavailable")
        call("start_process",{"deviceId":device,"command":"sudo true > blocked-root-proof"},False)
        revoke(device);send("revoked");read_step("done")
        assert proc.wait(timeout=10)==0
        check("actual Linux-root owner revoke, local receipt unchanged and exact synthetic root outputs",True)
    finally:
        # Closing the control channel causes the worker to clean its own
        # processes and fixture. No host process search or signal.
        try:proc.stdin.close()
        except OSError:pass
        if proc.poll() is None:
            try:proc.wait(timeout=12)
            except subprocess.TimeoutExpired:proc.terminate();proc.wait(timeout=5)

if __name__=="__main__":
    assert len(sys.argv)==5 and sys.argv[1]=="--worker"
    worker(*sys.argv[2:])
