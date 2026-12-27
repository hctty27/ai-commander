#!/usr/bin/env python3
"""Real signed Linux v0.2.2->candidate upgrade and pair repair, isolated only.
Both ordinary and root workers use the same native CLI. Root only in the
existing disposable loopback-only container; no host service changes.
"""
import hashlib,json,os,pathlib,re,select,shutil,socket,stat,subprocess,sys,tempfile,time
from linux_root_native_runtime import safe_marker,bounded_until

OLD="f3a635995410c4e1701c9764a8f921d485f6eef19e72da557909e7017ee49b52"
PAIR="os-user-pair.json"
READY=b"Verified native OS-user runtime ready (foreground session)."
def digest(path):return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
def snapshot(path):
    p=pathlib.Path(path);m=p.stat()
    return (p.read_bytes(),m.st_dev,m.st_ino,m.st_uid,m.st_gid,m.st_mode,m.st_nlink)
def worker(issuer,ca,old,new):
    nonce=safe_marker()
    assert {name for _,name in socket.if_nameindex()}=={"lo"}
    assert issuer.startswith("https://localhost:")
    assert os.getuid()==os.geteuid() and os.getgid()==os.getegid()
    root=os.geteuid()==0
    assert root==(os.getegid()==0)
    mode="linux-root" if root else "os-user"
    grant_mode="full_linux_root_v1" if root else "full_current_account_v1"
    old=pathlib.Path(old).resolve(strict=True);new=pathlib.Path(new).resolve(strict=True)
    assert digest(old)==OLD and digest(new)!=OLD
    env={**os.environ,"AIC_TLS_CA":str(ca)}
    parent=pathlib.Path("/run/aic-root-proof-"+nonce) if root else pathlib.Path(tempfile.gettempdir())
    if root:
        m=parent.lstat();assert stat.S_ISDIR(m.st_mode) and m.st_uid==m.st_gid==0 and stat.S_IMODE(m.st_mode)==0o700
    name="synthetic-linux-pair-repair-"+mode
    with tempfile.TemporaryDirectory(prefix="pair-repair-",dir=parent) as td:
        base=pathlib.Path(td);cwd=base/"working";cwd.mkdir(mode=0o700)
        prefix=base/"installed";installed=prefix/"agent";pair=prefix/PAIR;launch=prefix/"launch.json"
        sentinel=cwd/"sentinel.txt";sentinel.write_text("synthetic-repair-"+nonce)
        proc=None
        new_sha=digest(new)
        def call(binary,args,success=True,marker=None):
            p=subprocess.run([str(binary),*args],env=env,capture_output=True,timeout=30)
            assert (p.returncode==0)==success and (marker is None or marker in p.stdout+p.stderr), "native command condition: "+args[0]+" "+args[1]
            return p.stdout+p.stderr
        def remote(binary,flag,success=True,marker=None):
            return call(binary,["remote",flag,"--prefix",str(prefix)],success,marker)
        def upgrade(success=True,from_sha=OLD):
            return call(new,["upgrade","--prefix",str(prefix),"--sha256",new_sha,"--from-sha256",from_sha,"--preserve-os-user"],success)
        def emit(event,**fields):
            print(json.dumps(dict(event=event,**fields)),flush=True)
            line=sys.stdin.buffer.readline(8192);assert line and len(line)<8192
            payload=json.loads(line);assert set(payload)=={"response"}
            assert payload["response"] is True
        def pair_remote(flag,approve=True):
            nonlocal proc
            proc=subprocess.Popen([str(installed),"remote",flag,"--prefix",str(prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
            match,seen=bounded_until(proc,rb"^Pairing code: ([A-F0-9]{12})\r?$",30)
            if not approve:
                proc.terminate();proc.wait(timeout=10);assert proc.returncode!=0
            else:
                emit("pair",code=match.group(1).decode(),mode=grant_mode,name=name)
                tail,_=proc.communicate(timeout=40)
                assert proc.returncode==0 and len(seen)+len(tail)<=16384
                assert b"Verified dormant pairing receipt saved." in seen+tail or b"Verified OS-user pairing repaired." in seen+tail
            proc=None
        def run():
            nonlocal proc
            proc=subprocess.Popen([str(installed),"remote","--run-os-user","--prefix",str(prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
            bounded_until(proc,re.escape(READY),30)
        def stop():
            nonlocal proc
            proc.terminate();proc.wait(timeout=20);proc=None
        def record():
            data=json.loads(pair.read_bytes())
            assert data["local_receipt"]==json.loads(launch.read_bytes())["os_user_grant"]
            assert data["access_grant"]["mode"]==grant_mode
            return data["device_id"]
        try:
            call(old,["install","--prefix",str(prefix),"--sha256",OLD,"--relay",issuer,"--allow-remote-https","--root",str(cwd),"--name",name,"--access-mode",mode,"--confirm-"+mode+"-access"],marker=b"Verified dormant OS-user installation")
            pair_remote("--pair-os-user")
            old_id=record();pair_before=snapshot(pair);policy=json.loads(launch.read_bytes())
            run()
            emit("online",device_id=old_id,path=str(sentinel),content=sentinel.read_text())
            upgrade(False)
            assert digest(installed)==OLD and snapshot(pair)==pair_before and not (prefix/".upgrade.json").exists()
            stop()
            emit("offline",device_id=old_id)
            # Mandatory CAS wrong hash refuses without journal or mutation.
            upgrade(False,"0"*64)
            assert digest(installed)==OLD and snapshot(pair)==pair_before
            if root:
                # Synthetic interruption boundary: the real old launch and
                # private pair remain; only the authorized new image has
                # replaced the old binary, as the native journal permits.
                m=pair.stat()
                journal={"old":policy,"new_sha256":new_sha,
                         "pair":{"dev":m.st_dev,"ino":m.st_ino,"sha256":digest(pair)}}
                j=prefix/".upgrade.json"
                j.write_text(json.dumps(journal,separators=(",",":")));j.chmod(0o600)
                staged=prefix/".synthetic-upgrade-image"
                shutil.copyfile(new,staged);staged.chmod(0o700);os.replace(staged,installed)
                upgrade(False,OLD)
                assert digest(installed)==new_sha and snapshot(pair)==pair_before and j.exists()
                assert b"Verified OS-user agent upgraded." in upgrade(True,new_sha)
                emit("check",label="same authorized exact target recovers interrupted ordered upgrade")
            else:
                assert b"Verified OS-user agent upgraded." in upgrade()
            expected={**policy,"sha256":new_sha}
            assert json.loads(launch.read_bytes())==expected and digest(installed)==new_sha
            assert snapshot(pair)==pair_before and record()==old_id and not (prefix/".upgrade.json").exists()
            emit("check",label="same exact local policy/pair survives stopped public v0.2.2 CAS upgrade")
            remote(installed,"--status-os-user-pair",marker=b"Verified OS-user pairing status: paired.")
            # Unknown credential is an unsuccessful status, never revoked.
            old_raw=pair.read_bytes()
            wrong=json.loads(old_raw);wrong["device_token"]="A"*43
            pair.write_bytes(json.dumps(wrong).encode())
            wrong_before=snapshot(pair)
            remote(installed,"--status-os-user-pair",False)
            remote(installed,"--repair-os-user-pair",False)
            assert snapshot(pair)==wrong_before
            pair.write_bytes(old_raw)
            assert snapshot(pair)==pair_before
            run()
            remote(installed,"--status-os-user-pair",marker=b"Verified OS-user pairing status: paired.")
            remote(installed,"--logout-os-user",False);remote(installed,"--repair-os-user-pair",False)
            assert snapshot(pair)==pair_before
            emit("online",device_id=old_id,path=str(sentinel),content=sentinel.read_text())
            emit("revoke",device_id=old_id)
            proc.wait(timeout=20);proc=None
            remote(installed,"--status-os-user-pair",marker=b"Verified OS-user pairing status: revoked.")
            pair_remote("--repair-os-user-pair",False)
            assert snapshot(pair)==pair_before and json.loads(launch.read_bytes())==expected
            emit("check",label="cancelled repair preserves exact revoked pair and consent")
            pair_remote("--repair-os-user-pair")
            new_id=record();assert new_id!=old_id and json.loads(launch.read_bytes())==expected
            remote(installed,"--status-os-user-pair",marker=b"Verified OS-user pairing status: paired.")
            run();emit("online",device_id=new_id,path=str(sentinel),content=sentinel.read_text());stop()
            emit("offline",device_id=new_id)
            remote(installed,"--logout-os-user",marker=b"Verified OS-user device revocation and local unpair.")
            assert not pair.exists() and json.loads(launch.read_bytes())==expected
            remote(installed,"--status-os-user-pair",marker=b"Verified OS-user pairing status: unpaired.")
            pair_remote("--repair-os-user-pair");fresh=record();assert fresh not in (old_id,new_id)
            assert json.loads(launch.read_bytes())==expected
            run();emit("online",device_id=fresh,path=str(sentinel),content=sentinel.read_text());emit("revoke",device_id=fresh)
            proc.wait(timeout=20);proc=None
            emit("check",label="typed paired/revoked/unpaired repair preserves local UID, policy and exact installed image")
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=8)
                except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)

def execute(issuer,ca,old,new,approve_pair,online,selected_tool,revoke,check):
    """Signed owner ordinary harness calls both actual ordinary/root workers."""
    safe_marker();assert os.geteuid()!=0
    for root in (False,True):
        argv=[sys.executable,str(pathlib.Path(__file__).resolve()),"--worker",issuer,str(ca),str(old),str(new)]
        if root:argv=["sudo","-n","--",*argv]
        p=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        def wait_online(device,expected):
            deadline=time.monotonic()+12
            while online(device)!=expected:
                assert time.monotonic()<deadline,"wrong device status";time.sleep(.05)
        try:
            deadline=time.monotonic()+400
            while p.poll() is None:
                data=b""
                while b"\n" not in data:
                    remaining=deadline-time.monotonic();assert remaining>0
                    ready,_,_=select.select([p.stdout],[],[],remaining);assert ready
                    chunk=os.read(p.stdout.fileno(),1)
                    if not chunk:break
                    assert len(data)<8192;data+=chunk
                if not data:break
                msg=json.loads(data);ev=msg["event"]
                if ev=="pair":approve_pair(msg["code"],msg["mode"],msg["name"])
                elif ev=="online":
                    wait_online(msg["device_id"],True)
                    st,body,_=selected_tool("read_file",{"deviceId":msg["device_id"],"path":msg["path"]})
                    result=body["result"]
                    assert st==200 and result.get("isError") is not True and msg["content"] in json.dumps(result)
                elif ev=="offline":wait_online(msg["device_id"],False)
                elif ev=="revoke":revoke(msg["device_id"])
                elif ev=="check":check(("root " if root else "ordinary ")+msg["label"],True)
                else:raise AssertionError("unexpected repair fixture message")
                p.stdin.write(b'{"response":true}\n');p.stdin.flush()
            rc=p.wait(timeout=10)
            if rc!=0:
                raw=p.stderr.read(8192).decode(errors="replace")
                print("native repair worker failure",rc,re.sub(r"[A-Za-z0-9_-]{24,}","[redacted]",raw)[-2000:],flush=True)
            assert rc==0,"native repair worker failed"
        finally:
            try:p.stdin.close()
            except OSError:pass
            if p.poll() is None:
                try:p.wait(timeout=10)
                except subprocess.TimeoutExpired:p.terminate();p.wait(timeout=5)

if __name__=="__main__":
    assert len(sys.argv)==6 and sys.argv[1]=="--worker"
    worker(*sys.argv[2:])
