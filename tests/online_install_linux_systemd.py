#!/usr/bin/env python3
"""Actual systemd on a disposable hosted Ubuntu VM (no reboot).
Real published package, isolated relay; the fixture account has no sudo grant.
A strict root test broker reconstructs/validates the unit independently and
runs only fixed test-fixture service operations. Incoming shell is never run.
"""
import atexit, base64, grp, hashlib, json, os, pathlib, pty, pwd, re, select, shlex, signal, uuid
import socket, socketserver, stat, struct, subprocess, tarfile, tempfile
import termios, fcntl, threading, time, urllib.request

REPO=pathlib.Path(__file__).resolve().parents[1]
SOURCE=REPO/"scripts/install-remote-linux-preview1-current.sh"
TAG="v0.1.0-preview.1"
OUTER="76538f53e72d2ae8605c1aaf14ff34b7e9daed02bca2e90c88e636479397adc9"
INNER="aa7c1f9b8a454b6f2ce2855116dc0deb18bad4abd9e8eaa450aa33a9adb2d74a"
SERVER="6ae2a92b977a74100d2360b1ca0a64c02b49ae8e1d485f761f7c3fbf1bfde114"
UNIT_NAME="ai-commander.service"
UNIT=pathlib.Path("/etc/systemd/system")/UNIT_NAME
DROP=UNIT.with_name(UNIT_NAME+".d")
assert os.geteuid()==0
def check(label,ok):
    assert ok,label
    print("PASS",label,flush=True)
def host(*args):
    return subprocess.run(list(args),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
def system(*args):
    r=host("/usr/bin/systemctl",*args)
    if r.returncode:raise AssertionError(r.stderr.decode(errors="replace"))
    return r.stdout.decode().strip()
def show(prop):
    r=host("/usr/bin/systemctl","show","-p",prop,UNIT_NAME)
    return r.stdout.decode().strip()
def enabled_label():
    # systemctl is-enabled may legitimately exit 0 for static units.
    return host("/usr/bin/systemctl","is-enabled",UNIT_NAME).stdout.decode().strip()
def no_enable_links():
    # The fixture has one fixed unit name. Check actual enable/dependency
    # symlinks, including dangling paths, rather than relying on exit codes.
    root=UNIT.parent
    return not any(p.exists() or p.is_symlink() for pattern in ("*.wants/","*.requires/","*.upholds/") for p in root.glob(pattern+UNIT_NAME))

if pathlib.Path("/proc/1/comm").read_text().strip()!="systemd" or show("LoadState")!="LoadState=not-found":
    raise SystemExit("Hosted runner lacks verified systemd PID1 or has an existing effective unit; no host changes performed.")
assert not UNIT.exists() and not UNIT.is_symlink() and not DROP.exists() and not DROP.is_symlink() and no_enable_links()
check("actual PID1 systemd and dedicated unit absent",True)
# Never assume a preexisting account's sudo policy from a listing exit code.
# Create a fresh account/group on this disposable runner (no password/home/
# supplementary groups or login shell), then prove its actual privileges.
fixture_name="aicproof"+uuid.uuid4().hex[:12]
assert all(p.pw_name!=fixture_name for p in pwd.getpwall())
assert all(g.gr_name!=fixture_name for g in grp.getgrall())
subprocess.run(["/usr/sbin/useradd","--no-create-home","--user-group","--shell","/usr/sbin/nologin","--comment","Disposable AI Commander systemd verification",fixture_name],check=True)
ACCOUNT=pwd.getpwnam(fixture_name)
fixture_uid,fixture_gid=ACCOUNT.pw_uid,ACCOUNT.pw_gid
def remove_account():
    try:account=pwd.getpwnam(fixture_name)
    except KeyError:account=None
    if account is not None and (account.pw_uid,account.pw_gid)==(fixture_uid,fixture_gid):
        subprocess.run(["/usr/sbin/userdel",fixture_name],check=False)
    try:group=grp.getgrnam(fixture_name)
    except KeyError:group=None
    if group is not None and group.gr_gid==fixture_gid and not group.gr_mem and not any(p.pw_gid==fixture_gid for p in pwd.getpwall()):
        subprocess.run(["/usr/sbin/groupdel",fixture_name],check=False)
atexit.register(remove_account)
assert fixture_uid!=0 and fixture_gid!=0 and ACCOUNT.pw_shell=="/usr/sbin/nologin"
assert set(os.getgrouplist(fixture_name,fixture_gid))=={fixture_gid}
assert grp.getgrgid(fixture_gid).gr_name==fixture_name
def as_fixture(*args):
    def switch():
        os.setgroups([]);os.setgid(fixture_gid);os.setuid(fixture_uid)
    return subprocess.run(list(args),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,preexec_fn=switch,
                          env={"HOME":"/nonexistent","PATH":"/usr/bin:/bin","LANG":"C"})
check("fresh synthetic account has actual nonroot UID/GID and no privileged supplementary groups",
      as_fixture("/usr/bin/id","-u").stdout.strip()==str(fixture_uid).encode() and
      as_fixture("/usr/bin/id","-g").stdout.strip()==str(fixture_gid).encode() and
      as_fixture("/usr/bin/id","-G").stdout.strip()==str(fixture_gid).encode())
listed=host("/usr/bin/sudo","-n","-l","-U",fixture_name)
listing=(listed.stdout+listed.stderr).decode(errors="replace")
print("SYNTHETIC ACCOUNT ROOT SUDO LISTING (exit status not an authorization test):",listed.returncode,listing,flush=True)
has_grant=bool(re.search(r"may run the following commands|^\s*\([^)]+\)\s*(?:NOPASSWD:|PASSWD:|ALL|/)",listing,re.I|re.M))
own=as_fixture("/usr/bin/sudo","-n","-l")
own_listing=(own.stdout+own.stderr).decode(errors="replace")
print("SYNTHETIC ACCOUNT UNPRIVILEGED SUDO LISTING:",own.returncode,own_listing,flush=True)
actual=as_fixture("/usr/bin/sudo","-n","--","/usr/bin/id","-u")
print("SYNTHETIC ACCOUNT HARMLESS SUDO ID RESULT:",actual.returncode,(actual.stdout+actual.stderr).decode(errors="replace"),flush=True)
own_grant=bool(re.search(r"may run the following commands|^\s*\([^)]+\)\s*(?:NOPASSWD:|PASSWD:|ALL|/)",own_listing,re.I|re.M))
own_denial=bool(re.search(r"not (?:allowed|in the sudoers)|may not run sudo|not permitted|a password is required",own_listing,re.I))
check("no usable sudo grant: root policy listing lacks commands, unprivileged list and harmless id elevation refused",
      not has_grant and not own_grant and (own.returncode!=0 or own_denial) and actual.returncode!=0 and actual.stdout.strip()!=b"0")
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def download(kind,path,expected):
    url=f"https://github.com/hctty27/ai-commander/releases/download/{TAG}/ai-commander-{TAG}-linux-x86_64-{kind}.tar.gz"
    subprocess.run(["curl","-fLSs","--proto","=https","--proto-redir","=https","--max-time","180","-o",str(path),url],check=True)
    check("actual public "+kind+" archive checksum",sha(path)==expected)
def owned(path,mode=0o700):
    os.chown(path,ACCOUNT.pw_uid,ACCOUNT.pw_gid);path.chmod(mode)
def drop():
    os.setgroups([]);os.setgid(ACCOUNT.pw_gid);os.setuid(ACCOUNT.pw_uid)
def poll(fn,timeout=45):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        r=fn()
        if r:return r
        time.sleep(.1)
    raise AssertionError("expected state did not appear")
def expected_unit(prefix):
    return f"""[Unit]
Description=AI Commander independent device agent
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User={ACCOUNT.pw_uid}
Group={ACCOUNT.pw_gid}
ExecStart="{prefix}/agent" remote --resume-only --prefix "{prefix}"
Restart=no
UMask=0077
NoNewPrivileges=true
KillMode=control-group
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
""".encode()
def ident(path):
    m=path.lstat()
    return f"{m.st_dev}:{m.st_ino}:{m.st_uid}:{m.st_gid}:{stat.S_IMODE(m.st_mode):o}"
def publish(path,body,mode=0o644):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,mode)
    with os.fdopen(fd,"wb") as f:
        os.fchmod(f.fileno(),mode);f.write(body);f.flush();os.fsync(f.fileno())
    return ident(path)
def remove_exact(path,receipt,body):
    assert not path.is_symlink() and path.lstat().st_nlink==1 and ident(path)==receipt and path.read_bytes()==body
    path.unlink()

with tempfile.TemporaryDirectory(prefix="aic-systemd-proof-") as td:
    lab=pathlib.Path(td);lab.chmod(0o755)
    pkg=lab/"agent.tar.gz";download("agent",pkg,OUTER)
    spkg=lab/"server.tar.gz";download("server",spkg,SERVER)
    server=lab/"relay-server"
    with tarfile.open(spkg,"r:gz") as ar:server.write_bytes(ar.extractfile("server").read())
    server.chmod(0o755);private=lab/"relay";private.mkdir(mode=0o700)
    token="synthetic-systemd-owner-"+("x"*48)
    log=private/"relay.log"
    with log.open("wb") as f:
        relay=subprocess.Popen([str(server),"127.0.0.1:0",str(private/"relay.sqlite")],stdout=f,stderr=subprocess.STDOUT,env={**os.environ,"AIC_TEST_OWNER_TOKEN":token})
    state={"case":None,"prefix":None,"receipt":None,"body":None,"override":None,"calls":[],"results":[]}
    broker=None
    def clean_fixture():
        receipt=state["receipt"]
        if receipt is None:return
        assert not UNIT.is_symlink() and ident(UNIT)==receipt and UNIT.read_bytes()==state["body"]
        # Test harness knows the fixture identity it created; never remove
        # or stop a preexisting/unrecognized host service.
        if state["override"] is not None:
            p,r,b=state["override"];remove_exact(p,r,b);DROP.rmdir();state["override"]=None
            system("daemon-reload")
        if state["case"]=="collision":
            assert show("ActiveState")=="ActiveState=inactive"
            assert show("UnitFileState")=="UnitFileState=static" and enabled_label()=="static" and no_enable_links()
        else:
            system("stop",UNIT_NAME);system("disable",UNIT_NAME)
            assert show("ActiveState")=="ActiveState=inactive" and show("UnitFileState")=="UnitFileState=disabled" and enabled_label()=="disabled" and no_enable_links()
        remove_exact(UNIT,receipt,state["body"]);state["receipt"]=None
        system("daemon-reload")
        assert show("LoadState")=="LoadState=not-found" and not UNIT.exists() and not UNIT.is_symlink() and no_enable_links()
    try:
        port=poll(lambda:re.search(r"127\.0\.0\.1:(\d+)",log.read_text())).group(1)
        base="http://127.0.0.1:"+port
        http=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        def req(path,body=None):
            r=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
            with http.open(r,timeout=15) as response:return json.loads(response.read())
        source=SOURCE.read_text()
        reg=re.search(r"boot_receipt=\$\((sudo sh -c '.*?') sh \"\$prefix\" \"\$uid\" \"\$gid\"",source,re.S)
        rem=re.search(r"(sudo sh -c '\s*set -eu\s*d=/etc/systemd/system/ai-commander.service.*?') sh \"\$boot_receipt\"",source,re.S)
        assert reg and rem
        reg_parts=shlex.split(reg.group(1));rem_parts=shlex.split(rem.group(1))
        assert len(reg_parts)==4 and reg_parts[:3]==["sudo","sh","-c"]
        assert len(rem_parts)==4 and rem_parts[:3]==["sudo","sh","-c"]
        # This is exact source-text comparison only. The incoming shell body
        # is never executed by the root broker.
        reg_code=reg_parts[3];rem_code=rem_parts[3]
        def exact_state():
            assert state["receipt"] is not None and not UNIT.is_symlink()
            assert UNIT.lstat().st_nlink==1 and ident(UNIT)==state["receipt"] and UNIT.read_bytes()==state["body"]
        def dispatch(args,payload):
            assert isinstance(args,list) and all(isinstance(x,str) for x in args)
            state["calls"].append(args[0]+(" "+args[1] if len(args)>1 else ""))
            if args[:2]==["sh","-c"]:
                if args[2]==reg_code:
                    assert args[3:]==["sh",str(state["prefix"]),str(ACCOUNT.pw_uid),str(ACCOUNT.pw_gid)],"registration caller arguments mismatch"
                    expected=expected_unit(state["prefix"])
                    assert payload==expected and state["receipt"] is None,"staged native unit bytes mismatch or prior receipt exists"
                    assert show("LoadState")=="LoadState=not-found" and not UNIT.exists() and not DROP.exists(),"unit or drop-in appeared before exclusive registration"
                    state["body"]=expected;state["receipt"]=publish(UNIT,expected)
                    if state["case"]=="override":
                        DROP.mkdir(mode=0o755)
                        p=DROP/"99-isolated-proof.conf";b=b"[Service]\nRestart=no\n"
                        state["override"]=(p,publish(p,b),b)
                    return 0,(state["receipt"]+"\n").encode(),b""
                if args[2]==rem_code:
                    assert args[3:]==["sh",state["receipt"]] and payload==state["body"]
                    exact_state();assert state["override"] is None
                    assert show("ActiveState")=="ActiveState=inactive"
                    assert show("UnitFileState")=="UnitFileState=disabled" and enabled_label()=="disabled" and no_enable_links()
                    remove_exact(UNIT,state["receipt"],state["body"]);state["receipt"]=None
                    return 0,b"",b""
                raise AssertionError("Unrecognized administrative shell; never executed")
            if args==["stat","-c","%d:%i:%u:%g:%a:%h","--",str(UNIT)]:
                exact_state();return 0,(ident(UNIT)+":"+str(UNIT.lstat().st_nlink)+"\n").encode(),b""
            if len(args)==4 and args[:2]==["cmp","-s"] and args[3]==str(UNIT):
                assert pathlib.Path(args[2]).name==UNIT_NAME
                exact_state();return (0 if payload==state["body"] else 1),b"",b""
            if args==["systemctl","daemon-reload"]:
                r=host("/usr/bin/systemctl","daemon-reload")
            elif len(args)==3 and args[0]=="systemctl" and args[1] in ("enable","start","stop","disable") and args[2]==UNIT_NAME:
                exact_state();assert state["override"] is None
                r=host("/usr/bin/systemctl",args[1],UNIT_NAME)
            elif len(args)==8 and args[:5]==["journalctl","--no-pager","-o","cat","-n"] and args[5]=="100" and args[6]=="_SYSTEMD_UNIT="+UNIT_NAME and args[7]=="_PID="+show("MainPID").split("=",1)[1]:
                exact_state();r=host("/usr/bin/journalctl",*args[1:])
            else:raise AssertionError("Unrecognized root fixture operation")
            return r.returncode,r.stdout,r.stderr
        def redact(value):
            value=re.sub(r"(?i)(pairing code:\s*)[A-Z0-9-]+",r"\1[redacted]",value)
            return re.sub(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{40,}(?![A-Za-z0-9_-])","[redacted]",value)
        def diagnostic(case,rc,out):
            # Synthetic-only bounded diagnostics, before assertions and cleanup.
            print("FIXTURE DIAGNOSTIC",case,"installer exit",rc,flush=True)
            print(redact(out)[-8000:],flush=True)
            for prop in ("LoadState","ActiveState","SubState","UnitFileState","FragmentPath","DropInPaths","MainPID","User","Group"):
                print("SYSTEMD",prop,redact(show(prop)),flush=True)
            status=host("/usr/bin/systemctl","--no-pager","--full","status",UNIT_NAME)
            print("SYSTEMD STATUS EXIT",status.returncode,redact((status.stdout+status.stderr).decode(errors="replace"))[-4000:],flush=True)
            print("BROKER CALLS",json.dumps(state["calls"]),flush=True)
            print("BROKER RESULTS",json.dumps(state["results"][-24:]),flush=True)
            print("FIXTURE FACTS",json.dumps({"receipt_present":state["receipt"] is not None,
                  "unit_exists":UNIT.exists(),"unit_symlink":UNIT.is_symlink(),
                  "unit_identity_matches":UNIT.exists() and not UNIT.is_symlink() and ident(UNIT)==state["receipt"],
                  "override_record":str(state["override"][0]) if state["override"] else None,
                  "override_dir_exists":DROP.exists(),"no_enable_links":no_enable_links(),
                  "paired_credential_present":(state["prefix"]/"state/credential.json").exists() if state["prefix"] else False}),flush=True)
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                operation="<invalid request>"
                try:
                    _,uid,gid=struct.unpack("3i",self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    assert (uid,gid)==(ACCOUNT.pw_uid,ACCOUNT.pw_gid),"fixture peer credentials mismatch"
                    line=self.rfile.readline(65537);assert 0<len(line)<=65536
                    obj=json.loads(line);payload=base64.b64decode(obj["payload"],validate=True)
                    args=obj["args"]
                    operation=" ".join(args[:2]) if isinstance(args,list) and all(isinstance(x,str) for x in args[:2]) else "<invalid operation>"
                    rc,out,err=dispatch(args,payload)
                except Exception as e:
                    rc,out,err=2,b"",str(e).encode()
                state["results"].append({"operation":operation,"rc":rc,"error":redact(err.decode(errors="replace"))[-300:]})
                self.wfile.write(json.dumps({"rc":rc,"out":base64.b64encode(out).decode(),"err":base64.b64encode(err).decode()}).encode()+b"\n")
        sock=lab/"broker.sock"
        broker=socketserver.UnixStreamServer(str(sock),Handler);owned(sock,0o600)
        thread=threading.Thread(target=broker.serve_forever,daemon=True);thread.start()
        script=lab/"isolated.sh";script.write_text(source.replace("relay=https://ai-commander.hcsi.cc","relay="+base,1));script.chmod(0o644)
        fake=lab/"bin";fake.mkdir()
        curl=fake/"curl";curl.write_text("""#!/bin/sh
case "$*" in
 *https://ai-commander.hcsi.cc/install/linux.sh*) cat "$AIC_SCRIPT";;
 *https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.1/ai-commander-v0.1.0-preview.1-linux-x86_64-agent.tar.gz*)
    while [ "$#" -gt 0 ]; do if [ "$1" = -o ]; then shift; cp "$AIC_PACKAGE" "$1"; exit; fi; shift; done
    exit 1;;
 *) exit 22;;
esac
""");curl.chmod(0o755)
        sudo=fake/"sudo";sudo.write_text("""#!/usr/bin/python3
import base64,json,os,pathlib,socket,sys
args=sys.argv[1:];payload=b""
if args[:2]==["sh","-c"]:payload=sys.stdin.buffer.read(32769)
elif args[:2]==["cmp","-s"]:payload=pathlib.Path(args[2]).read_bytes()
if len(payload)>32768:raise SystemExit(2)
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
    client.connect(os.environ["AIC_BROKER"])
    client.sendall(json.dumps({"args":args,"payload":base64.b64encode(payload).decode()}).encode()+b"\\n")
    reply=json.loads(client.makefile("rb").readline())
sys.stdout.buffer.write(base64.b64decode(reply["out"]))
sys.stderr.buffer.write(base64.b64decode(reply["err"]))
raise SystemExit(reply["rc"])
""");sudo.chmod(0o755)
        def invoke(case,approve=True,boot=True):
            h=lab/(case+"-home");h.mkdir();owned(h)
            allowed=lab/(case+"-projects");allowed.mkdir();owned(allowed)
            prefix=h/".local/share/ai-commander"
            state.update(case=case,prefix=prefix,calls=[],results=[])
            env={"HOME":str(h),"PATH":str(fake)+":/usr/bin:/bin","LANG":"C.UTF-8",
                 "AIC_SCRIPT":str(script),"AIC_PACKAGE":str(pkg),"AIC_BROKER":str(sock)}
            answers=[("Authorized directory: ",str(allowed)),("Type read-only or read-write: ","read-write"),
                     ("Exact allowed command (empty to finish): ",""),("Type install to confirm: ","install"),
                     ("Type boot to confirm: ","boot" if boot else "cancel")]
            master,slave=pty.openpty()
            def setup():
                os.setsid();fcntl.ioctl(slave,termios.TIOCSCTTY,0);drop()
            p=subprocess.Popen(["sh","-c","curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh"],env=env,stdin=slave,stdout=slave,stderr=slave,preexec_fn=setup)
            os.close(slave);out=bytearray();cursor=0;paired=False;end=time.monotonic()+180
            try:
                while time.monotonic()<end:
                    if select.select([master],[],[],.1)[0]:
                        try:out.extend(os.read(master,8192))
                        except OSError:break
                    if cursor<len(answers) and answers[cursor][0].encode() in out:
                        os.write(master,(answers[cursor][1]+"\n").encode());cursor+=1
                    if approve and not paired:
                        m=re.search(rb"Pairing code: ([A-Z0-9]+)",out)
                        if m:
                            req("/device/approve",{"user_code":m.group(1).decode()});paired=True
                    if p.poll() is not None:
                        while select.select([master],[],[],0)[0]:
                            try:chunk=os.read(master,8192)
                            except OSError:break
                            if not chunk:break
                            out.extend(chunk)
                        break
                else:raise AssertionError("actual installer timed out")
                return p.wait(timeout=10),out.decode(errors="replace"),prefix
            finally:
                if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
                os.close(master)
        unrelated=b"[Unit]\nDescription=Isolated collision fixture\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n"
        state["body"]=unrelated;state["receipt"]=publish(UNIT,unrelated)
        system("daemon-reload")
        rc,out,prefix=invoke("collision",approve=False)
        diagnostic("collision",rc,out)
        check("actual existing unit refused before permission mutation or privileged operation",rc!=0 and "already exists" in out and not prefix.exists() and state["calls"]==[])
        exact_state()
        check("real static collision unchanged, inactive, no enable links (is-enabled may return zero for static)",show("UnitFileState")=="UnitFileState=static" and enabled_label()=="static" and show("ActiveState")=="ActiveState=inactive" and no_enable_links())
        clean_fixture()
        rc,out,prefix=invoke("override")
        diagnostic("override",rc,out)
        check("actual effective drop-in refuses service start and unsafe cleanup",rc!=0 and "Could not safely finish rollback" in out and state["override"] is not None and "DropInPaths="+str(state["override"][0])==show("DropInPaths") and not any(c in state["calls"] for c in ("systemctl enable","systemctl start","systemctl stop","systemctl disable")))
        check("paired credential retained despite real override refusal",(prefix/"state/credential.json").exists())
        clean_fixture()
        before=len(req("/devices"))
        rc,out,prefix=invoke("boot")
        diagnostic("boot",rc,out)
        check("exact current pipeline completed actual systemd registration, boot enable and start",rc==0 and "enabled for systemd boot startup" in out)
        exact_state();check("real root owned visible service unit and exact independent content",UNIT.stat().st_uid==0 and UNIT.stat().st_gid==0 and stat.S_IMODE(UNIT.stat().st_mode)==0o644 and UNIT.read_bytes()==expected_unit(prefix))
        check("real systemd unit starts enabled and active",system("is-enabled",UNIT_NAME)=="enabled" and system("is-active",UNIT_NAME)=="active")
        pid=int(show("MainPID").split("=",1)[1]);p=pathlib.Path("/proc")/str(pid)
        status=p.joinpath("status").read_text()
        check("actual service process ordinary UID/GID and approved exact binary",re.search(r"^Uid:\s+"+str(ACCOUNT.pw_uid)+r"(?:\s+"+str(ACCOUNT.pw_uid)+r"){3}$",status,re.M) and re.search(r"^Gid:\s+"+str(ACCOUNT.pw_gid)+r"(?:\s+"+str(ACCOUNT.pw_gid)+r"){3}$",status,re.M) and p.joinpath("exe").resolve()==prefix/"agent" and sha(prefix/"agent")==INNER)
        credential=(prefix/"state/credential.json").read_bytes();device=json.loads(credential)["device_id"]
        devices=req("/devices")
        check("actual resumed systemd agent is same synthetic paired ID",len(devices)==before+1 and any(d["id"]==device and d["status"]=="online" for d in devices))
        journal=host("/usr/bin/journalctl","--no-pager","-o","cat","_SYSTEMD_UNIT="+UNIT_NAME,"_PID="+str(pid)).stdout
        check("actual service journal proves ready and no new pairing",b"Device ready" in journal and b"Pairing code:" not in journal)
        system("stop",UNIT_NAME)
        poll(lambda:not any(d["id"]==device and d["status"]=="online" for d in req("/devices")))
        system("disable",UNIT_NAME)
        check("actual stop/disable leaves device offline, explicitly disabled, no enable links, paired credential unchanged",show("ActiveState")=="ActiveState=inactive" and show("UnitFileState")=="UnitFileState=disabled" and enabled_label()=="disabled" and no_enable_links() and (prefix/"state/credential.json").read_bytes()==credential)
        clean_fixture()
        check("exact created root unit removed and systemd reloaded, paired local state retained",show("LoadState")=="LoadState=not-found" and not UNIT.exists() and not UNIT.is_symlink() and no_enable_links() and (prefix/"state/credential.json").read_bytes()==credential)
        print("PASS actual hosted Ubuntu systemd service registration/start/stop; no host reboot or CentOS7 proof",flush=True)
    finally:
        if broker is not None:broker.shutdown();broker.server_close()
        try:clean_fixture()
        finally:
            relay.terminate()
            try:relay.wait(timeout=10)
            except subprocess.TimeoutExpired:relay.kill();relay.wait()

# Successful proof includes explicit account cleanup after fixture files are gone.
# The atexit handler remains only as best-effort cleanup on failures.
remove_account()
check("exact fresh fixture account and group removed",
      all(p.pw_name!=fixture_name for p in pwd.getpwall()) and
      all(g.gr_name!=fixture_name for g in grp.getgrall()))
atexit.unregister(remove_account)
