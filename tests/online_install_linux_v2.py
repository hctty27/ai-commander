#!/usr/bin/env python3
"""Synthetic TLS one-click future v2 setup proof, not a published package.
Disposable Linux CI only; actual compiled native agent, loopback TLS package,
bootstrap and WSS wire fixture. No production endpoint or systemd operations.
"""
import base64, hashlib, http.server, io, json, os, pathlib, pty, pwd, re, secrets
import select, shlex, shutil, signal, ssl, struct, subprocess, sys, tarfile
import tempfile, termios, fcntl, threading, time, uuid
from tls_fixture import ca, leaf

REPO=pathlib.Path(__file__).resolve().parents[1]
CANDIDATE=REPO/"scripts/install-remote-linux-current-v2.candidate.sh"
SOURCE=pathlib.Path(sys.argv[1]).resolve()
ACCOUNT=pwd.getpwnam("nobody")
assert os.geteuid()==0 and ACCOUNT.pw_uid and ACCOUNT.pw_gid and SOURCE.is_file()
TAG="v0.1.0-preview.3"  # synthetic fixture only; never published
OLD_TAG="v0.1.0-preview.2"
OLD_PUBLIC_INNER="aa7c1f9b8a454b6f2ce2855116dc0deb18bad4abd9e8eaa450aa33a9adb2d74a"
OLD_PUBLIC_OUTER="76538f53e72d2ae8605c1aaf14ff34b7e9daed02bca2e90c88e636479397adc9"
def sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()
def check(label,ok):
    assert ok,label
    print("PASS",label,flush=True)
def drop():
    os.setgroups([]);os.setgid(ACCOUNT.pw_gid);os.setuid(ACCOUNT.pw_uid)
def owned(path,mode=0o700):
    os.chown(path,ACCOUNT.pw_uid,ACCOUNT.pw_gid);path.chmod(mode)
def poll(fn,timeout=25):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        r=fn()
        if r:return r
        time.sleep(.05)
    raise AssertionError("expected fixture state absent")
def require(condition,label):
    if not condition:raise AssertionError(label)

with tempfile.TemporaryDirectory(prefix="aic-v2-online-proof-") as td:
    lab=pathlib.Path(td);lab.chmod(0o755)
    source=lab/"agent";shutil.copyfile(SOURCE,source);source.chmod(0o755)
    older=lab/"older-agent";shutil.copyfile(source,older)
    with older.open("ab") as f:f.write(b"\nSYNTHETIC PREVIOUS NATIVE ARTIFACT IDENTITY\n")
    older.chmod(0o755)
    inner,old_inner=sha(source),sha(older)
    check("actual compiled executable and distinct synthetic previous executable independently hashed",inner!=old_inner and inner!=OLD_PUBLIC_INNER)
    archive=lab/"approved-fixture.tar.gz"
    with tarfile.open(archive,"w:gz",compresslevel=1) as out:
        for member in ("BUILD-INFO.txt","LICENSE","PREVIEW-NOTES.md","SHA256SUMS","agent","device-install.md","install-linux.sh"):
            entry=tarfile.TarInfo(member);entry.mode=0o755 if member=="agent" else 0o644
            if member=="agent":
                entry.size=source.stat().st_size
                with source.open("rb") as f:out.addfile(entry,f)
            else:
                data=(inner+"  agent\n").encode() if member=="SHA256SUMS" else b"synthetic proof package; not a release\n"
                entry.size=len(data);out.addfile(entry,io.BytesIO(data))
    outer=sha(archive)
    check("synthetic package independently hashed; differs from actual published preview.1",outer!=OLD_PUBLIC_OUTER)
    private=lab/"tls";private.mkdir(mode=0o700)
    trusted,ca_key=ca(private,"v2-online-fixture-ca")
    cert,key=leaf(private,trusted,ca_key,"v2-online-fixture-leaf")
    ca_public=lab/"fixture-ca.pem";shutil.copyfile(trusted,ca_public);ca_public.chmod(0o644)
    primary=lab/'primary 中文 "quoted"'
    second=lab/"secondary [x]; $(touch UNEXPECTED_SHELL_EXECUTION)\\literal"
    third=lab/"-third readonly [literal]"
    outside=lab/"outside"
    for path,marker in ((primary,"PRIMARY"),(second,"SECONDARY"),(third,"THIRD"),(outside,"OUTSIDE")):
        path.mkdir();owned(path)
        file=path/"fixture.txt";file.write_text(marker+" SENTINEL\nSECOND LINE\n");owned(file,0o600)
    nested=primary/"nested";nested.mkdir();owned(nested)
    root_home=lab/"home-v2";root_home.mkdir();owned(root_home)
    prefix=root_home/".local/share/ai-commander"
    exact_command='printf "%s" "approved-local\\\\literal"'
    stats={"bootstrap":0,"package":0,"bad_package":0,"start":0,"poll":0,"ws":0,"first_close":0,"wire":0,"shutdown":0,"errors":0}
    guard=threading.Lock()
    resume_ready=threading.Event();resume_release=threading.Event();active=None
    def count(key):
        with guard:stats[key]+=1
    token=secrets.token_urlsafe(32); device_id=str(uuid.uuid4()); code=secrets.token_urlsafe(32); expected_challenge=None
    name=re.sub(r"[^A-Za-z0-9._-]","",subprocess.check_output(["hostname"],text=True))[:63] or "linux-device"
    candidate=CANDIDATE.read_text()
    original_hash=sha(CANDIDATE)
    scripts={}
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version="HTTP/1.1"
        def log_message(self,*args):pass
        def reply(self,status,body,kind="application/json"):
            if kind=="application/json":body=json.dumps(body).encode()
            self.send_response(status);self.send_header("Content-Type",kind);self.send_header("Content-Length",str(len(body)))
            self.send_header("Connection","close");self.end_headers()
            self.wfile.write(body);self.close_connection=True
        def auth(self):
            require(secrets.compare_digest(self.headers.get("Authorization",""),"Bearer "+token),"device bearer mismatch")
        def do_POST(self):
            global expected_challenge
            try:
                n=int(self.headers["Content-Length"]);require(0<n<=4096,"fixture request bounds")
                value=json.loads(self.rfile.read(n))
                if self.path=="/device/start":
                    require(value["name"]==name and len(value["code_challenge"])==43 and stats["start"]==0,"single expected device pairing start")
                    expected_challenge=value["code_challenge"];count("start")
                    self.reply(200,{"user_code":"SYNTHETIC","device_code":code})
                elif self.path=="/device/poll":
                    challenge=base64.urlsafe_b64encode(hashlib.sha256(value["code_verifier"].encode()).digest()).decode().rstrip("=")
                    require(value["device_code"]==code and challenge==expected_challenge and stats["poll"]==0,"single valid PKCE poll")
                    count("poll");self.reply(200,{"device_id":device_id,"device_token":token})
                else:raise AssertionError("unexpected fixture POST")
            except Exception as e:
                count("errors");print("MOCK POST rejected",type(e).__name__,str(e) if isinstance(e,AssertionError) else "",flush=True)
                self.reply(400,{"error":"synthetic fixture refused"})
        def frame(self,opcode,payload):
            n=len(payload);require(n<65536,"bounded fixture frame")
            head=bytes([128|opcode,n]) if n<126 else bytes([128|opcode,126])+struct.pack("!H",n)
            self.wfile.write(head+payload);self.wfile.flush()
        def receive(self, expected_pong=None):
            # A held active session can accumulate genuine protocol ping/pong
            # frames; handle those instead of mistaking them for tool replies.
            while True:
                h=self.rfile.read(2);require(len(h)==2 and h[0]&128 and h[1]&128,"complete masked reply")
                opcode=h[0]&15;n=h[1]&127
                if n==126:n=struct.unpack("!H",self.rfile.read(2))[0]
                elif n==127:n=struct.unpack("!Q",self.rfile.read(8))[0]
                require(0<=n<=2*1024*1024,"bounded reply")
                mask=self.rfile.read(4);body=self.rfile.read(n);require(len(mask)==4 and len(body)==n,"complete reply")
                payload=bytes(v^mask[i%4] for i,v in enumerate(body))
                if opcode==9:
                    require(n<=125,"bounded ping");self.frame(10,payload);continue
                if opcode==10:
                    if expected_pong is not None:
                        require(payload==expected_pong,"exact held-session heartbeat pong")
                        return None
                    continue
                require(expected_pong is None,"expected held-session heartbeat pong")
                require(opcode==1 and n>0,"expected tool result frame")
                return json.loads(payload)
        def call(self,tool,args,label,ok=True,contains=()):
            ident=str(uuid.uuid4());self.frame(1,json.dumps({"id":ident,"tool":tool,"args":args}).encode())
            result=self.receive();require(result["id"]==ident,label+" reply ID");result=result["result"]
            require((result.get("isError") is not True)==ok,label+" result")
            text="\n".join(x.get("text","") for x in result.get("content",[]) if x.get("type")=="text")
            require(all(x in text for x in contains),label+" returned text")
            count("wire");print("PASS WSS "+label,flush=True);return result
        def do_GET(self):
            if self.path.startswith("/bootstrap/"):
                mode=self.path.rsplit("/",1)[1]
                if mode not in scripts:self.reply(404,b"",kind="text/plain");return
                count("bootstrap");self.reply(200,scripts[mode].encode(),kind="text/plain");return
            if self.path=="/package":
                count("package");self.reply(200,archive.read_bytes(),kind="application/gzip");return
            if self.path=="/bad-package":
                count("bad_package");self.reply(200,b"wrong archive",kind="application/gzip");return
            try:
                require(self.path=="/agent" and self.headers.get("Upgrade","").lower()=="websocket","expected WSS route");self.auth()
                require(stats["poll"]==1,"no paired fixture device")
                accept=base64.b64encode(hashlib.sha1((self.headers["Sec-WebSocket-Key"]+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                self.send_response(101);self.send_header("Upgrade","websocket");self.send_header("Connection","Upgrade");self.send_header("Sec-WebSocket-Accept",accept);self.end_headers()
                self.connection.settimeout(20);count("ws");number=stats["ws"]
                self.frame(1,json.dumps({"status":"ready","device_id":device_id}).encode())
                if number==1:
                    # The installer stops its own first pairing process after
                    # genuine ready; no race with first-session fixture tools.
                    head=self.rfile.read(2)
                    require(head==b"" or (len(head)==2 and head[0]&15==8),"first pairing process closed WSS")
                    count("first_close")
                elif number==2:
                    self.call("read_file",{"path":"fixture.txt"},"resume primary read",contains=("PRIMARY SENTINEL",))
                    self.call("read_file",{"path":str(second/"fixture.txt")},"resume writable secondary read",contains=("SECONDARY SENTINEL",))
                    self.call("read_file",{"path":str(third/"fixture.txt")},"resume readonly secondary read",contains=("THIRD SENTINEL",))
                    self.call("write_file",{"path":"new.txt","mode":"rewrite","content":"PRIMARY WRITE"},"primary write")
                    self.call("write_file",{"path":str(second/"new.txt"),"mode":"rewrite","content":"SECONDARY WRITE"},"writable secondary write")
                    self.call("write_file",{"path":str(third/"denied.txt"),"mode":"rewrite","content":"DENIED"},"readonly secondary write denied",False)
                    self.call("read_file",{"path":str(outside/"fixture.txt")},"outside root denied",False)
                    self.call("read_file",{"path":str(prefix/"state/credential.json")},"private credential denied",False)
                    self.call("move_file",{"source":str(second/"new.txt"),"destination":"moved.txt"},"cross-root mutation denied",False)
                    config=self.call("get_config",{},"persistent policy")["structuredContent"]["config"]
                    require(config["allowedDirectories"]==[str(primary),str(second),str(third)],"exact canonical selected directories")
                    require(config["fileRootPermissions"]==[{"path":str(primary),"writable":True},{"path":str(second),"writable":True},{"path":str(third),"writable":False}],"exact per-root writable flags")
                    require(config["localPolicyPersistence"]=="protected local launch configuration","persistent config")
                    self.call("set_config_value",{"key":"allowedDirectories","value":[]},"remote policy widening denied",False)
                    self.call("start_process",{"command":exact_command,"timeout_ms":1000},"separately approved exact harmless command",contains=("approved-local",))
                    self.call("start_process",{"command":"echo not-approved"},"unapproved command denied",False)
                    resume_ready.set()
                    # The real legacy client has a 25-second receive deadline.
                    # Keep the artificial installer hold alive with actual
                    # WebSocket Ping/Pong, rather than starving its heartbeat.
                    deadline=time.monotonic()+120
                    while not resume_release.wait(min(5,max(0,deadline-time.monotonic()))):
                        require(time.monotonic()<deadline,"held live scope proof timeout")
                        heartbeat=secrets.token_bytes(16)
                        self.frame(9,heartbeat)
                        self.receive(expected_pong=heartbeat)
                    require(time.monotonic()<=deadline,"held live scope proof timeout")
                    self.call("shutdown",{},"confirmed synthetic shutdown")
                    count("shutdown");self.frame(8,struct.pack("!H",4002))
                else:raise AssertionError("unexpected new connection")
                self.close_connection=True
            except Exception as e:
                count("errors");print("MOCK WSS rejected",type(e).__name__,str(e) if isinstance(e,AssertionError) else "",flush=True)
                try:self.frame(8,struct.pack("!H",1008))
                except OSError:pass
                self.close_connection=True
    server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key)
    server.socket=context.wrap_socket(server.socket,server_side=True)
    origin=f"https://127.0.0.1:{server.server_address[1]}"
    def replace_once(body,src,dst):
        assert body.count(src)==1,src
        return body.replace(src,dst,1)
    # Exact static substitutions in a test-only copy; the candidate source
    # remains unapproved on disk and no version/package env override exists.
    approved=candidate
    for src,dst in (("version=UNAPPROVED","version="+TAG),("archive_sha=UNAPPROVED","archive_sha="+outer),
                    ("agent_sha=UNAPPROVED","agent_sha="+inner),("cas=0","cas=1"),("native_scope=0","native_scope=2"),
                    ("relay=https://ai-commander.hcsi.cc","relay="+origin),
                    ("https://ai-commander.hcsi.cc) remote_https=1;;",origin+") remote_https=1;;"),
                    ("history='v0.1.0-preview.1 "+OLD_PUBLIC_INNER+"'","history='v0.1.0-preview.1 "+OLD_PUBLIC_INNER+"\n"+OLD_TAG+" "+old_inner+"'")):
        approved=replace_once(approved,src,dst)
    old_pin=candidate.replace("version=UNAPPROVED","version=v0.1.0-preview.1",1).replace("archive_sha=UNAPPROVED","archive_sha="+OLD_PUBLIC_OUTER,1).replace("agent_sha=UNAPPROVED","agent_sha="+OLD_PUBLIC_INNER,1).replace("cas=0","cas=1",1).replace("native_scope=0","native_scope=2",1)
    scripts.update(unapproved=candidate,oldpin=old_pin,approved=approved,badarchive=approved)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    fake=lab/"bin";fake.mkdir()
    def executable(name,body):
        p=fake/name;p.write_text(body);p.chmod(0o755)
    executable("curl", """#!/usr/bin/python3
import os,sys
args=sys.argv[1:]
if args and args[-1]=='https://ai-commander.hcsi.cc/install/linux.sh':
    args[-1]=os.environ['AIC_FIXTURE_ORIGIN']+'/bootstrap/'+os.environ['AIC_FIXTURE_MODE']
elif args and args[-1]=='https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.3/ai-commander-v0.1.0-preview.3-linux-x86_64-agent.tar.gz':
    args[-1]=os.environ['AIC_FIXTURE_ORIGIN']+('/bad-package' if os.environ['AIC_FIXTURE_MODE']=='badarchive' else '/package')
else:
    raise SystemExit(22)
args.extend(['--cacert',os.environ['AIC_TLS_CA']])
os.execv('/usr/bin/curl',['curl',*args])
""")
    executable("systemctl", """#!/bin/sh
[ "$*" = "show -p LoadState ai-commander.service" ] || exit 1
printf '%s\\n' LoadState=not-found
""")
    executable("sudo","#!/bin/sh\nprintf 'unexpected privileged fixture call\\n' > \"$HOME/UNEXPECTED_PRIVILEGE\"\nexit 1\n")
    executable("journalctl","#!/bin/sh\nexit 1\n")
    # Deterministic same-UID external receipt replacement during cmp, only in
    # the isolated race case. Bytes stay identical; inode changes.
    executable("cmp", """#!/usr/bin/python3
import os,pathlib,shutil,sys
args=sys.argv[1:]
if os.environ.get("AIC_RECEIPT_RACE")=="1" and len(args)==3 and args[0]=="-s" and pathlib.Path(args[1]).name=="launch.json" and pathlib.Path(args[2]).name=="launch.receipt":
    old=pathlib.Path(args[1]);new=old.with_name(".aic-race-receipt")
    shutil.copyfile(old,new);new.chmod(0o600);os.replace(new,old)
    (pathlib.Path(os.environ["HOME"])/"RACE_TRIGGERED").write_text("fixture only")
os.execv("/usr/bin/cmp",["cmp",*args])
""")
    def home(label):
        p=lab/("home-"+label);p.mkdir();owned(p);return p
    def env(h,mode):
        return {"HOME":str(h),"PATH":str(fake)+":/usr/bin:/bin","LANG":"C.UTF-8",
                "AIC_TLS_CA":str(ca_public),"AIC_FIXTURE_ORIGIN":origin,"AIC_FIXTURE_MODE":mode}
    def invoke(h,mode,answers=(),extra=None):
        master,slave=pty.openpty()
        def setup():
            os.setsid();fcntl.ioctl(slave,termios.TIOCSCTTY,0);drop()
        p=subprocess.Popen(["sh","-c","curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh"],
                           env={**env(h,mode),**(extra or {})},cwd=h,stdin=slave,stdout=slave,stderr=slave,preexec_fn=setup)
        os.close(slave);out=bytearray();cursor=0;end=time.monotonic()+180
        try:
            while time.monotonic()<end:
                if select.select([master],[],[],.1)[0]:
                    try:out.extend(os.read(master,8192))
                    except OSError:break
                if cursor<len(answers):
                    marker,value=answers[cursor]
                    # Distinct full prompts; repeated mode/extra paths are
                    # matched by occurrence count, not by terminal echo text.
                    if out.count(marker.encode())>=sum(m==marker for m,_ in answers[:cursor+1]):
                        os.write(master,(value+"\n").encode());cursor+=1
                if p.poll() is not None:
                    while select.select([master],[],[],0)[0]:
                        try:chunk=os.read(master,8192)
                        except OSError:break
                        if not chunk:break
                        out.extend(chunk)
                    break
            else:raise AssertionError("installer timed out: "+out.decode(errors="replace")[-3000:])
            rc=p.wait(timeout=10);transcript=out.decode(errors="replace")
            diagnostic=re.sub(r"(?i)(pairing code:\s*)[A-Z0-9-]+",r"\1[redacted]",transcript)
            diagnostic=re.sub(r"[A-Za-z0-9_-]{40,}","[redacted]",diagnostic)
            print("TTY FIXTURE",h.name,"exit",rc,diagnostic[-4500:],flush=True)
            return rc,transcript
        finally:
            if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
            os.close(master)
    def run(h,args,expect=None):
        r=subprocess.run([str(x) for x in args],env=env(h,"approved"),cwd=h,preexec_fn=drop,capture_output=True,text=True,timeout=60)
        assert r.returncode==0,(r.stdout,r.stderr)
        if expect:assert expect in r.stdout
        return r.stdout
    def snapshot(p):
        return {str(x.relative_to(p)):(sha(x),x.stat().st_mode,x.stat().st_ino,x.stat().st_mtime_ns)
                for x in p.rglob("*") if x.is_file() and not x.is_symlink()}
    try:
        h=home("unapproved");rc,out=invoke(h,"unapproved")
        check("exact unapproved candidate refuses before package or local mutation",rc!=0 and "Future multi-root release is not approved" in out and stats["package"]==0 and not (h/".local").exists())
        h=home("oldpin");rc,out=invoke(h,"oldpin")
        check("old real published tag and pins cannot enable future options",rc!=0 and "newer explicitly approved" in out and stats["package"]==0 and not (h/".local").exists())
        h=home("bad");rc,out=invoke(h,"badarchive",[("Primary authorized directory: ",str(primary))])
        check("actual TLS package corruption refused before local mutation",rc!=0 and "checksum mismatch" in out and stats["bad_package"]==1 and not (h/".local").exists())
        primary_choices=[("Primary authorized directory: ",str(primary)),("Type read-only or read-write: ","read-write")]
        for label,root_value,reason in (("relative","relative","absolute directory"),("filesystem","/","non-filesystem-root"),("duplicate",str(primary),"overlaps another"),("nested",str(nested),"overlaps another")):
            h=home(label);rc,out=invoke(h,"approved",primary_choices+[("Additional authorized directory (empty to finish): ",root_value)])
            check(label+" additional root refused before native install",rc!=0 and reason in out and not (h/".local").exists())
        h=home("private-overlap")
        rc,out=invoke(h,"approved",primary_choices+[("Additional authorized directory (empty to finish): ",str(h))])
        check("private prefix overlap refused before native installation",rc!=0 and "overlaps private installation/state" in out and not (h/".local").exists())
        choices=primary_choices+[("Additional authorized directory (empty to finish): ",str(second)),("Type read-only or read-write: ","read-write"),
                                  ("Additional authorized directory (empty to finish): ",str(third)),("Type read-only or read-write: ","read-only"),
                                  ("Additional authorized directory (empty to finish): ",""),("Exact allowed command (empty to finish): ",exact_command),
                                  ("Exact allowed command (empty to finish): ","")]
        h=home("cancel");rc,out=invoke(h,"approved",choices+[("Type install to confirm: ","cancel")])
        check("separate canonical scope and exact command consent can be cancelled; no installed state",rc!=0 and "Cancelled" in out and not (h/".local").exists() and stats["start"]==0)
        rc,out=invoke(root_home,"approved",choices+[("Type install to confirm: ","install"),("Type boot to confirm: ","cancel")])
        check("actual future v2 installer pairs over TLS then explicit boot decline retains private install",rc!=0 and "Boot setup cancelled" in out and "Pairing complete" in out and (prefix/"state/credential.json").exists())
        poll(lambda:stats["first_close"]==1)
        check("first WSS real native ready and closed; no admin operation or re-pair",stats["start"]==1 and stats["poll"]==1 and stats["ws"]==1 and not (root_home/"UNEXPECTED_PRIVILEGE").exists())
        installed=prefix/"agent";launch=prefix/"launch.json";cred=prefix/"state/credential.json"
        cfg=json.loads(launch.read_text());credential=cred.read_bytes()
        check("real locally persisted credential belongs to the paired synthetic device",json.loads(credential)["device_id"]==device_id)
        check("actual persisted version2 exact canonical argv and per-root modes",sha(installed)==inner and cfg["version"]==2 and cfg["root"]==str(primary) and cfg["allow_write"] is True and cfg["additional_roots"]==[{"path":str(second),"writable":True},{"path":str(third),"writable":False}] and cfg["commands"]==[exact_command] and not (root_home/"UNEXPECTED_SHELL_EXECUTION").exists())
        check("private launch/credential owner and mode",launch.stat().st_uid==ACCOUNT.pw_uid and cred.stat().st_uid==ACCOUNT.pw_uid and launch.stat().st_mode&0o077==0 and cred.stat().st_mode&0o077==0)
        unit=run(root_home,[installed,"service","--system","--prefix",prefix])
        action=shlex.split(next(line.split("=",1)[1] for line in unit.splitlines() if line.startswith("ExecStart=")))
        check("native generated resume-only unit still runs ordinary account",action==[str(installed),"remote","--resume-only","--prefix",str(prefix)] and "User="+str(ACCOUNT.pw_uid) in unit and "Group="+str(ACCOUNT.pw_gid) in unit and "Restart=no" in unit)
        # Hold the actual WSS resume connection after the fixture's scope
        # calls. The process remains live and owns native state lock while
        # the independently verified same-release installer runs.
        active=subprocess.Popen(action,env=env(root_home,"approved"),cwd=root_home,preexec_fn=drop,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        poll(lambda:resume_ready.is_set(),timeout=35)
        check("actual live resumed WSS child owns paired identity and exact runtime scope",active.poll() is None and stats["start"]==1 and stats["poll"]==1 and stats["ws"]==2 and stats["shutdown"]==0 and cred.read_bytes()==credential)
        lock_probe=subprocess.run([str(installed),"service","--prefix",str(prefix)],env=env(root_home,"approved"),cwd=root_home,preexec_fn=drop,capture_output=True,text=True,timeout=15)
        check("actual native strict v2 service check refuses held state lock",lock_probe.returncode!=0 and "another process" in (lock_probe.stdout+lock_probe.stderr))
        proc=pathlib.Path("/proc")/str(active.pid)
        proc_stamp=proc.joinpath("stat").read_text().rsplit(") ",1)[1].split()[19]
        def live_same():
            return (active.poll() is None and proc.joinpath("exe").resolve()==installed and
                    proc.joinpath("stat").read_text().rsplit(") ",1)[1].split()[19]==proc_stamp and
                    stats["start"]==1 and stats["poll"]==1 and stats["ws"]==2 and stats["shutdown"]==0)
        def image_receipt_credential():
            return {p.name:(sha(p),p.stat().st_ino,p.stat().st_uid,p.stat().st_gid,p.stat().st_mode,p.stat().st_mtime_ns) for p in (installed,launch,cred)}
        before=snapshot(prefix);exact_before=image_receipt_credential()
        rc,out=invoke(root_home,"approved")
        check("same approved live v2 executable no-op without native lock or health claim",
              rc==0 and "Approved executable already matches" in out and "Live authorization not revalidated" in out and "Primary authorized directory:" not in out and "Type upgrade to confirm:" not in out and live_same() and exact_before==image_receipt_credential() and before==snapshot(prefix))
        original_launch=launch.read_bytes();original_uid=launch.stat().st_uid;original_gid=launch.stat().st_gid
        def refused_receipt(label):
            before=image_receipt_credential()
            rc,out=invoke(root_home,"approved")
            check(label,rc!=0 and "private launch receipt could not be independently verified" in out and "another process" not in out and before==image_receipt_credential() and live_same())
        for label,malformed in (
            ("invalid UTF-8 private receipt refused",b'{"invalid":"\xff"}'),
            ("malformed private receipt schema refused",b'{"version":2}'),
            ("wrong pinned executable hash receipt refused",json.dumps({**cfg,"sha256":"0"*64},ensure_ascii=False,indent=2).encode()),
            ("C1 control in non-command path receipt refused",json.dumps({**cfg,"root":str(primary)+"\u0085suffix"},ensure_ascii=False,indent=2).encode()),
            ("ASCII DEL in non-command name receipt refused",json.dumps({**cfg,"name":"bad\u007fname"},ensure_ascii=False,indent=2).encode()),
            ("private receipt overlapping root refused",json.dumps({**cfg,"additional_roots":[{"path":str(primary),"writable":True}]},ensure_ascii=False,indent=2).encode()),
        ):
            launch.write_bytes(malformed)
            refused_receipt(label)
            launch.write_bytes(original_launch)
        launch.chmod(0o640);refused_receipt("group-readable private launch receipt refused");launch.chmod(0o600)
        os.chown(launch,0,original_gid);refused_receipt("wrong-owner launch receipt refused");os.chown(launch,original_uid,original_gid)
        saved=prefix/"launch.saved";launch.rename(saved);launch.symlink_to(primary/"fixture.txt")
        sentinel=(primary/"fixture.txt").read_bytes();binary_and_credential=(sha(installed),sha(cred),installed.stat().st_ino,cred.stat().st_ino)
        rc,out=invoke(root_home,"approved")
        check("symlink receipt denied with target, binary and credential unchanged",rc!=0 and "private launch receipt could not be independently verified" in out and launch.is_symlink() and (primary/"fixture.txt").read_bytes()==sentinel and binary_and_credential==(sha(installed),sha(cred),installed.stat().st_ino,cred.stat().st_ino) and live_same())
        launch.unlink();saved.rename(launch)
        journal=prefix/".upgrade.json";journal.write_text('{"unknown":"fixture"}');owned(journal,0o600)
        journal_bytes=journal.read_bytes();before=image_receipt_credential()
        rc,out=invoke(root_home,"approved",[("Type upgrade to confirm: ","upgrade")])
        check("unknown journal cannot yield active repeat success or alter current files",rc!=0 and "Upgrade failed or interrupted" in out and "Approved executable already matches" not in out and journal.read_bytes()==journal_bytes and before==image_receipt_credential() and live_same())
        journal.unlink()
        old_inode=launch.stat().st_ino;before_bytes=launch.read_bytes()
        rc,out=invoke(root_home,"approved",extra={"AIC_RECEIPT_RACE":"1"})
        check("same-byte receipt replacement during compare detected by final identity recheck",rc!=0 and "private launch receipt could not be independently verified" in out and (root_home/"RACE_TRIGGERED").exists() and launch.stat().st_ino!=old_inode and launch.read_bytes()==before_bytes and live_same() and cred.read_bytes()==credential)
        before=image_receipt_credential();rc,out=invoke(root_home,"approved")
        check("restored verified active receipt succeeds without further mutation",
              rc==0 and "Live authorization not revalidated" in out and before==image_receipt_credential() and live_same())
        resume_release.set()
        resumed,stderr=active.communicate(timeout=25)
        check("actual native resume action retained same identity without new pairing",active.returncode==0 and "Device ready" in resumed and "Pairing code:" not in resumed and cred.read_bytes()==credential and stats["start"]==1 and stats["poll"]==1 and stats["ws"]==2 and stats["errors"]==0 and stats["shutdown"]==1)
        check("actual file side effects follow exact selected permissions", (primary/"new.txt").read_text()=="PRIMARY WRITE" and (second/"new.txt").read_text()=="SECONDARY WRITE" and not (third/"denied.txt").exists() and not (primary/"moved.txt").exists())
        before=snapshot(prefix);rc,out=invoke(root_home,"approved")
        check("same stopped approved v2 release remains precise no-op",rc==0 and "Approved executable already matches" in out and "Live authorization not revalidated" in out and before==snapshot(prefix) and cred.read_bytes()==credential and stats["ws"]==2)
        legacy_home=home("legacy");legacy=legacy_home/".local/share/ai-commander"
        for d in (legacy_home/".local",legacy_home/".local/share"):d.mkdir();owned(d)
        run(legacy_home,[older,"install","--prefix",legacy,"--sha256",old_inner,"--relay",origin,"--root",primary,"--name","legacy-fixture","--allow-write"])
        old_cfg=json.loads((legacy/"launch.json").read_text())
        check("synthetic previous artifact genuinely installed v1 policy without extra roots",old_cfg["version"]==1 and "additional_roots" not in old_cfg)
        before=snapshot(legacy);rc,out=invoke(legacy_home,"approved",[("Type upgrade to confirm: ","cancel")])
        check("older existing install upgrade declined, no widening/mutation",rc!=0 and "Cancelled" in out and before==snapshot(legacy))
        rc,out=invoke(legacy_home,"approved",[("Type upgrade to confirm: ","upgrade")])
        check("actual native CAS upgrade of old v1 does not add future roots or re-pair",rc==0 and "Installed verified release" in out and json.loads((legacy/"launch.json").read_text())=={**old_cfg,"sha256":inner} and sha(legacy/"agent")==inner and not (legacy/"state/credential.json").exists())
        before=snapshot(legacy);rc,out=invoke(legacy_home,"approved")
        check("upgraded existing v1 repeat remains v1 and exact no-op",rc==0 and "Already up to date" in out and before==snapshot(legacy))
        check("original unapproved candidate byte hash unchanged and no live endpoints used",sha(CANDIDATE)==original_hash and stats["errors"]==0 and stats["start"]==1 and stats["poll"]==1 and stats["ws"]==2 and stats["wire"]==14 and stats["shutdown"]==1)
        print("PASS future Linux installer synthetic TLS/WSS proof; no published future package or real systemd/reboot",stats,flush=True)
    finally:
        resume_release.set()
        if active is not None and active.poll() is None:
            active.terminate()
            try:active.wait(timeout=10)
            except subprocess.TimeoutExpired:active.kill();active.wait()
        server.shutdown();server.server_close()
