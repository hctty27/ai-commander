"""Actual native final Linux wrapper proof helper for named TLS/OIDC fixture.
Caller supplies real signed owner pairing/status callbacks from tests/oidc_login.py.
Actual release-candidate agent, synthetic package pins and isolated service-manager
broker; real root only in an explicitly disposable loopback-only container.
No public route or real systemd / boot claim. No fake grant/readiness.
"""
import hashlib,io,json,os,pathlib,pty,re,select,signal,stat,subprocess,tarfile,tempfile,termios,fcntl,time,pwd,socket,sys,shutil
REPO=pathlib.Path(__file__).resolve().parents[1]
CANDIDATE=REPO/"scripts/install-remote-linux-root-profile.candidate.sh"
TAG="v0.2.2"  # synthetic fixture only, never a published package
ASSET=f"https://github.com/hctty27/ai-commander/releases/download/{TAG}/ai-commander-{TAG}-linux-x86_64-agent.tar.gz"
READY="Verified native OS-user runtime ready (foreground session)."
PROBE="Verified native OS-user readiness probe completed and stopped."
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def snap(prefix):
    return {x.name:(sha(x),x.stat().st_dev,x.stat().st_ino,x.stat().st_mode,x.stat().st_uid,x.stat().st_mtime_ns) for x in prefix.iterdir() if x.is_file() and not x.is_symlink()}
def execute(issuer,ca_cert,agent,approve_pair,online,disconnect,selected_read,check,package_path=None):
    from linux_root_native_runtime import safe_marker
    nonce=safe_marker()
    assert {name for _,name in socket.if_nameindex()}=={"lo"}
    uid,gid=os.geteuid(),os.getegid()
    assert uid==os.getuid() and gid==os.getgid()
    assert (uid==0)==(gid==0)
    is_root=uid==0
    mode="linux-root" if is_root else "os-user"
    version=4 if is_root else 3
    grant_mode="full_linux_root_v1" if is_root else "full_current_account_v1"
    account_home=pathlib.Path(pwd.getpwuid(uid).pw_dir).resolve(strict=True)
    assert account_home.stat().st_uid==uid and account_home!=pathlib.Path("/")
    prefix=account_home/".local/share/ai-commander"
    assert not prefix.exists() and not prefix.is_symlink(), "disposable fresh account required"
    assert issuer.startswith("https://localhost:") and pathlib.Path(ca_cert).is_file()
    agent=pathlib.Path(agent).resolve();assert agent.is_file()
    with tempfile.TemporaryDirectory(prefix="aic-native-wrapper-") as td:
        lab=pathlib.Path(td);lab.chmod(0o700);fake=lab/"bin";fake.mkdir()
        inner=sha(agent)
        members={n:(agent.read_bytes() if n=="agent" else b"synthetic actual executable fixture, not a release\n") for n in ("BUILD-INFO.txt","LICENSE","PREVIEW-NOTES.md","agent","device-install.md","install-linux.sh")}
        members["SHA256SUMS"]="".join(hashlib.sha256(b).hexdigest()+"  "+n+"\n" for n,b in members.items()).encode()
        package=lab/"actual-native-fixture.tar.gz"
        with tarfile.open(package,"w:gz") as t:
            for n,b in members.items():
                m=tarfile.TarInfo(n);m.size=len(b);m.mode=0o755 if n=="agent" else 0o644;t.addfile(m,io.BytesIO(b))
        if package_path is not None:
            actual=pathlib.Path(package_path).resolve(strict=True)
            assert actual.is_file()
            with tarfile.open(actual,"r:gz") as t:
                members=t.getmembers()
                assert sorted(m.name for m in members)==sorted(("BUILD-INFO.txt","LICENSE","PREVIEW-NOTES.md","agent","device-install.md","install-linux.sh","SHA256SUMS"))
                assert all(m.isfile() for m in members)
                assert hashlib.sha256(t.extractfile("agent").read()).hexdigest()==inner
            # Reuse the exact staged archive bytes; never rebuild for publication.
            package=actual
        pins=sha(package);original=CANDIDATE.read_text();candidate=original
        for a,b in (("version=UNAPPROVED","version="+TAG),("archive_sha=UNAPPROVED","archive_sha="+pins),
                    ("agent_sha=UNAPPROVED","agent_sha="+inner),("native_scope=UNAPPROVED","native_scope=4"),
                    ("native_activation=UNAPPROVED","native_activation=1"),("native_background=UNAPPROVED","native_background=1"),("native_linux_root=UNAPPROVED","native_linux_root=1"),
                    ("relay=https://ai-commander.hcsi.cc","relay="+issuer)):
            assert candidate.count(a)==1,a;candidate=candidate.replace(a,b)
        script=lab/"bootstrap.sh"
        def exe(name,body):
            path=fake/name;path.write_text(body);path.chmod(0o700)
        exe("curl",r"""#!/usr/bin/python3
import os,pathlib,shutil,sys
args=sys.argv[1:]
if args[-1]=='https://ai-commander.hcsi.cc/install/linux.sh':
    sys.stdout.buffer.write(pathlib.Path(os.environ["AIC_WRAPPER_SCRIPT"]).read_bytes())
elif args[-1]==os.environ["AIC_WRAPPER_ASSET"]:
    shutil.copyfile(os.environ["AIC_WRAPPER_PACKAGE"],args[args.index("-o")+1])
else:sys.exit(88)
""")
        exe("systemctl",r"""#!/bin/sh
set -eu
d=$AIC_SYSTEMD
if [ "$1" = daemon-reload ]; then exit 0; fi
case "$1:$2" in
 show:-p)
    case "$3" in
      LoadState) if [ -f "$d/ai-commander.service" ]; then echo LoadState=loaded; else echo LoadState=not-found; fi;;
      FragmentPath) echo "FragmentPath=$d/ai-commander.service";;
      DropInPaths) echo DropInPaths=;;
      MainPID) echo "MainPID=$(cat "$d/pid")";;
      *) exit 1;;
    esac;;
 enable:ai-commander.service) test -f "$d/ai-commander.service";touch "$d/enabled";;
 start:ai-commander.service)
    setsid "$AIC_PREFIX/agent" remote --resume-os-user --prefix "$AIC_PREFIX" </dev/null >"$d/service.log" 2>&1 &
    echo "$!" >"$d/pid";;
 stop:ai-commander.service) if [ -f "$d/pid" ]; then kill -TERM "$(cat "$d/pid")" 2>/dev/null || :; fi;;
 disable:ai-commander.service) rm -f "$d/enabled";;
 is-enabled:--quiet) test -f "$d/enabled";;
 is-active:--quiet) kill -0 "$(cat "$d/pid")" 2>/dev/null;;
 *) exit 1;;
esac
""")
        exe("sudo",r"""#!/bin/sh
set -eu
d=$AIC_SYSTEMD
printf '%s\n' "$1" >>"$d/sudo.log"
case "$1" in
 sh)
    [ "$2" = -c ]; code=$3; shift 3
    # Execute the wrapper's exact fixed helper unprivileged, with only the
    # test-local target path and ownership adapted; never invoke real sudo.
    # This is the same isolated ordinary-user administrative broker as the
    # prior fixture. Match the new real-root EUID assertion exactly; simulate
    # only that administrative identity using this ordinary fixture UID.
    [ "$(printf '%s\n' "$code" | grep -Fc '[ "$(id -u)" = 0 ]')" = 1 ]
    code=$(printf '%s' "$code" | sed 's@\[ "$(id -u)" = 0 \]@[ "$(id -u)" = "$u" ]@')
    [ "$(printf '%s\n' "$code" | grep -Fc '[ "$(id -u)" = "$u" ]')" = 1 ]
    code=$(printf '%s' "$code" | sed 's@d=/etc/systemd/system@d=$AIC_SYSTEMD@;s@chown root:root "$temp"@:@' | sed "s@= 0:0:644@= $(id -u):$(id -g):644@")
    SUDO_UID=$(id -u) SUDO_GID=$(id -g) sh -c "$code" "$@";;
 cmp) cmp -s "$3" "$d/ai-commander.service";;
 stat) stat -c "$3" -- "$d/ai-commander.service";;
 systemctl) shift; exec systemctl "$@";;
 journalctl) cat "$d/service.log";;
 *) exit 1;;
esac
""")
        exe("journalctl",'#!/bin/sh\ncat "$AIC_SYSTEMD/service.log"\n')
        def fixture(label):
            home=account_home
            worklab=lab/label;worklab.mkdir(mode=0o700);cwd=worklab/"working";cwd.mkdir(mode=0o700)
            manager=worklab/"service-fixture";manager.mkdir(mode=0o700)
            # Only test-local adapters, restricted to this disposable lab.
            # Root's admin() calls direct sh/stat/cmp; redirect the exact
            # fixed unit destination, while ordinary's sudo mock remains isolated.
            local=candidate
            edits=(("PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH","PATH="+str(fake)+":/usr/sbin:/usr/bin:/sbin:/bin; export PATH"),
                   ("d=/etc/systemd/system/ai-commander.service","d="+str(manager/"ai-commander.service")),
                   ("unit_dest=/etc/systemd/system/ai-commander.service","unit_dest="+str(manager/"ai-commander.service")),
                   ("d=/etc/systemd/system\n","d="+str(manager)+"\n"))
            for old,new in edits:
                assert local.count(old)==1,old
                local=local.replace(old,new)
            script.write_text(local)
            env={**os.environ,"HOME":str(home),"PATH":str(fake)+":/usr/bin:/bin","LANG":"C.UTF-8",
                 "AIC_TLS_CA":str(ca_cert),"AIC_WRAPPER_SCRIPT":str(script),"AIC_WRAPPER_ASSET":ASSET,
                 "AIC_WRAPPER_PACKAGE":str(package),"AIC_SYSTEMD":str(manager),"AIC_PREFIX":str(prefix)}
            return home,cwd,manager,prefix,env
        codes=[]
        def invoke(fix,answer=None,cwd=None):
            home,work,manager,prefix,env=fix;master,slave=pty.openpty()
            def setup():
                os.setsid();fcntl.ioctl(slave,termios.TIOCSCTTY,0)
            proc=subprocess.Popen(["sh","-c","curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh"],env=env,cwd=cwd or work,stdin=slave,stdout=slave,stderr=slave,preexec_fn=setup)
            os.close(slave);out=bytearray();sent=False;paired=False;deadline=time.monotonic()+120
            try:
                while time.monotonic()<deadline:
                    if select.select([master],[],[],.1)[0]:
                        try:out.extend(os.read(master,8192))
                        except OSError:break
                    if not sent and answer is not None and b"Type install to confirm: " in out:
                        os.write(master,(answer+"\n").encode());sent=True
                    if not paired:
                        match=re.search(rb"^Pairing code: ([A-F0-9]{12})\r?$",out,re.MULTILINE)
                        if match:
                            code=match.group(1).decode();assert code not in codes
                            approve_pair(code,grant_mode);codes.append(code);paired=True
                    assert len(out)<=65536,"bounded wrapper transcript"
                    if proc.poll() is not None:
                        while select.select([master],[],[],0)[0]:
                            try:chunk=os.read(master,8192)
                            except OSError:break
                            if not chunk:break
                            out.extend(chunk)
                        break
                rc=proc.wait(timeout=10)
                return rc,out.decode(errors="replace")
            finally:
                if proc.poll() is None:os.killpg(proc.pid,signal.SIGTERM);proc.wait(timeout=10)
                os.close(master)
        cancel=fixture("cancel")
        rc,out=invoke(cancel,"cancel")
        check("actual package/single-prompt cancellation before local state",rc!=0 and "Cancelled" in out and not cancel[3].exists() and not codes and not (cancel[2]/"sudo.log").exists())
        check("same consent and explicit machine privilege disclosure only for actual root",( "ROOT account (UID 0)" in out)==is_root)
        fix=fixture("approved");home,work,manager,prefix,env=fix
        sentinel=work/"wrapper-proof.txt";sentinel.write_text("ACTUAL NATIVE WRAPPER SENTINEL")
        device_id=None
        try:
            rc,out=invoke(fix,"install")
            check("actual wrapper only one filesystem/terminal and boot confirmation",out.count("Type install to confirm: ")==1 and "Primary authorized directory:" not in out and "Exact allowed command" not in out and "Type boot to confirm:" not in out)
            # Never log unfiltered pairing output. The actual native success
            # marker is required, not a fabricated service-manager message.
            if rc!=0:
                # Useful bounded diagnostic without pairing code, token, or long secret.
                print("WRAPPER FAILURE",rc,re.sub(r"[A-Za-z0-9_-]{12,}","[redacted]",out)[-2500:],flush=True)
            check("actual native probe then isolated manager resume succeeded",rc==0 and PROBE in out and "enabled for systemd boot startup" in out and len(codes)==1)
            pair=prefix/"os-user-pair.json";launch=prefix/"launch.json";binary=prefix/"agent"
            local=json.loads(launch.read_text());saved=json.loads(pair.read_text());device_id=saved["device_id"]
            assert saved["device_token"] not in out
            check("actual wrapper retains exact local receipt, selected grant, private identity and executable",local["version"]==version and local["os_user_grant"]["access_mode"]==mode and local["os_user_grant"]["consent_subject"]=="uid:"+str(uid) and saved["access_grant"]["mode"]==grant_mode and local["os_user_grant"]==saved["local_receipt"] and local["os_user_grant"]["cwd"]==str(work) and local["commands"]==[] and sha(binary)==inner and pair.stat().st_uid==os.geteuid() and stat.S_IMODE(pair.stat().st_mode)==0o600)
            pid=int((manager/"pid").read_text());proc=pathlib.Path("/proc")/str(pid)
            unit=(manager/"ai-commander.service").read_text()
            check("isolated manager actual native resume PID installing owner + exact unit",proc.stat().st_uid==os.geteuid() and (proc/"exe").resolve()==binary and f"User={os.geteuid()}\nGroup={os.getegid()}\n" in unit and "remote --resume-os-user" in unit and "Restart=no" in unit and READY in (manager/"service.log").read_text() and online(device_id))
            check("actual wrapper native selected client reads synthetic sentinel",selected_read(device_id,str(sentinel)))
            check("root installer never calls sudo, ordinary registration uses broker", (not (manager/"sudo.log").exists())==is_root)
            before=snap(prefix)
            rc2,out2=invoke(fix,cwd=home)
            check("actual active repeat same pinned release retains paired identity without re-pair or service mutation",rc2==0 and "Approved executable already matches" in out2 and before==snap(prefix) and len(codes)==1 and int((manager/"pid").read_text())==pid and (proc/"exe").resolve()==binary and online(device_id))
            disconnect(device_id)
            deadline=time.monotonic()+15
            while online(device_id) and time.monotonic()<deadline:time.sleep(.05)
            check("actual signed owner disconnect leaves exact local configuration and dormant offline device",not online(device_id) and before==snap(prefix))
            check("future-only source unchanged",CANDIDATE.read_text()==original)
        finally:
            if device_id is not None:
                try:disconnect(device_id)
                except Exception:pass
            if (manager/"pid").is_file():
                pid=int((manager/"pid").read_text());proc=pathlib.Path("/proc")/str(pid)
                if proc.exists() and proc.stat().st_uid==os.geteuid() and (proc/"exe").resolve()==prefix/"agent":
                    os.kill(pid,signal.SIGTERM)
        assert not online(device_id) and snap(prefix)==before
        assert prefix.is_dir() and not prefix.is_symlink() and prefix.stat().st_uid==uid
        assert set(x.name for x in prefix.iterdir())=={"agent","launch.json","os-user-pair.json"}
        shutil.rmtree(prefix)
        check("only fresh fixture installation removed after offline proof",not prefix.exists())
        print("PASS real native root-profile wrapper "+mode+" with isolated manager; no real systemd or boot proof",flush=True)
        return device_id


# Root worker IPC only inside the disposable container. The owner/OAuth test
# remains ordinary. No raw pairing tokens are exposed to its stdout.
def root_worker(issuer,ca,agent,package=None):
    assert os.geteuid()==os.getuid()==os.getegid()==os.getgid()==0
    def exchange(event,**fields):
        print(json.dumps(dict(event=event,**fields)),flush=True)
        raw=sys.stdin.buffer.readline(8192)
        assert raw and len(raw)<8192
        answer=json.loads(raw)
        assert set(answer)=={"response"}
        return answer["response"]
    result=execute(issuer,ca,agent,
        lambda code,mode:exchange("pair",code=code,mode=mode),
        lambda device_id:exchange("online",device_id=device_id),
        lambda device_id:exchange("disconnect",device_id=device_id),
        lambda device_id,path:exchange("read",device_id=device_id,path=path),
        lambda label,passed:exchange("check",label=label,passed=bool(passed)),
        package)
    exchange("done",device_id=result)

def run_root(issuer,ca,agent,approve_pair,online,disconnect,selected_read,check,package_path=None):
    from linux_root_native_runtime import safe_marker
    safe_marker()
    assert os.geteuid()!=0
    argv=["sudo","-n","--",sys.executable,str(pathlib.Path(__file__).resolve()),"--root-worker",issuer,str(ca),str(agent)]
    if package_path is not None:argv.append(str(package_path))
    p=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
    device=None
    try:
        deadline=time.monotonic()+300
        while time.monotonic()<deadline:
            line=b""
            while b"\n" not in line:
                remain=deadline-time.monotonic()
                assert remain>0,"root wrapper worker deadline"
                ready,_,_=select.select([p.stdout],[],[],remain)
                assert ready,"root wrapper worker deadline"
                byte=os.read(p.stdout.fileno(),1)
                assert byte and len(line)<8192,"root wrapper worker terminated"
                line+=byte
            if line.startswith(b"PASS real native root-profile wrapper "):continue
            body=json.loads(line);event=body["event"];response=True
            if event=="pair":
                assert body["mode"]=="full_linux_root_v1"
                approve_pair(body["code"],body["mode"])
            elif event=="online":
                response=bool(online(body["device_id"]))
            elif event=="disconnect":disconnect(body["device_id"])
            elif event=="read":response=bool(selected_read(body["device_id"],body["path"]))
            elif event=="check":
                check(body["label"],body["passed"])
            elif event=="done":device=body["device_id"]
            else:raise AssertionError("unexpected root wrapper worker event")
            p.stdin.write((json.dumps({"response":response})+"\n").encode());p.stdin.flush()
            if event=="done":break
        assert device is not None and p.wait(timeout=10)==0
        return device
    finally:
        try:p.stdin.close()
        except OSError:pass
        if p.poll() is None:
            try:p.wait(timeout=10)
            except subprocess.TimeoutExpired:p.terminate();p.wait(timeout=5)

if __name__=="__main__":
    assert len(sys.argv) in (5,6) and sys.argv[1]=="--root-worker"
    root_worker(*sys.argv[2:])
