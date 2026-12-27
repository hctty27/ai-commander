"""Actual native final Linux wrapper proof helper for named TLS/OIDC fixture.
Caller supplies real signed owner pairing/status callbacks from tests/oidc_login.py.
Actual release-candidate agent, synthetic package pins and *isolated service-manager
broker*; no actual root, public route or boot claim. No fake grant/readiness.
"""
import hashlib,io,json,os,pathlib,pty,re,select,signal,stat,subprocess,tarfile,tempfile,termios,fcntl,time
REPO=pathlib.Path(__file__).resolve().parents[1]
CANDIDATE=REPO/"scripts/install-remote-linux-os-user-native-final.candidate.sh"
TAG=os.environ.get("AIC_PACKAGE_EXPECT_VERSION","v0.2.0-preview.1")  # artifact-only or synthetic fixture
ASSET=f"https://github.com/hctty27/ai-commander/releases/download/{TAG}/ai-commander-{TAG}-linux-x86_64-agent.tar.gz"
READY="Verified native OS-user runtime ready (foreground session)."
PROBE="Verified native OS-user readiness probe completed and stopped."
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def snap(prefix):
    return {x.name:(sha(x),x.stat().st_dev,x.stat().st_ino,x.stat().st_mode,x.stat().st_uid,x.stat().st_mtime_ns) for x in prefix.iterdir() if x.is_file() and not x.is_symlink()}
def execute(issuer,ca_cert,agent,approve_pair,online,disconnect,selected_read,check):
    assert os.geteuid()!=0 and os.getegid()!=0
    assert issuer.startswith("https://localhost:") and pathlib.Path(ca_cert).is_file()
    agent=pathlib.Path(agent).resolve();assert agent.is_file()
    with tempfile.TemporaryDirectory(prefix="aic-native-wrapper-") as td:
        lab=pathlib.Path(td);lab.chmod(0o700);fake=lab/"bin";fake.mkdir()
        inner=sha(agent)
        if os.environ.get("AIC_PACKAGE_LINUX_ARCHIVE"):
            package=pathlib.Path(os.environ["AIC_PACKAGE_LINUX_ARCHIVE"]).resolve()
            assert package.name==f"ai-commander-{TAG}-linux-x86_64-agent.tar.gz"
            # Independently ensure the actual candidate package contains
            # the exact native image previously extracted and verified.
            with tarfile.open(package,"r:gz") as t:
                entries=t.getmembers()
                assert len(entries)==7 and all(x.isfile() for x in entries)
                assert {x.name for x in entries}=={"agent","install-linux.sh","device-install.md","LICENSE","PREVIEW-NOTES.md","BUILD-INFO.txt","SHA256SUMS"}
                assert hashlib.sha256(t.extractfile("agent").read()).hexdigest()==inner
        else:
            members={n:(agent.read_bytes() if n=="agent" else b"synthetic actual executable fixture, not a release\n") for n in ("BUILD-INFO.txt","LICENSE","PREVIEW-NOTES.md","agent","device-install.md","install-linux.sh")}
            members["SHA256SUMS"]="".join(hashlib.sha256(b).hexdigest()+"  "+n+"\n" for n,b in members.items()).encode()
            package=lab/"actual-native-fixture.tar.gz"
            with tarfile.open(package,"w:gz") as t:
                for n,b in members.items():
                    m=tarfile.TarInfo(n);m.size=len(b);m.mode=0o755 if n=="agent" else 0o644;t.addfile(m,io.BytesIO(b))
        pins=sha(package);original=CANDIDATE.read_text();candidate=original
        for a,b in (("version=UNAPPROVED","version="+TAG),("archive_sha=UNAPPROVED","archive_sha="+pins),
                    ("agent_sha=UNAPPROVED","agent_sha="+inner),("native_scope=0","native_scope=3"),
                    ("native_activation=0","native_activation=1"),("native_background=0","native_background=1"),
                    ("relay=https://ai-commander.hcsi.cc","relay="+issuer)):
            assert candidate.count(a)==1,a;candidate=candidate.replace(a,b)
        script=lab/"bootstrap.sh";script.write_text(candidate)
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
      FragmentPath) echo FragmentPath=/etc/systemd/system/ai-commander.service;;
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
    code=$(printf '%s' "$code" | sed 's@d=/etc/systemd/system@d=$AIC_SYSTEMD@;s@chown root:root "$temp"@:@' | sed "s@= 0:0:644@= $(id -u):$(id -g):644@")
    SUDO_UID=$(id -u) SUDO_GID=$(id -g) sh -c "$code" "$@";;
 cmp) cmp -s "$3" "$d/ai-commander.service";;
 stat) stat -c "$3" -- "$d/ai-commander.service";;
 systemctl) shift; exec systemctl "$@";;
 journalctl) cat "$d/service.log";;
 *) exit 1;;
esac
""")
        exe("journalctl","#!/bin/sh\nexit 1\n")
        def fixture(label):
            home=lab/label;home.mkdir(mode=0o700);cwd=home/"ordinary-working";cwd.mkdir(mode=0o700)
            manager=home/"service-fixture";manager.mkdir(mode=0o700);prefix=home/".local/share/ai-commander"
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
                            approve_pair(code);codes.append(code);paired=True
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
            check("actual wrapper retains exact local receipt, selected grant, private identity and executable",local["version"]==3 and local["os_user_grant"]==saved["local_receipt"] and local["os_user_grant"]["cwd"]==str(work) and local["commands"]==[] and sha(binary)==inner and pair.stat().st_uid==os.geteuid() and stat.S_IMODE(pair.stat().st_mode)==0o600)
            pid=int((manager/"pid").read_text());proc=pathlib.Path("/proc")/str(pid)
            unit=(manager/"ai-commander.service").read_text()
            check("isolated manager actual native resume PID ordinary owner + exact unit",proc.stat().st_uid==os.geteuid() and (proc/"exe").resolve()==binary and f"User={os.geteuid()}\nGroup={os.getegid()}\n" in unit and "remote --resume-os-user" in unit and "Restart=no" in unit and READY in (manager/"service.log").read_text() and online(device_id))
            check("actual wrapper native selected client reads ordinary sentinel",selected_read(device_id,str(sentinel)))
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
        print("PASS real native final wrapper with isolated manager; no real systemd or boot proof",flush=True)
        return device_id
