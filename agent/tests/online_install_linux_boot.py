#!/usr/bin/env python3
"""Disposable Linux lifecycle test. No actual sudo/systemd operations or production relay.
The service-manager fixture runs the real preview.1 agent in a new session with
--resume-only after checking the exact reviewed unit. Real boot/reboot is separate.
Usage: sudo python3 -u tests/online_install_linux_boot.py
"""
import hashlib, json, os, pathlib, pty, pwd, re, select, shutil, signal, subprocess
import tarfile, tempfile, termios, fcntl, time, urllib.request

REPO=pathlib.Path(__file__).resolve().parents[1]
SOURCE=REPO/"scripts/install-remote-linux-preview1-current.sh"
TAG="v0.1.0-preview.1"
OUTER="76538f53e72d2ae8605c1aaf14ff34b7e9daed02bca2e90c88e636479397adc9"
INNER="aa7c1f9b8a454b6f2ce2855116dc0deb18bad4abd9e8eaa450aa33a9adb2d74a"
SERVER="6ae2a92b977a74100d2360b1ca0a64c02b49ae8e1d485f761f7c3fbf1bfde114"
ACCOUNT=pwd.getpwnam("nobody")
assert os.geteuid()==0 and ACCOUNT.pw_uid and ACCOUNT.pw_gid
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def check(label,ok):
    assert ok,label
    print("PASS",label,flush=True)
def download(kind,path,expected):
    url=f"https://github.com/hctty27/ai-commander/releases/download/{TAG}/ai-commander-{TAG}-linux-x86_64-{kind}.tar.gz"
    subprocess.run(["curl","-fLSs","--proto","=https","--proto-redir","=https","--max-time","180","-o",str(path),url],check=True)
    check("real published "+kind+" checksum",sha(path)==expected)
def drop():
    os.setgroups([]);os.setgid(ACCOUNT.pw_gid);os.setuid(ACCOUNT.pw_uid)
def owned(path,mode=0o700):
    os.chown(path,ACCOUNT.pw_uid,ACCOUNT.pw_gid);path.chmod(mode)
def poll(fn,timeout=45):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        result=fn()
        if result:return result
        time.sleep(.08)
    raise AssertionError("expected result did not appear")

with tempfile.TemporaryDirectory(prefix="aic-boot-") as td:
    lab=pathlib.Path(td);lab.chmod(0o755)
    package=lab/"agent.tar.gz";download("agent",package,OUTER)
    server_package=lab/"server.tar.gz";download("server",server_package,SERVER)
    server=lab/"server";fixture=lab/"relay";fixture.mkdir(mode=0o700)
    with tarfile.open(server_package,"r:gz") as ar:server.write_bytes(ar.extractfile("server").read())
    server.chmod(0o755)
    token="synthetic-boot-owner-"+("x"*48)
    log=fixture/"relay.log";f=log.open("wb")
    relay=subprocess.Popen([str(server),"127.0.0.1:0",str(fixture/"relay.sqlite")],stdout=f,stderr=subprocess.STDOUT,env={**os.environ,"AIC_TEST_OWNER_TOKEN":token});f.close()
    active_pids=[]
    try:
        port=poll(lambda:re.search(r"127\.0\.0\.1:(\d+)",log.read_text())).group(1)
        base="http://127.0.0.1:"+port
        http=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        def req(path,body=None):
            request=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),
                                           headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
            with http.open(request,timeout=15) as r:return json.loads(r.read())
        source=SOURCE.read_text()
        # A single fixture relay replacement isolates the pairing endpoint.
        # The exact user copy command, all consent checks and real package
        # verification/install/service generation remain unmodified.
        script=lab/"isolated.sh";script.write_text(source.replace("relay=https://ai-commander.hcsi.cc","relay="+base,1));script.chmod(0o644)
        fake=lab/"bin";fake.mkdir()
        def executable(name,body):
            p=fake/name;p.write_text(body);p.chmod(0o755)
        executable("curl", """#!/bin/sh
case "$*" in
 *https://ai-commander.hcsi.cc/install/linux.sh*)
    if [ "$AIC_CUT" = 1 ]; then head -n 80 "$AIC_SCRIPT"; exit 22; fi
    cat "$AIC_SCRIPT";;
 *https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.1/ai-commander-v0.1.0-preview.1-linux-x86_64-agent.tar.gz*)
    while [ "$#" -gt 0 ]; do if [ "$1" = -o ]; then shift; cp "$AIC_PACKAGE" "$1"; exit; fi; shift; done
    exit 1;;
 *) exit 22;;
esac
""")
        executable("systemctl", """#!/bin/sh
set -eu
d=$AIC_SYSTEMD
case "$1:$2" in
 show:-p)
    case "$3" in
      LoadState) if [ -f "$d/ai-commander.service" ]; then echo LoadState=loaded; else echo LoadState=not-found; fi;;
      FragmentPath) echo FragmentPath=/etc/systemd/system/ai-commander.service;;
      DropInPaths) if [ "$AIC_FAILURE" = override ]; then echo DropInPaths=/unexpected/override.conf; else echo DropInPaths=; fi;;
      MainPID) echo "MainPID=$(cat "$d/pid")";;
      *) exit 1;;
    esac;;
 enable:ai-commander.service) test -f "$d/ai-commander.service"; touch "$d/enabled"; [ "$AIC_FAILURE" != enable ];;
 start:ai-commander.service)
    [ "$AIC_FAILURE" != start ] || exit 1
    setsid "$AIC_PREFIX/agent" remote --resume-only --prefix "$AIC_PREFIX" </dev/null >"$d/service.log" 2>&1 &
    echo "$!" >"$d/pid";;
 stop:ai-commander.service) if [ -f "$d/pid" ]; then kill -TERM "$(cat "$d/pid")" 2>/dev/null || :; fi;;
 disable:ai-commander.service) rm -f "$d/enabled";;
 is-enabled:--quiet) test -f "$d/enabled";;
 is-active:--quiet) kill -0 "$(cat "$d/pid")" 2>/dev/null;;
 *) exit 1;;
esac
""".replace('case "$1:$2" in','if [ "$1" = daemon-reload ]; then exit 0; fi\ncase "$1:$2" in'))
        executable("sudo", """#!/bin/sh
set -eu
d=$AIC_SYSTEMD
printf '%s\\n' "$1" >>"$d/sudo.log"
case "$1" in
 sh)
    # Run the real fixed-unit comparison/publication body, adapting ONLY
    # the root-owned location/chown for an isolated unprivileged fixture.
    [ "$2" = -c ]; code=$3; shift 3
    code=$(printf '%s' "$code" | sed 's@d=/etc/systemd/system@d=$AIC_SYSTEMD@;s@chown root:root "$temp"@:@' | sed "s@= 0:0:644@= $(id -u):$(id -g):644@")
    SUDO_UID=$(id -u) SUDO_GID=$(id -g) sh -c "$code" "$@";;
 cmp) cmp -s "$3" "$d/ai-commander.service";;
 stat) stat -c "$3" -- "$d/ai-commander.service";;
 systemctl) shift; exec systemctl "$@";;
 journalctl) cat "$d/service.log";;
 *) exit 1;;
esac
""")
        # journalctl presence is a fresh setup preflight; sudo fixture supplies
        # exact real agent log bytes, never a fabricated readiness marker.
        executable("journalctl","#!/bin/sh\nexit 1\n")
        def invoke(case,answers,cut=False,collision=False,approve=True,failure=""):
            h=lab/(case+"-home");h.mkdir();owned(h)
            allowed=lab/(case+"-projects");allowed.mkdir();owned(allowed)
            manager=lab/(case+"-manager");manager.mkdir();owned(manager)
            if collision:
                unit=manager/"ai-commander.service";unit.write_text("unrelated\n");owned(unit,0o644)
            prefix=h/".local/share/ai-commander"
            env={"HOME":str(h),"PATH":str(fake)+":/usr/bin:/bin","LANG":"C.UTF-8",
                 "AIC_SCRIPT":str(script),"AIC_PACKAGE":str(package),"AIC_CUT":str(int(cut)),
                 "AIC_SYSTEMD":str(manager),"AIC_PREFIX":str(prefix),"AIC_FAILURE":failure}
            master,slave=pty.openpty()
            def setup():
                os.setsid();fcntl.ioctl(slave,termios.TIOCSCTTY,0);drop()
            cmd="curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh"
            p=subprocess.Popen(["sh","-c",cmd],env=env,stdin=slave,stdout=slave,stderr=slave,preexec_fn=setup)
            os.close(slave);out=bytearray();cursor=0;pair_id=None;pair_code=None;deadline=time.monotonic()+180
            try:
                while time.monotonic()<deadline:
                    if select.select([master],[],[],.15)[0]:
                        try:out.extend(os.read(master,8192))
                        except OSError:break
                    if cursor<len(answers):
                        marker,answer=answers[cursor]
                        # For repeated exact-command prompts, match occurrence
                        # after the last consumed position.
                        if marker.encode() in out:
                            count=out.count(marker.encode())
                            required=sum(m==marker for m,_ in answers[:cursor+1])
                            if count>=required:
                                os.write(master,(str(allowed) if answer=="@root" else answer).encode()+b"\n")
                                cursor+=1
                    if approve and pair_code is None:
                        hit=re.search(rb"Pairing code: ([A-Z0-9]+)",out)
                        if hit:
                            pair_code=hit.group(1).decode()
                            req("/device/approve",{"user_code":pair_code})
                    if p.poll() is not None:
                        while select.select([master],[],[],0)[0]:
                            try:chunk=os.read(master,8192)
                            except OSError:break
                            if not chunk:break
                            out.extend(chunk)
                        break
                else:raise AssertionError("installer timed out")
                rc=p.wait(timeout=10)
                if (manager/"pid").exists():active_pids.append(int((manager/"pid").read_text()))
                return rc,out.decode(errors="replace"),prefix,allowed,manager
            finally:
                if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
                os.close(master)
        prompts=[("Authorized directory: ","@root"),
                 ("Type read-only or read-write: ","read-write"),
                 ("Exact allowed command (empty to finish): ","printf 'approved-local'"),
                 ("Exact allowed command (empty to finish): ","")]
        rc,out,prefix,allowed,manager=invoke("partial",[],cut=True)
        check("partial piped script never executes install section",rc!=0 and not prefix.exists() and not (manager/"sudo.log").exists())
        rc,out,prefix,allowed,manager=invoke("unsafe",[("Authorized directory: ","/")])
        check("filesystem root still refused before installation",rc!=0 and "filesystem root" in out and not prefix.exists())
        rc,out,prefix,allowed,manager=invoke("collision",prompts,collision=True)
        check("existing service is neither adopted nor overwritten",rc!=0 and "already exists" in out and not prefix.exists() and (manager/"ai-commander.service").read_text()=="unrelated\n")
        rc,out,prefix,allowed,manager=invoke("cancel",prompts+[("Type install to confirm: ","cancel")])
        check("fresh explicit policy cancellation makes no device or service",rc!=0 and "Cancelled" in out and not prefix.exists() and not (manager/"sudo.log").exists())
        rc,out,prefix,allowed,manager=invoke("boot-cancel",prompts+[("Type install to confirm: ","install"),("Type boot to confirm: ","cancel")])
        check("real foreground pairing retained when boot consent declined",rc!=0 and "Boot setup cancelled" in out and (prefix/"state/credential.json").exists() and not (manager/"sudo.log").exists())
        for failure in ("enable","start"):
            rc,out,prefix,allowed,manager=invoke("rollback-"+failure,prompts+[("Type install to confirm: ","install"),("Type boot to confirm: ","boot")],failure=failure)
            check("real paired state retained after isolated "+failure+" failure, exact unit rolled back",rc!=0 and "Boot registration was rolled back" in out and (prefix/"state/credential.json").exists() and not (manager/"ai-commander.service").exists() and not (manager/"enabled").exists())
        rc,out,prefix,allowed,manager=invoke("unsafe-rollback",prompts+[("Type install to confirm: ","install"),("Type boot to confirm: ","boot")],failure="override")
        check("unexpected effective overrides prevent start and unsafe rollback",rc!=0 and "Could not safely finish rollback" in out and (prefix/"state/credential.json").exists() and (manager/"ai-commander.service").exists() and not (manager/"enabled").exists() and "systemctl\n" in (manager/"sudo.log").read_text())
        before=len(req("/devices"))
        rc,out,prefix,allowed,manager=invoke("boot",prompts+[("Type install to confirm: ","install"),("Type boot to confirm: ","boot")])
        check("exact current pipeline completed real pairing and simulated background registration",rc==0 and "enabled for systemd boot startup" in out)
        cfg=json.loads((prefix/"launch.json").read_text())
        check("selected existing directory/read-write/exact command are persisted",cfg["root"]==str(allowed) and cfg["allow_write"] and cfg["commands"]==["printf 'approved-local'"] and sha(prefix/"agent")==INNER)
        unit=(manager/"ai-commander.service").read_text()
        check("native unit exact normal UID/GID, resume only, no elevation or commands",f"User={ACCOUNT.pw_uid}\nGroup={ACCOUNT.pw_gid}\n" in unit and "remote --resume-only" in unit and "NoNewPrivileges=true" in unit and "Restart=no" in unit)
        cred=json.loads((prefix/"state/credential.json").read_text())
        devices=req("/devices")
        check("actual resumed agent uses same paired ID (one new device only)",len(devices)==before+1 and any(d["id"]==cred["device_id"] and d["status"]=="online" for d in devices) and "Pairing code:" not in (manager/"service.log").read_text())
        check("actual fixture service is detached and ready",os.getsid(int((manager/"pid").read_text()))==int((manager/"pid").read_text()) and "Device ready" in (manager/"service.log").read_text())
        print("PASS lifecycle with isolated service manager; no actual root service registration or OS reboot was performed",flush=True)
    finally:
        # Clean only an actual fixture-owned background process, even if the
        # installer was interrupted before returning its result.
        for manager in lab.glob("*-manager"):
            marker=manager/"pid"
            if not marker.exists():continue
            try:
                pid=int(marker.read_text())
                proc=pathlib.Path("/proc")/str(pid)
                expected=lab/(manager.name.removesuffix("-manager")+"-home")/".local/share/ai-commander/agent"
                if proc.stat().st_uid==ACCOUNT.pw_uid and (proc/"exe").resolve()==expected:
                    os.kill(pid,signal.SIGTERM)
            except (OSError,ValueError):pass
        relay.terminate()
        try:relay.wait(timeout=10)
        except subprocess.TimeoutExpired:relay.kill();relay.wait()
