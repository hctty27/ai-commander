"""Actual native final Linux wrapper proof helper for named TLS/OIDC fixture.
Caller supplies real signed owner pairing/status callbacks from tests/oidc_login.py.
Actual release-candidate agent, synthetic package pins and isolated service-manager
broker; real root only in an explicitly disposable loopback-only container.
No public route or real systemd / boot claim. No fake grant/readiness.
"""
import hashlib,io,json,os,pathlib,pty,re,select,signal,stat,subprocess,tarfile,tempfile,termios,fcntl,time,pwd,socket,sys,shutil
REPO=pathlib.Path(__file__).resolve().parents[1]
CANDIDATE=REPO/"scripts/install-remote-linux-update.candidate.sh"
OLD_SCRIPT=REPO/"scripts/install-remote-linux-v0.2.3.sh"
OLD_ARCHIVE_SHA="146993bc1db0719d11614b1540bac28a10e1fd8549a2eba190f033a972803f25"
OLD_AGENT_SHA="aa66bb1028cc3cf4ee67c550f52f998422213fb68b84132ae64d9b2320b4bda9"
OLD_ASSET="https://github.com/hctty27/ai-commander/releases/download/v0.2.3/ai-commander-v0.2.3-linux-x86_64-agent.tar.gz"
TAG="v0.3.0"  # synthetic fixture only, never a published package
ASSET=f"https://github.com/hctty27/ai-commander/releases/download/{TAG}/ai-commander-{TAG}-linux-x86_64-agent.tar.gz"
READY="Verified native OS-user runtime ready (foreground session)."
PROBE="Verified native OS-user readiness probe completed and stopped."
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

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def snap(prefix):
    return {x.name:(sha(x),x.stat().st_dev,x.stat().st_ino,x.stat().st_mode,x.stat().st_uid,x.stat().st_mtime_ns) for x in prefix.iterdir() if x.is_file() and not x.is_symlink()}
def execute(issuer,ca_cert,agent,approve_pair,online,revoke,selected_read,check,old_archive,package_path=None):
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
    cli_dir=account_home/".local/bin";cli=cli_dir/"ai-commander"
    assert not cli_dir.exists(),"disposable account CLI directory required"
    assert not prefix.exists() and not prefix.is_symlink(), "disposable fresh account required"
    assert issuer.startswith("https://localhost:") and pathlib.Path(ca_cert).is_file()
    agent=pathlib.Path(agent).resolve();assert agent.is_file()
    old_archive=pathlib.Path(old_archive).resolve(strict=True)
    assert old_archive.stat().st_size==6856123 and sha(old_archive)==OLD_ARCHIVE_SHA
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
                    ("native_activation=UNAPPROVED","native_activation=1"),("native_background=UNAPPROVED","native_background=1"),("native_linux_root=UNAPPROVED","native_linux_root=1"),("native_pair_repair=UNAPPROVED","native_pair_repair=1"),("native_os_user_upgrade=UNAPPROVED","native_os_user_upgrade=1"),("native_cli_update=UNAPPROVED","native_cli_update=1"),
                    ("relay=https://ai-commander.hcsi.cc","relay="+issuer)):
            assert candidate.count(a)==1,a;candidate=candidate.replace(a,b)
        old_original=OLD_SCRIPT.read_text()
        old_candidate=old_original.replace("relay=https://ai-commander.hcsi.cc","relay="+issuer)
        assert old_original.count("relay=https://ai-commander.hcsi.cc")==1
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
current_pid() {
    [ -f "$d/pid" ] || return 1
    p=$(cat "$d/pid")
    # Type=simple can report a transitioning but live process; the
    # actual wrapper checks executable and UID after authenticated ready.
    kill -0 "$p" 2>/dev/null || return 1
    awk '{sub(/^.*\) /,""); if($1=="Z" || $1=="X") exit 1}' "/proc/$p/stat" 2>/dev/null || return 1
    printf '%s\n' "$p"
}
case "$1:$2" in
 show:-p)
    case "$3" in
      LoadState) if [ -f "$d/ai-commander.service" ]; then echo LoadState=loaded; else echo LoadState=not-found; fi;;
      FragmentPath) echo "FragmentPath=$d/ai-commander.service";;
      DropInPaths) echo DropInPaths=;;
      MainPID) if current_pid >/dev/null; then echo "MainPID=$(current_pid)"; else echo MainPID=0; fi;;
      ActiveState) if current_pid >/dev/null; then echo ActiveState=active; else echo ActiveState=inactive; fi;;
      *) exit 1;;
    esac;;
 enable:ai-commander.service) test -f "$d/ai-commander.service";touch "$d/enabled";;
 start:ai-commander.service)
    setsid "$AIC_PREFIX/agent" remote --resume-os-user --prefix "$AIC_PREFIX" </dev/null >"$d/service.log" 2>&1 &
    echo "$!" >"$d/pid";;
 stop:ai-commander.service) if [ -f "$d/pid" ]; then kill -TERM "$(cat "$d/pid")" 2>/dev/null || :; fi;;
 disable:ai-commander.service) rm -f "$d/enabled";;
 is-enabled:--quiet) test -f "$d/enabled";;
 is-active:--quiet) current_pid >/dev/null;;
 kill:--signal=SIGTERM) [ "$3" = --kill-who=main ] && [ "$4" = ai-commander.service ]; p=$(current_pid); printf "%s\n" "$p" >>"$d/graceful-kill.log"; kill -TERM "$p";;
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
        def fixture(label,source=None,asset=None,archive=None,reuse=None):
            home=account_home
            if reuse is None:
                worklab=lab/label;worklab.mkdir(mode=0o700);cwd=worklab/"working";cwd.mkdir(mode=0o700)
                manager=worklab/"service-fixture";manager.mkdir(mode=0o700)
            else:
                _,cwd,manager,_,_=reuse
            # Only test-local adapters, restricted to this disposable lab.
            # Root's admin() calls direct sh/stat/cmp; redirect the exact
            # fixed unit destination, while ordinary's sudo mock remains isolated.
            local=source if source is not None else candidate
            edits=(("PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH","PATH="+str(fake)+":/usr/sbin:/usr/bin:/sbin:/bin; export PATH"),
                   ("d=/etc/systemd/system/ai-commander.service","d="+str(manager/"ai-commander.service")),
                   ("unit_dest=/etc/systemd/system/ai-commander.service","unit_dest="+str(manager/"ai-commander.service")),
                   ("d=/etc/systemd/system\n","d="+str(manager)+"\n"))
            # Both exact source versions share the fresh unit registration.
            # The new version additionally checks the existing destination.
            if "existing_dest=/etc/systemd/system/ai-commander.service" in local:
                local=local.replace("existing_dest=/etc/systemd/system/ai-commander.service","existing_dest="+str(manager/"ai-commander.service"))
            for old,new in edits:
                assert local.count(old)==1,old
                local=local.replace(old,new)
            if not is_root:
                old='= 0:0:644:1 ]'
                # Simulated manager owns the test-local file as actual
                # ordinary fixture UID/GID. Production check is unchanged.
                local=local.replace(old,f'= {uid}:{gid}:644:1 ]')
            script.write_text(local)
            env={**os.environ,"HOME":str(home),"PATH":str(fake)+":/usr/bin:/bin","LANG":"C.UTF-8",
                 "AIC_TLS_CA":str(ca_cert),"AIC_WRAPPER_SCRIPT":str(script),"AIC_WRAPPER_ASSET":ASSET,
                 "AIC_WRAPPER_PACKAGE":str(archive or package),"AIC_SYSTEMD":str(manager),"AIC_PREFIX":str(prefix)}
            if asset is not None:env["AIC_WRAPPER_ASSET"]=asset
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
                    if not sent and answer is not None and any(prompt in out for prompt in (b"Type install to confirm: ",b"Type upgrade to confirm: ",b"Type repair to confirm: ",b"[y/N] ")):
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
        rc,out=invoke(cancel,"n")
        check("candidate fresh install single-character cancellation leaves no state",rc!=0 and "Cancelled" in out and not prefix.exists() and not cli_dir.exists() and not codes)
        fix=fixture("approved",old_candidate,OLD_ASSET,old_archive)
        home,work,manager,prefix,env=fix
        sentinel=work/"wrapper-proof.txt";sentinel.write_text("ACTUAL NATIVE WRAPPER SENTINEL")
        device_id=None
        def wait_offline(id):
            deadline=time.monotonic()+25
            while online(id) and time.monotonic()<deadline:time.sleep(.1)
            assert not online(id)
            if (manager/"pid").is_file():
                pid=int((manager/"pid").read_text())
                while (pathlib.Path("/proc")/str(pid)/"exe").exists() and time.monotonic()<deadline:time.sleep(.1)
        def verified_pid():
            pid=int((manager/"pid").read_text())
            proc=pathlib.Path("/proc")/str(pid)
            assert proc.stat().st_uid==uid and (proc/"exe").resolve()==prefix/"agent"
            return pid
        try:
            rc,out=invoke(fix,"install")
            if rc!=0:print("OLD WRAPPER FAILURE",rc,re.sub(r"[A-Za-z0-9_-]{12,}","[redacted]",out)[-2000:],flush=True)
            assert rc==0 and PROBE in out and len(codes)==1
            pair=prefix/"os-user-pair.json";launch=prefix/"launch.json";installed=prefix/"agent"
            local=json.loads(launch.read_text());saved=json.loads(pair.read_text());device_id=saved["device_id"]
            assert local["version"]==version and local["os_user_grant"]["access_mode"]==mode
            assert sha(installed)==OLD_AGENT_SHA and saved["access_grant"]["mode"]==grant_mode
            assert online(device_id) and selected_read(device_id,str(sentinel))
            old_pid=verified_pid();before=snap(prefix);old_pair=pair.read_bytes();old_inode=pair.stat().st_ino
            bad_archive=lab/"corrupt.tar.gz";bad_archive.write_bytes(b"not approved")
            corrupt=fixture("approved",archive=bad_archive,reuse=fix)
            rc,out=invoke(corrupt)
            check("corrupt newer package refuses before service stop or state changes",rc!=0 and "checksum mismatch" in out and before==snap(prefix) and verified_pid()==old_pid and online(device_id) and not cli_dir.exists())
            fix=fixture("approved",reuse=fix)
            rc,out=invoke(fix,"n")
            check("upgrade cancellation retains exact old image/pair and running service",rc!=0 and "Cancelled" in out and before==snap(prefix) and verified_pid()==old_pid and online(device_id))
            rc,out=invoke(fix,"y")
            if rc!=0:
                print("UPGRADE WRAPPER FAILURE",rc,re.sub(r"[A-Za-z0-9_-]{12,}","[redacted]",out)[-2500:],flush=True)
                print("ISOLATED MANAGER",{"pid":(manager/"pid").read_text() if (manager/"pid").exists() else None,
                      "graceful_kills":(manager/"graceful-kill.log").read_text() if (manager/"graceful-kill.log").exists() else None,
                      "admin_commands":(manager/"sudo.log").read_text() if (manager/"sudo.log").exists() else None,
                      "service_ready": READY in (manager/"service.log").read_text() if (manager/"service.log").exists() else False},flush=True)
            check("actual user upgrade command gracefully stops and verifies same device",rc==0 and "upgraded and verified online" in out and len(codes)==1 and sha(installed)==inner and pair.read_bytes()==old_pair and pair.stat().st_ino==old_inode and online(device_id))
            check("confirmed upgrade creates exact current-account launcher and PATH fallback",cli.is_symlink() and cli.lstat().st_uid==uid and cli.readlink()==installed and "PATH does not resolve" in out)
            permission=prefix/"web-update-consent"
            check("single y upgrade keeps default-on web updates without a consent file",not permission.exists())
            locale_file=prefix/"installer-locale"
            check("confirmed upgrade persists exact private English locale",locale_file.read_bytes()==b"en\n" and locale_file.stat().st_uid==uid and stat.S_IMODE(locale_file.stat().st_mode)==0o600)
            cli_stamp=(cli.lstat().st_ino,cli.readlink())
            expected={**local,"sha256":inner}
            assert json.loads(launch.read_bytes())==expected and not (prefix/".upgrade.json").exists()
            assert selected_read(device_id,str(sentinel))
            pid=verified_pid();before=snap(prefix)
            rc,out=invoke(fix)
            check("same latest authenticated paired repeat retains image, receipt and process",rc==0 and "pairing retained" in out and snap(prefix)==before and verified_pid()==pid and len(codes)==1 and cli_stamp==(cli.lstat().st_ino,cli.readlink()))
            revoke(device_id);wait_offline(device_id)
            def verified_permission(state):
                result=subprocess.run([str(installed),"remote","--web-update-status","--prefix",str(prefix)],
                                      capture_output=True,env=env,cwd=work,timeout=15)
                return result.returncode==0 and result.stdout.strip()==f"Web updates: {state}.".encode()
            check("same pairing defaults to enabled on disk",verified_permission("enabled"))
            allow_result=subprocess.run([str(installed),"remote","--allow-web-updates","--prefix",str(prefix)],
                                        capture_output=True,env=env,cwd=work,timeout=15)
            check("explicit allow stores one private pairing decision",
                  allow_result.returncode==0 and re.fullmatch(rb"v1 [a-f0-9]{64}\n",permission.read_bytes()) is not None and permission.stat().st_uid==uid and stat.S_IMODE(permission.stat().st_mode)==0o600)
            before=snap(prefix)
            rc,out=invoke(fix,"n")
            check("revoked repair local cancellation preserves exact pairing and unit",rc!=0 and "revoked." in out and "Cancelled" in out and snap(prefix)==before and len(codes)==1 and not online(device_id))
            rc,out=invoke(fix,"y")
            if rc!=0:print("REPAIR WRAPPER FAILURE",rc,re.sub(r"[A-Za-z0-9_-]{12,}","[redacted]",out)[-2500:],flush=True)
            fresh=json.loads(pair.read_text())
            old_id=device_id;device_id=fresh["device_id"]
            check("confirmed repair makes new signed pairing under same account and starts exact service",rc==0 and "pairing repaired and verified online" in out and device_id!=old_id and online(device_id) and len(codes)==2 and fresh["local_receipt"]==expected["os_user_grant"] and json.loads(launch.read_bytes())==expected and fresh["access_grant"]["mode"]==grant_mode)
            assert selected_read(device_id,str(sentinel));verified_pid()
            check("root never invokes sudo, ordinary uses isolated admin broker",(not (manager/"sudo.log").exists())==is_root)
            check("existing exact unit graceful main-only stop used once",(manager/"graceful-kill.log").read_text().splitlines()==[str(old_pid)])
            revoke(device_id);wait_offline(device_id)
            check("old approval cannot follow a repaired pairing",sha(permission)==before[permission.name][0] and verified_permission("disabled"))
            assert CANDIDATE.read_text()==original and OLD_SCRIPT.read_text()==old_original
            assert prefix.is_dir() and not prefix.is_symlink() and prefix.stat().st_uid==uid
            assert all(x.name in {"agent","launch.json","os-user-pair.json","installer-locale","web-update-consent"} or (x.name.startswith(".revoked-pair-") and x.name.endswith(".json")) for x in prefix.iterdir())
            shutil.rmtree(prefix)
            assert cli.is_symlink() and cli.readlink()==prefix/"agent"
            cli.unlink();cli_dir.rmdir()
            check("only exact fixture installation/launcher removed after revocation",not prefix.exists() and not cli.exists())
            # Same new canonical one-click, fresh installation asks y/N once,
            # uses actual account, creates the launcher only after signed ready.
            localized_source=candidate.replace("#!/bin/sh\n","#!/bin/sh\nAIC_INSTALL_LOCALE=zh\n",1)
            invalid_source=candidate.replace("#!/bin/sh\n","#!/bin/sh\nAIC_INSTALL_LOCALE=invalid\n",1)
            invalid_fix=fixture("invalid-locale",invalid_source)
            rc,out=invoke(invalid_fix)
            check("unsupported installer locale fails before any installation",rc!=0 and "Unsupported installer language" in out and not prefix.exists())
            fresh_fix=fixture("fresh-approved",localized_source)
            home,work,manager,prefix,env=fresh_fix
            marker=work/"fresh-proof.txt";marker.write_text("ACTUAL NATIVE WRAPPER SENTINEL")
            rc,out=invoke(fresh_fix,"y")
            if rc!=0:print("FRESH WRAPPER FAILURE",rc,re.sub(r"[A-Za-z0-9_-]{12,}","[redacted]",out)[-2500:],flush=True)
            local=json.loads((prefix/"launch.json").read_text())
            saved=json.loads((prefix/"os-user-pair.json").read_text());device_id=saved["device_id"]
            # Diagnose every originally required condition separately; do
            # not short-circuit root signed selected-client/readiness checks.
            check("fresh install defaults to enabled without a consent file", not (prefix/"web-update-consent").exists())
            fresh_checks={
                "rc_zero":rc==0,"authenticated_probe":PROBE in out,"three_distinct_codes":len(codes)==3,
                "installed_same_uid":local["os_user_grant"]["consent_subject"]==f"uid:{uid}",
                "installed_exact_image":local["sha256"]==inner,
                "owned_exact_launcher":cli.is_symlink() and cli.lstat().st_uid==uid and cli.readlink()==prefix/"agent",
                "zh_prompt":"安装 AI Commander" in out,"zh_success":"已配对、后台运行" in out,
                "private_zh_preference":(prefix/"installer-locale").is_file() and (prefix/"installer-locale").read_bytes()==b"zh\n",
                "signed_owner_online":bool(online(device_id)),
                "signed_selected_read":bool(selected_read(device_id,str(marker))),
            }
            check("fresh fixture diagnostic "+mode+" "+json.dumps(fresh_checks,sort_keys=True),True)
            check("actual one-click fresh confirmation, signed pairing/ready and current-account launcher",all(fresh_checks.values()))
            verified_pid();revoke(device_id);wait_offline(device_id)
            shutil.rmtree(prefix);cli.unlink();cli_dir.rmdir()
            check("fresh fixture exact installation/launcher cleaned",not prefix.exists() and not cli.exists())
        finally:
            if device_id is not None and online(device_id):
                try:revoke(device_id)
                except Exception:pass
            if (manager/"pid").is_file():
                pid=int((manager/"pid").read_text());proc=pathlib.Path("/proc")/str(pid)
                if proc.exists() and proc.stat().st_uid==uid and (proc/"exe").resolve()==prefix/"agent":
                    os.kill(pid,signal.SIGTERM)
        print("PASS real native CLI update wrapper "+mode+" with isolated manager; no real systemd or boot proof",flush=True)
        return device_id

# Root worker IPC only inside the disposable container. The owner/OAuth test
# remains ordinary. No raw pairing tokens are exposed to its stdout.
def root_worker(issuer,ca,agent,old_archive,package=None):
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
        lambda device_id:exchange("revoke",device_id=device_id),
        lambda device_id,path:exchange("read",device_id=device_id,path=path),
        lambda label,passed:exchange("check",label=label,passed=bool(passed)),
        old_archive,package)
    exchange("done",device_id=result)

def run_root(issuer,ca,agent,approve_pair,online,revoke,selected_read,check,old_archive,package_path=None):
    safe_marker()
    assert os.geteuid()!=0
    argv=["sudo","-n","--",sys.executable,str(pathlib.Path(__file__).resolve()),"--root-worker",issuer,str(ca),str(agent),str(old_archive)]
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
            if line.startswith(b"PASS real native CLI update wrapper "):continue
            body=json.loads(line);event=body["event"];response=True
            if event=="pair":
                assert body["mode"]=="full_linux_root_v1"
                approve_pair(body["code"],body["mode"])
            elif event=="online":
                response=bool(online(body["device_id"]))
            elif event=="revoke":revoke(body["device_id"])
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
    assert len(sys.argv) in (6,7) and sys.argv[1]=="--root-worker"
    root_worker(*sys.argv[2:])
