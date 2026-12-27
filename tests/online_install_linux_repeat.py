#!/usr/bin/env python3
"""Disposable Linux only. Real preview.1 bytes; future tag/package is synthetic.
Usage: sudo python3 tests/online_install_linux_repeat.py target/debug/agent
"""
import hashlib, io, json, os, pathlib, pty, pwd, re, select, signal, subprocess
import sys, tarfile, tempfile, termios, fcntl, time, urllib.request

REPO = pathlib.Path(__file__).resolve().parents[1]
SOURCE = REPO / "scripts/install-remote-linux-preview1-current.sh"
PREVIEW = "v0.1.0-preview.1"
FUTURE = "v0.1.0-preview.2"  # fixture only: not a published tag
OUTER = "76538f53e72d2ae8605c1aaf14ff34b7e9daed02bca2e90c88e636479397adc9"
INNER = "aa7c1f9b8a454b6f2ce2855116dc0deb18bad4abd9e8eaa450aa33a9adb2d74a"
SERVER = "6ae2a92b977a74100d2360b1ca0a64c02b49ae8e1d485f761f7c3fbf1bfde114"
ACCOUNT = pwd.getpwnam("nobody")
assert os.geteuid() == 0 and ACCOUNT.pw_uid != 0 and ACCOUNT.pw_gid != 0
candidate = pathlib.Path(sys.argv[1]).resolve()
assert candidate.is_file()
def sha(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            h.update(chunk)
    return h.hexdigest()
def check(label, condition):
    assert condition,label
    print("PASS",label,flush=True)
def download(tag,kind,path,expected):
    url=f"https://github.com/hctty27/ai-commander/releases/download/{tag}/ai-commander-{tag}-linux-x86_64-{kind}.tar.gz"
    subprocess.run(["curl","-fLSs","--proto","=https","--proto-redir","=https","--max-time","180","-o",str(path),url],check=True)
    check("exact public "+kind+" package checksum",sha(path)==expected)
def drop():
    os.setgroups([]); os.setgid(ACCOUNT.pw_gid); os.setuid(ACCOUNT.pw_uid)
def owned(path,mode=0o600):
    os.chown(path,ACCOUNT.pw_uid,ACCOUNT.pw_gid); path.chmod(mode)
def poll(fn,timeout=45):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        value=fn()
        if value:return value
        time.sleep(.08)
    raise AssertionError("expected condition did not appear")

with tempfile.TemporaryDirectory(prefix="aic-repeat-") as td:
    lab=pathlib.Path(td); lab.chmod(0o755)
    preview=lab/"preview.tar.gz"; download(PREVIEW,"agent",preview,OUTER)
    old_bin=lab/"old-agent"
    with tarfile.open(preview,"r:gz") as ar:
        old_bin.write_bytes(ar.extractfile("agent").read())
    old_bin.chmod(0o755)
    check("exact public inner executable pin",sha(old_bin)==INNER)
    new_digest=sha(candidate)
    check("synthetic future executable has distinct actual candidate digest",new_digest!=INNER)
    future=lab/"future.tar.gz"
    with tarfile.open(preview,"r:gz") as original, tarfile.open(future,"w:gz",compresslevel=1) as out:
        for member in original.getmembers():
            assert member.isfile()
            if member.name=="agent":
                member.size=candidate.stat().st_size
                with candidate.open("rb") as f:out.addfile(member,f)
            elif member.name=="SHA256SUMS":
                body=original.extractfile(member).read().replace(INNER.encode(),new_digest.encode())
                member.size=len(body);out.addfile(member,io.BytesIO(body))
            else:
                out.addfile(member,original.extractfile(member))
    future_outer=sha(future)
    source=SOURCE.read_text()
    alias=lab/"current.sh";alias.write_text(source);alias.chmod(0o644)
    future_alias=lab/"future.sh"
    next_source=source.replace("version="+PREVIEW,"version="+FUTURE,1).replace("archive_sha="+OUTER,"archive_sha="+future_outer,1).replace("agent_sha="+INNER,"agent_sha="+new_digest,1).replace("cas=0","cas=1",1).replace("history=''","history='"+PREVIEW+" "+INNER+"'",1)
    future_alias.write_text(next_source);future_alias.chmod(0o644)
    downgrade_alias=lab/"downgrade.sh"
    downgrade_alias.write_text(source.replace("history=''","history='"+FUTURE+" "+new_digest+"'",1));downgrade_alias.chmod(0o644)
    # Only the copy command's transport and fixture package transport are
    # synthetic. Exact real release bytes and actual new Rust executable run.
    fake=lab/"bin";fake.mkdir()
    curl=fake/"curl"
    curl.write_text("""#!/bin/sh
out=
url=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) shift; out=$1;;
    https://*) url=$1;;
  esac
  shift
done
case "$url" in
  https://ai-commander.hcsi.cc/install/linux.sh) cat "$AIC_FIXTURE_SCRIPT";;
  https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.1/ai-commander-v0.1.0-preview.1-linux-x86_64-agent.tar.gz) cp "$AIC_FIXTURE_PREVIEW" "$out";;
  https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.2/ai-commander-v0.1.0-preview.2-linux-x86_64-agent.tar.gz) cp "$AIC_FIXTURE_FUTURE" "$out";;
  *) exit 22;;
esac
""");curl.chmod(0o755)
    home=lab/"home";home.mkdir();owned(home,0o700)
    prefix=home/".local/share/ai-commander";installed=prefix/"agent";launch=prefix/"launch.json";journal=prefix/".upgrade.json"
    def env(script):
        return {"HOME":str(home),"PATH":str(fake)+":/usr/bin:/bin","LANG":"C.UTF-8",
                "AIC_FIXTURE_SCRIPT":str(script),"AIC_FIXTURE_PREVIEW":str(preview),"AIC_FIXTURE_FUTURE":str(future)}
    # Same short entrypoint intended for the mutable current route; never call production.
    command="curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh"
    def invoke(script,answer=None,extra=None,direct=()):
        master,slave=pty.openpty()
        def setup():
            os.setsid();fcntl.ioctl(slave,termios.TIOCSCTTY,0);drop()
        p=subprocess.Popen(["sh",str(script),*direct] if direct else ["sh","-c",command],
                           env={**env(script),**(extra or {})},stdin=slave,stdout=slave,stderr=slave,preexec_fn=setup)
        os.close(slave);out=bytearray();sent=False;deadline=time.monotonic()+240
        try:
            while time.monotonic()<deadline:
                if select.select([master],[],[],.1)[0]:
                    try:out.extend(os.read(master,8192))
                    except OSError:break
                if answer and not sent and (b"Type install to confirm:" in out or b"Type upgrade to confirm:" in out):
                    os.write(master,(answer+"\n").encode());sent=True
                if p.poll() is not None:
                    while select.select([master],[],[],0)[0]:
                        try:chunk=os.read(master,8192)
                        except OSError:break
                        if not chunk:break
                        out.extend(chunk)
                    break
            else:raise AssertionError("installer timed out")
            try:return p.wait(timeout=5),out.decode(errors="replace")
            except subprocess.TimeoutExpired:raise AssertionError("entry point did not return")
        finally:
            if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
            os.close(master)
    def snapshot():
        return {str(p.relative_to(prefix)):(sha(p),p.stat().st_mode,p.stat().st_ino,p.stat().st_mtime_ns)
                for p in prefix.rglob("*") if p.is_file() and not p.is_symlink()}
    def assert_exit(script,label,expected,answer=None,ok=False,unchanged=True,**kw):
        before=snapshot();rc,out=invoke(script,answer,**kw)
        check(label,((rc==0)==ok) and expected in out and (not unchanged or before==snapshot()))
        return out
    server_archive=lab/"server.tar.gz";download(PREVIEW,"server",server_archive,SERVER)
    server=lab/"server"
    with tarfile.open(server_archive,"r:gz") as ar: server.write_bytes(ar.extractfile("server").read())
    server.chmod(0o755);fixture=lab/"fixture";fixture.mkdir(mode=0o700)
    owner="synthetic-repeat-owner-"+("x"*40)
    log=fixture/"server.log";procs=[]
    with log.open("wb") as f:
        relay=subprocess.Popen([str(server),"127.0.0.1:0",str(fixture/"relay.sqlite")],
                               env={**os.environ,"AIC_TEST_OWNER_TOKEN":owner},stdout=f,stderr=subprocess.STDOUT)
    procs.append(relay)
    try:
        port=poll(lambda: re.search(r"127\.0\.0\.1:(\d+)",log.read_text()))
        base="http://127.0.0.1:"+port.group(1)
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        def req(path,body=None):
            with opener.open(urllib.request.Request(base+path,
                  data=None if body is None else json.dumps(body).encode(),
                  headers={"Authorization":"Bearer "+owner,"Content-Type":"application/json"}),timeout=15) as response:
                return json.loads(response.read())
        rc,out=invoke(alias,"install",direct=("--install-only","--relay",base,"--name","repeat-fixture"))
        check("real current preview install via guarded wrapper",rc==0 and "Installed verified agent" in out and sha(installed)==INNER)
        check("fresh install performs no pairing until user starts foreground",not (prefix/"state/credential.json").exists())
        def start_live(label):
            path=lab/(label+".log")
            with path.open("wb") as f:
                p=subprocess.Popen([str(installed),"remote"],env=env(alias),stdout=f,stderr=subprocess.STDOUT,preexec_fn=drop)
            procs.append(p);return p,path
        def stop(p):
            p.terminate();p.wait(timeout=15)
        live,live_log=start_live("old")
        pair=poll(lambda:re.search(r"Pairing code: ([A-Z0-9]+)",live_log.read_text()))
        req("/device/approve",{"user_code":pair.group(1)})
        poll(lambda:"Device ready" in live_log.read_text())
        device=next(d["id"] for d in req("/devices") if d["device_name"]=="repeat-fixture")
        def online():return any(d["id"]==device and d["status"]=="online" for d in req("/devices"))
        poll(online)
        assert_exit(alias,"same actual published version while online is a read-only no-op","Already up to date:",ok=True)
        assert_exit(future_alias,"newer approved synthetic version refuses active state lock before mutation","stop the agent/service yourself",answer="upgrade")
        check("failed active upgrade leaves original device usable and online",sha(installed)==INNER and online() and not journal.exists())
        stop(live);poll(lambda:not online())
        assert_exit(future_alias,"explicit refusal retains stopped installation and exact paired state","Cancelled",answer="cancel")
        before=snapshot();cfg=json.loads(launch.read_text());cred=(prefix/"state/credential.json").read_bytes()
        assert_exit(future_alias,"explicit approval performs real candidate native CAS upgrade","Installed verified release",answer="upgrade",ok=True,unchanged=False)
        check("only installed binary and launch checksum changed",
              sha(installed)==new_digest and json.loads(launch.read_text())=={**cfg,"sha256":new_digest}
              and not journal.exists() and {k:v for k,v in before.items() if k not in ("agent","launch.json")}==
              {k:v for k,v in snapshot().items() if k not in ("agent","launch.json")})
        assert_exit(future_alias,"same new synthetic release does not write state","Already up to date:",ok=True)
        assert_exit(downgrade_alias,"approved older release cannot downgrade known newer binary","refusing downgrade")
        assert_exit(alias,"unrecognized installed digest refuses without guessing Cargo version","cannot be proved")
        live,live_log=start_live("new")
        poll(lambda:"Device ready" in live_log.read_text())
        check("new candidate resumes exact old paired device identity without pairing",online() and "Pairing code:" not in live_log.read_text() and (prefix/"state/credential.json").read_bytes()==cred)
        stop(live);poll(lambda:not online())
        # Model native's valid ordered state after binary replacement. No fake
        # success output: the actual candidate completes the exact native journal.
        launch.write_text(json.dumps(cfg));owned(launch)
        journal.write_text(json.dumps({"old":cfg,"new_sha256":new_digest}));owned(journal)
        assert_exit(future_alias,"interrupted upgrade requires explicit approval; decline preserves journal","Cancelled",answer="cancel")
        assert_exit(future_alias,"same target and observed new binary recover actual native journal","Installed verified release",answer="upgrade",ok=True,unchanged=False)
        check("verified recovery completes only launch and journal",(prefix/"state/credential.json").read_bytes()==cred and not journal.exists() and json.loads(launch.read_text())=={**cfg,"sha256":new_digest} and sha(installed)==new_digest)
        bad=lab/"bad.sh";bad.write_text(next_source.replace("archive_sha="+future_outer,"archive_sha="+("0"*64),1));bad.chmod(0o644)
        assert_exit(bad,"invalid candidate archive never changes installed state","checksum mismatch")
        print("PASS actual preview.1 bytes and paired ID, synthetic future package only; no live production access",flush=True)
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=8)
                except subprocess.TimeoutExpired:p.kill();p.wait()
