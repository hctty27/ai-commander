#!/usr/bin/env python3
"""Future-only installer wrapper mock proof. No native v3 runtime or pairing claim."""
import hashlib,io,json,os,pathlib,pty,pwd,select,signal,subprocess,tarfile,tempfile,termios,fcntl,time
HERE=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=HERE/"scripts/install-remote-linux-os-user-v3.candidate.sh"
assert os.geteuid()==0
account=pwd.getpwnam("nobody")
def ck(label,ok):
    assert ok,label
    print("PASS",label,flush=True)
def drop():os.setgroups([]);os.setgid(account.pw_gid);os.setuid(account.pw_uid)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def own(p,mode):os.chown(p,account.pw_uid,account.pw_gid);p.chmod(mode)
with tempfile.TemporaryDirectory(prefix="aic-v3-wrapper-mock-") as td:
    lab=pathlib.Path(td);lab.chmod(0o755)
    mock=lab/"agent"
    mock.write_text(r'''#!/usr/bin/python3
import hashlib,json,os,pathlib,shutil,sys
a=sys.argv[1:];h=pathlib.Path(os.environ["HOME"]);calls=h/"mock-calls"
with calls.open("a") as f:f.write(json.dumps(a)+"\n")
p=pathlib.Path(a[a.index("--prefix")+1]);mode=os.environ["FIXTURE_MODE"]
if a[0]=="install":
    d={a[i]:a[i+1] for i in range(1,len(a)-1) if a[i] in ("--prefix","--sha256","--relay","--root","--name","--access-mode")}
    assert a==["install","--prefix",d["--prefix"],"--sha256",d["--sha256"],"--relay",d["--relay"],"--allow-remote-https","--root",d["--root"],"--name",d["--name"],"--access-mode","os-user","--confirm-os-user-access"]
    assert d["--sha256"]==hashlib.sha256(pathlib.Path(sys.argv[0]).read_bytes()).hexdigest()
    p.mkdir(mode=0o700);shutil.copyfile(sys.argv[0],p/"agent");(p/"agent").chmod(0o700)
    cfg={"version":3,"relay":d["--relay"]+"/","root":d["--root"],"name":d["--name"],"sha256":d["--sha256"],"allow_write":False,"allow_remote_https":True,"commands":[],"os_user_grant":{"access_mode":"os-user","consent_version":1,"consent_subject":"uid:"+str(os.geteuid()),"cwd":d["--root"],"relay_origin":d["--relay"]}}
    if mode=="wronguid":cfg["os_user_grant"]["consent_subject"]="uid:0"
    (p/"launch.json").write_text(json.dumps(cfg,ensure_ascii=False,indent=2));(p/"launch.json").chmod(0o600)
    print("Verified dormant OS-user installation. No state, credential or device was started; trusted relay grant required.")
elif a==["remote","--pair-os-user","--prefix",str(p)]:
    if mode=="pairfail":sys.exit(8)
    (p/"os-user-pair.json").write_text("{}");(p/"os-user-pair.json").chmod(0o600)
    print("Verified dormant pairing receipt saved. No device connection or tool access was enabled.")
elif a==["remote","--verify-os-user","--prefix",str(p)]:
    if mode=="verifyfail":sys.exit(9)
    print("Dormant grant verified. Device remains inactive; no tool access was enabled.")
else:raise AssertionError(a)
''')
    mock.chmod(0o755);inner=sha(mock)
    members={n:(mock.read_bytes() if n=="agent" else b"synthetic mock fixture, not a release\n") for n in ("BUILD-INFO.txt","LICENSE","PREVIEW-NOTES.md","agent","device-install.md","install-linux.sh")}
    members["SHA256SUMS"]="".join(hashlib.sha256(b).hexdigest()+"  "+n+"\n" for n,b in members.items()).encode()
    pkg=lab/"mock.tar.gz"
    with tarfile.open(pkg,"w:gz") as t:
        for n,b in members.items():
            m=tarfile.TarInfo(n);m.size=len(b);m.mode=0o755 if n=="agent" else 0o644;t.addfile(m,io.BytesIO(b))
    outer=sha(pkg);badpkg=lab/"bad.tar.gz";badpkg.write_bytes(b"corrupt")
    original=SCRIPT.read_text();approved=original
    for a,b in (("version=UNAPPROVED","version=v0.2.0-preview.1"),("archive_sha=UNAPPROVED","archive_sha="+outer),("agent_sha=UNAPPROVED","agent_sha="+inner),("native_scope=0","native_scope=3")):
        assert approved.count(a)==1;approved=approved.replace(a,b)
    (lab/"unapproved.sh").write_text(original);(lab/"approved.sh").write_text(approved)
    bindir=lab/"bin";bindir.mkdir()
    curl=bindir/"curl";curl.write_text(r'''#!/usr/bin/python3
import os,pathlib,shutil,sys
args=sys.argv[1:];lab=pathlib.Path(os.environ["FIXTURE_LAB"]);home=pathlib.Path(os.environ["HOME"])
with (home/"mock-downloads").open("a") as f:f.write(args[-1]+"\n")
if args[-1]=="https://ai-commander.hcsi.cc/install/linux.sh":
    sys.stdout.buffer.write((lab/("unapproved.sh" if os.environ["FIXTURE_MODE"]=="unapproved" else "approved.sh")).read_bytes())
elif args[-1]=="https://github.com/hctty27/ai-commander/releases/download/v0.2.0-preview.1/ai-commander-v0.2.0-preview.1-linux-x86_64-agent.tar.gz":
    shutil.copyfile(lab/("bad.tar.gz" if os.environ["FIXTURE_MODE"]=="corrupt" else "mock.tar.gz"),args[args.index("-o")+1])
else:sys.exit(88)
''');curl.chmod(0o755)
    # Any service, elevation or shell command attempt aborts mock.
    for n in ("sudo","systemctl","journalctl"):
        f=bindir/n;f.write_text("#!/bin/sh\necho unexpected-privilege > \"$HOME/UNEXPECTED_PRIVILEGE\"\nexit 99\n");f.chmod(0o755)
    def home(label):
        h=lab/label;h.mkdir();own(h,0o700)
        cwd=h/'working 中文 "quoted" \\literal';cwd.mkdir();own(cwd,0o700)
        return h,cwd
    def invoke(h,cwd,mode,answer=None):
        m,s=pty.openpty()
        def child():
            os.setsid();fcntl.ioctl(s,termios.TIOCSCTTY,0);drop()
        p=subprocess.Popen(["sh","-c","curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh"],env={"PATH":str(bindir)+":/usr/bin:/bin","HOME":str(h),"FIXTURE_MODE":mode,"FIXTURE_LAB":str(lab),"LANG":"C.UTF-8"},cwd=cwd,stdin=s,stdout=s,stderr=s,preexec_fn=child)
        os.close(s);out=bytearray();sent=False;end=time.monotonic()+20
        try:
            while time.monotonic()<end:
                if select.select([m],[],[],.05)[0]:
                    try:out.extend(os.read(m,8192))
                    except OSError:break
                if not sent and answer is not None and b"Type install to confirm: " in out:
                    os.write(m,(answer+"\n").encode());sent=True
                if p.poll() is not None:break
            rc=p.wait(timeout=5);return rc,out.decode(errors="replace")
        finally:
            if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
            os.close(m)
    for mode,answer,reason in (("unapproved",None,"not approved"),("corrupt",None,"checksum mismatch"),("cancel","cancel","Cancelled")):
        h,cwd=home(mode);rc,out=invoke(h,cwd,mode,answer)
        ck(mode+" refusal before install",rc!=0 and reason in out and not (h/".local").exists() and not (h/"mock-calls").exists())
    for mode in ("wronguid","pairfail","verifyfail","approved"):
        h,cwd=home(mode);rc,out=invoke(h,cwd,mode,"install")
        p=h/".local/share/ai-commander";calls=[json.loads(x) for x in (h/"mock-calls").read_text().splitlines()]
        ck(mode+" one prompt and no directory/command/boot prompts",out.count("Type install to confirm: ")==1 and "Primary authorized directory:" not in out and "Exact allowed command" not in out and "Type boot to confirm:" not in out)
        ck(mode+" exact fresh install argv and cwd",calls[0][0]=="install" and calls[0][calls[0].index("--root")+1]==str(cwd))
        expected={"wronguid":1,"pairfail":2,"verifyfail":3,"approved":3}[mode]
        ck(mode+" precise mocked stage boundaries",len(calls)==expected and (rc==0)==(mode=="approved") and not (p/"state").exists() and not (h/"UNEXPECTED_PRIVILEGE").exists())
        if mode=="approved":
            ck("dormant mock verification only", "No device connection, tool access or boot service was enabled." in out)
            before={x.name:(sha(x),x.stat().st_ino) for x in p.iterdir()}
            rc2,out2=invoke(h,cwd,"approved")
            ck("existing install refused without mutation or new mock calls",rc2!=0 and "already exists" in out2 and before=={x.name:(sha(x),x.stat().st_ino) for x in p.iterdir()} and len((h/"mock-calls").read_text().splitlines())==3)
    ck("unapproved source unchanged",SCRIPT.read_text()==original)
print("PASS future-only wrapper mock; no actual native, live endpoint, boot or tool activation")
