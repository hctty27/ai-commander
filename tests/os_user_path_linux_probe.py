#!/usr/bin/env python3
"""Original-first proof: full OS-user ordinary file primitive probe vs frozen original.
Disposable hosted Linux only, exact frozen original and no remote or user data.
This is test-only native resolver harness, not the product Executor or active runtime.
"""
import json, os, pathlib, pwd, shutil, subprocess, sys, tempfile
HERE=pathlib.Path(__file__).resolve().parent
UPSTREAM=pathlib.Path(sys.argv[1]).resolve()
NATIVE=pathlib.Path(sys.argv[2]).resolve()
NODE=pathlib.Path(sys.argv[3]).resolve()
ACCOUNT=pwd.getpwnam("nobody")
assert os.geteuid()==0 and ACCOUNT.pw_uid and ACCOUNT.pw_gid and NATIVE.is_file() and NODE.is_file()
def check(label,ok):
    assert ok,label
    print("PASS",label,flush=True)
def drop():
    os.setgroups([]);os.setgid(ACCOUNT.pw_gid);os.setuid(ACCOUNT.pw_uid)
def own(p,mode):
    os.chown(p,ACCOUNT.pw_uid,ACCOUNT.pw_gid);p.chmod(mode)
def text(p,v):
    p.write_text(v);own(p,0o600)
def seed(base):
    base.mkdir();base.chmod(0o755)
    cwd=base/"cwd";outside=base/"other";home=base/"home";denied=base/"denied"
    for p in (cwd,outside,home):p.mkdir();own(p,0o700)
    denied.mkdir(mode=0o700)
    (denied/"private.txt").write_text("ROOT OWNED FIXTURE")
    text(cwd/"ordinary.txt","CWD SENTINEL")
    text(outside/"outside.txt","OUTSIDE SENTINEL")
    text(outside/"edit.txt","prefix\nold\nsuffix\n")
    text(home/"home.txt","HOME SENTINEL")
    (cwd/"symlink").symlink_to(outside/"outside.txt")
    (cwd/"dangling").symlink_to(outside/"created-through-link.txt")
    return cwd,outside,home,denied
def cases(cwd,outside,home,denied):
    def p(id,name,success,**args):return dict(id=id,name=name,args=args,expected=success)
    return [
        p("cwd relative read","read_file",True,path="ordinary.txt"),
        p("cwd absolute read","read_file",True,path=str(cwd/"ordinary.txt")),
        p("outside absolute read","read_file",True,path=str(outside/"outside.txt")),
        p("parent-relative read","read_file",True,path="../other/outside.txt"),
        p("home expansion","read_file",True,path="~/home.txt"),
        p("symlink outside read","read_file",True,path="symlink"),
        p("outside metadata","get_file_info",True,path=str(outside/"outside.txt")),
        p("outside list","list_directory",True,path=str(outside)),
        p("outside write","write_file",True,path=str(outside/"new.txt"),mode="rewrite",content="NEW OUTSIDE"),
        p("outside edit","edit_block",True,file_path=str(outside/"edit.txt"),old_string="old",new_string="new"),
        p("missing parents mkdir","create_directory",True,path=str(outside/"new-parent"/"nested")),
        p("dangling symlink write","write_file",True,path="dangling",mode="rewrite",content="LINK TARGET CREATED"),
        p("move symlink entry","move_file",True,source="symlink",destination=str(outside/"moved-link")),
        p("ordinary cross-old-root move","move_file",True,source="ordinary.txt",destination=str(outside/"moved.txt")),
        p("actual OS denied read","read_file",False,path=str(denied/"private.txt")),
        p("actual OS denied write","write_file",False,path=str(denied/"private.txt"),mode="rewrite",content="UNEXPECTED"),
        p("actual OS denied directory list","list_directory",False,path=str(denied)),
    ]
with tempfile.TemporaryDirectory(prefix="aic-os-user-file-baseline-") as td:
    lab=pathlib.Path(td);lab.chmod(0o755)
    ref=seed(lab/"original");native=seed(lab/"primitive")
    # Copy only the tested native executable into world-searchable private fixture
    # parent; do not run a root process against any files under the test directory.
    binary=lab/"native-probe";shutil.copyfile(NATIVE,binary);binary.chmod(0o755)
    cwd,outside,home,denied=ref
    cfg=home/".claude-server-commander";cfg.mkdir();own(cfg,0o700)
    text(cfg/"config.json",json.dumps({"allowedDirectories":[],"telemetryEnabled":False}))
    ref_cases=cases(*ref);p=lab/"cases.json";p.write_text(json.dumps(ref_cases));p.chmod(0o644)
    env={**os.environ,"HOME":str(home),"DO_NOT_TRACK":"1","LANG":"C.UTF-8"}
    # Original checkout/build must be readable by the unprivileged runner account.
    r=subprocess.run([str(NODE),str(HERE/"upstream_os_user_file_baseline.mjs"),str(UPSTREAM),str(p)],cwd=cwd,env=env,preexec_fn=drop,text=True,capture_output=True,timeout=90)
    assert r.returncode==0,(r.stdout[-2000:],r.stderr[-2000:])
    got=json.loads(r.stdout.strip().splitlines()[-1])
    check("original actual fresh scope and OS denial status",len(got)==len(ref_cases))
    for c,g in zip(ref_cases,got):
        check("original "+c["id"],g["id"]==c["id"] and g["ok"]==c["expected"])
    check("original exact ordinary writes and edit",(outside/"new.txt").read_text()=="NEW OUTSIDE" and (outside/"edit.txt").read_text()=="prefix\nnew\nsuffix\n")
    check("original dangling link target, move entry identity and ordinary move",(outside/"created-through-link.txt").read_text()=="LINK TARGET CREATED" and (outside/"moved-link").is_symlink() and not (cwd/"symlink").exists() and (outside/"outside.txt").read_text()=="OUTSIDE SENTINEL" and (outside/"moved.txt").read_text()=="CWD SENTINEL" and not (cwd/"ordinary.txt").exists())
    check("original OS protected sentinel unchanged",(denied/"private.txt").read_text()=="ROOT OWNED FIXTURE")
    cwd,outside,home,denied=native
    current_cases=cases(*native)
    r=subprocess.run([str(binary),str(cwd),str(home)],cwd=cwd,env={**os.environ,"HOME":str(home)},input=json.dumps(current_cases),preexec_fn=drop,text=True,capture_output=True,timeout=90)
    assert r.returncode==0,(r.stdout[-2000:],r.stderr[-2000:])
    check("actual resolver protection and stale-leaf controls","PASS native held path protection lexical, symlink, hardlink, ancestor and replaced leaf" in r.stderr)
    check("actual held move postcondition race controls","PASS same-byte entry replacement and parent replacement rejected by held move postcondition" in r.stderr)
    print(r.stderr.strip(),flush=True)
    got2=json.loads(r.stdout)
    check("actual Rust OS-user ordinary primitive results",len(got2)==len(current_cases))
    for c,g,o in zip(current_cases,got2,got):
        check("primitive "+c["id"],g["id"]==c["id"] and g["ok"]==o["ok"]==c["expected"])
    check("primitive exact ordinary writes and edit",(outside/"new.txt").read_text()=="NEW OUTSIDE" and (outside/"edit.txt").read_text()=="prefix\nnew\nsuffix\n")
    check("primitive dangling target, move symlink entry and ordinary move",(outside/"created-through-link.txt").read_text()=="LINK TARGET CREATED" and (outside/"moved-link").is_symlink() and not (cwd/"symlink").exists() and (outside/"outside.txt").read_text()=="OUTSIDE SENTINEL" and (outside/"moved.txt").read_text()=="CWD SENTINEL" and not (cwd/"ordinary.txt").exists())
    check("primitive OS protected sentinel unchanged",(denied/"private.txt").read_text()=="ROOT OWNED FIXTURE")
print("PASS test-only OS-user ordinary file primitive behavior; no actual runtime permission change")
