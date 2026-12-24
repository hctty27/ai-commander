#!/usr/bin/env python3
"""Reproduce isolated static relay startup without real accounts or networking."""
import os,pathlib,re,resource,secrets,select,signal,subprocess,tempfile,time,sys

binaries=[pathlib.Path(x).resolve() for x in sys.argv[1:]]
assert len(binaries)==3
assert os.geteuid()!=0
links=subprocess.check_output(["ip","-o","link","show"],text=True).splitlines()
assert len(links)==1 and re.match(r"^\d+: lo:",links[0])
os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:2])
os.umask(0o077)
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
original_stack=resource.getrlimit(resource.RLIMIT_STACK)
print("Main stack limit:", original_stack,"UID",os.geteuid(), "kernel", os.uname(), flush=True)
with tempfile.TemporaryDirectory(prefix="aic-relay-diagnostic-") as directory:
    base=pathlib.Path(directory)
    for binary in binaries:
      for stack in sorted(set([min(original_stack[0],8*1024*1024),original_stack[0]])):
       resource.setrlimit(resource.RLIMIT_STACK,(stack,original_stack[1]))
       for persistent in (False,True):
        home=base/f"{binary.name}-{stack}-{'persistent' if persistent else 'memory'}"
        home.mkdir(mode=0o700)
        temp=home/"tmp"
        temp.mkdir(mode=0o700)
        secret=secrets.token_urlsafe(32)
        env={"PATH":os.environ["PATH"],"LANG":"C.UTF-8","LC_ALL":"C.UTF-8",
             "HOME":str(home),"USERPROFILE":str(home),"TMPDIR":str(temp),"XDG_CONFIG_HOME":str(home/"config"),
             "XDG_CACHE_HOME":str(home/"cache"),"AIC_TEST_OWNER_TOKEN":secret,
             "DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1","DC_REMOTE_DEVICE":"true",
             "DC_FLAG_URL":"http://127.0.0.1:1/flags","PUPPETEER_SKIP_DOWNLOAD":"true"}
        argv=[str(binary),"127.0.0.1:0"]+([str(home/"relay.db")] if persistent else [])
        def run(debugger):
            cmd=argv if not debugger else [
                "gdb","-nx","--batch","-ex","set auto-load off","-ex","set disable-randomization off",
                "-ex","set print frame-arguments none","-ex","set pagination off",
                "-ex","run","-ex","bt 12","-ex","x/8i $pc-8","--args",*argv]
            p=subprocess.Popen(cmd,env=env,cwd=home,stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True,bufsize=0)
            data=b""
            ready=False
            end=time.monotonic()+15
            try:
                while time.monotonic()<end:
                    f=p.stdout.fileno()
                    if not select.select([f],[],[],max(0,end-time.monotonic()))[0]: break
                    block=os.read(f,4096)
                    if not block: break
                    data+=block
                    if b"AI Commander isolated preview on 127.0.0.1:" in data:
                        ready=True
                        break
                    if len(data)>128*1024: break
            finally:
                if p.poll() is None:
                    try: os.killpg(p.pid,signal.SIGTERM)
                    except ProcessLookupError: pass
                try: p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid,signal.SIGKILL)
                    p.wait(timeout=3)
                p.stdout.close()
                p.stdin.close()
            output=data.decode(errors="replace").replace(secret,"[synthetic-secret]")
            print(f"MODE binary={binary.name} stack={stack} persistent={persistent} debugger={debugger} ready={ready} exit={p.returncode}\n{output[-12000:]}",flush=True)
            return ready
        if not run(False):
            # Only diagnostic backtrace/disassembly, no locals or real credentials.
            if persistent and binary.name=="server-unstripped": run(True)
    resource.setrlimit(resource.RLIMIT_STACK,original_stack)
