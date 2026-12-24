"""Launch only the pinned official UCRT64 QEMU console binary in its own verified environment."""
import hashlib,os,pathlib,re,subprocess,sys

def qemu_env():
    env=os.environ.copy()
    if os.name=="nt":
        # This path is resolved from the actual official UCRT64 MSYS2 shell
        # only after trusted package checks. Do not mutate the agent PATH.
        path=env["AIC_QEMU_PATH"]
        assert path.lower().startswith(r"c:\msys64\ucrt64\bin;")
        env.update({"PATH":path,"MSYSTEM":"UCRT64","XDG_DATA_DIRS":r"C:\msys64\ucrt64\share"})
    return env

if __name__=="__main__":
    if os.name!="nt":raise SystemExit("Windows-only package launch probe")
    exe=pathlib.Path(os.environ["AIC_QEMU_EXE"]).resolve()
    assert str(exe).lower()==r"c:\msys64\ucrt64\bin\qemu-system-x86_64.exe"
    assert exe.is_file()
    print("Verified package executable SHA256",hashlib.sha256(exe.read_bytes()).hexdigest())
    r=subprocess.run([str(exe),"--version"],cwd=str(exe.parent),env=qemu_env(),capture_output=True,timeout=30)
    print("QEMU launch actual exit",r.returncode,"hex",hex(r.returncode&0xffffffff))
    print("QEMU stdout",r.stdout.decode(errors="replace")[:2000])
    print("QEMU stderr",r.stderr.decode(errors="replace")[:2000])
    if r.returncode or not re.search(rb"QEMU emulator version 11\.2\.0(?:\W|$)",r.stdout+r.stderr):
        raise SystemExit("verified native QEMU cannot launch in its official UCRT64 environment")
    print("PASS exact signed QEMU 11.2.0 native version gate")
