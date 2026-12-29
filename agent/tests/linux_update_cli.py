#!/usr/bin/env python3
"""Actual installed Linux CLI transport/launcher in a disposable no-egress container.

Test-only build statically selects https://localhost:18443 instead of production;
release metadata/script are synthetic and never perform a real upgrade. Native
dormant installation, actual UID/GID, immutable script verification, tty consent,
and launcher are real. Signed service and package upgrade is a separate proof.
"""
import hashlib, http.server, json, os, pathlib, pty, pwd, re, select, shutil, signal, socket, ssl, stat, subprocess, tempfile, termios, fcntl, threading, time

BASE = pathlib.Path(__file__).resolve().parents[1]
BIN = BASE / "target/debug/agent"
WRAPPER = BASE / "scripts/install-remote-linux-update.candidate.sh"
ORIGIN = "https://localhost:18443"
CURRENT = "v0.3.0"
NEXT = "v0.3.1"

def check(label, ok):
    assert ok, label
    print("PASS", label, flush=True)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def snapshot(prefix):
    return {p.name:(sha(p.read_bytes()),p.stat().st_ino,p.stat().st_mode,p.stat().st_uid,p.stat().st_mtime_ns)
            for p in prefix.iterdir() if p.is_file() and not p.is_symlink()}

def main():
    assert pathlib.Path("/.dockerenv").is_file()
    assert {name for _,name in socket.if_nameindex()} == {"lo"}
    marker = pathlib.Path("/run/aic-disposable-root-proof")
    m = marker.lstat()
    assert stat.S_ISREG(m.st_mode) and m.st_uid == 0 and m.st_mode & 0o022 == 0
    assert re.fullmatch("[a-f0-9]{32}", marker.read_text().strip())
    uid,gid=os.geteuid(),os.getegid()
    assert (uid,gid)==(os.getuid(),os.getgid()) and (uid==0)==(gid==0)
    home=pathlib.Path(pwd.getpwuid(uid).pw_dir).resolve(strict=True)
    assert home.stat().st_uid==uid and home != pathlib.Path("/")
    prefix=home/".local/share/ai-commander"; cli_dir=home/".local/bin"; cli=cli_dir/"ai-commander"
    assert not prefix.exists() and not prefix.is_symlink() and not cli_dir.exists()
    assert BIN.is_file() and b"https://localhost:18443" in BIN.read_bytes()
    env = {**os.environ,"HOME":str(home),"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"}
    for key in list(env):
        if key.startswith("AIC_") or "PROXY" in key.upper() or key in ("SSL_CERT_FILE","SSL_CERT_DIR"):env.pop(key)
    with tempfile.TemporaryDirectory(prefix="aic-cli-update-proof-") as td:
        lab=pathlib.Path(td);cwd=lab/"working";cwd.mkdir()
        scope="linux-root" if uid==0 else "os-user"
        consent="--confirm-linux-root-access" if uid==0 else "--confirm-os-user-access"
        prefix.parent.mkdir(mode=0o700,parents=True)
        install=subprocess.run([str(BIN),"install","--prefix",str(prefix),"--sha256",sha(BIN.read_bytes()),
             "--relay",ORIGIN,"--allow-remote-https","--root",str(cwd),"--name","cli-proof","--access-mode",scope,consent],env=env,cwd=cwd,text=True,capture_output=True)
        assert install.returncode==0,(install.stdout,install.stderr)
        receipt=json.loads((prefix/"launch.json").read_text())
        check("real native dormant installed receipt binds exact actual account",receipt["os_user_grant"]["consent_subject"]==f"uid:{uid}" and receipt["sha256"]==sha(BIN.read_bytes()))
        before=snapshot(prefix)
        # Extract only exact original shell functions; no mocked launcher
        # implementation. This is an isolated fixture, not full signed install.
        source=WRAPPER.read_text()
        assert "native_cli_update=UNAPPROVED" in source
        def function(name):
            start=source.index(name+"() {\n")
            end=source.index("\n}\n",start)+3
            return source[start:end]
        code="set -eu\numask 077\n"+"\n".join(function(n) for n in ("canonical_directory","root_safe_ancestors","read_cli_locale","install_cli_launcher","persist_cli_locale","report_cli_launcher"))
        code += '\nuid="$1"; home="$2"; prefix="$3"; agent_sha="$4"; caller_path="$5"; installer_locale="$6"; locale_path="$prefix/installer-locale"; chinese=0; [ "$installer_locale" != zh ] || chinese=1; shift 6\nreport_cli_launcher "$1"\n'
        def launcher(mode,path,locale="en"):
            return subprocess.run(["/bin/sh","-c",code,"sh",str(uid),str(home),str(prefix),sha(BIN.read_bytes()),path,locale,mode],env=env,cwd=cwd,text=True,capture_output=True)
        cli_dir.mkdir(mode=0o700);cli.write_text("UNRELATED COMMAND");cli.chmod(0o700)
        conflict=launcher("create",str(cli_dir)+":/usr/bin:/bin")
        check("actual launcher never overwrites unrelated PATH entry",conflict.returncode==0 and cli.read_text()=="UNRELATED COMMAND" and "could not be installed safely" in conflict.stderr)
        cli.unlink()
        absent=launcher("create","/usr/bin:/bin")
        check("actual launcher is exact current-account symlink and PATH hint",absent.returncode==0 and cli.is_symlink() and cli.lstat().st_uid==uid and cli.readlink()==prefix/"agent" and "PATH does not resolve" in absent.stdout)
        existing=launcher("existing",str(cli_dir)+":/usr/bin:/bin")
        check("actual normal PATH reports short CLI command",existing.returncode==0 and "Update later: ai-commander update" in existing.stdout)
        link_before=(cli.lstat().st_ino,cli.readlink())
        # This fixture stamps v0.3.0 independently of the Cargo package
        # version; both CLI spellings must report the actual installed image.
        for cmd in ('version','--version'):
            result=subprocess.run([str(cli),cmd],env=env,cwd=cwd,capture_output=True,text=True,timeout=5)
            check("actual installed CLI reports release stamp "+cmd,result.returncode==0 and result.stdout.strip()=='AI Commander v0.3.0')
        wrong=subprocess.run([str(cli),'version','extra'],env=env,cwd=cwd,capture_output=True,text=True,timeout=5)
        check("version refuses unexpected arguments without state changes",wrong.returncode!=0 and (cli.lstat().st_ino,cli.readlink())==link_before)
        locale_path=prefix/"installer-locale"
        check("actual language preference is private exact English enum",locale_path.read_bytes()==b"en\n" and locale_path.stat().st_uid==uid and stat.S_IMODE(locale_path.stat().st_mode)==0o600)
        before=snapshot(prefix)
        # Actual TLS and exact request transcript; trust is configured only in
        # the synthetic container using the fixture CA, no runtime URL flag.
        # Distinct CA and end-entity leaf, using the same actual constraints
        # as the existing signed TLS fixtures (webpki rejects a CA-as-leaf).
        ca_key=lab/"ca.key";ca_cert=lab/"ca.pem"
        key=lab/"key.pem";cert=lab/"cert.pem";csr=lab/"leaf.csr";ext=lab/"leaf.ext"
        def openssl(*args):
            subprocess.run(["openssl",*map(str,args)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-keyout",ca_key,"-out",ca_cert,"-subj","/CN=synthetic-aic-update-ca","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign")
        openssl("req","-newkey","rsa:2048","-nodes","-keyout",key,"-out",csr,"-subj","/CN=localhost")
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n")
        openssl("x509","-req","-in",csr,"-CA",ca_cert,"-CAkey",ca_key,"-CAcreateserial","-out",cert,"-days","1","-extfile",ext)
        openssl("verify","-CAfile",ca_cert,cert)
        requests=[]; routes={}
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                requests.append(self.path)
                status,headers,body=routes.get(self.path,(404,{},b"missing"))
                self.send_response(status)
                for k,v in headers.items():self.send_header(k,v)
                self.send_header("Content-Length",str(len(body)));self.end_headers()
                self.wfile.write(body)
        server=http.server.ThreadingHTTPServer(("127.0.0.1",18443),Handler)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key);server.socket=tls.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        env["SSL_CERT_FILE"]=str(ca_cert)
        env["PATH"]=str(cli_dir)+":/usr/bin:/bin"
        sentinel=cwd/"synthetic-upgrade-only"
        script=b"#!/bin/sh\n(\nset -eu\nprintf 'Continue synthetic update? [y/N] ' >/dev/tty\nIFS= read -r answer </dev/tty\ncase \"$answer\" in y|Y) :;; *) exit 2;; esac\nprintf 'SYNTHETIC SCRIPT EXECUTED:%s\\n' \"$AIC_INSTALL_LOCALE\" > synthetic-upgrade-only\n)\n"
        def selected(version,digest=sha(script),extra=None):
            body={"version":version,"installer_sha256":digest}
            if extra:body.update(extra)
            routes["/install/linux-release.json"]=(200,{"Content-Type":"application/json"},json.dumps(body).encode())
        def invoke(answer=None,args=None,path=None):
            requests.clear()
            master,slave=pty.openpty()
            def setup():
                os.setsid();fcntl.ioctl(slave,termios.TIOCSCTTY,0)
            command=list(args or ("ai-commander","update"))
            launch_env={**env}
            if path is not None:launch_env["PATH"]=path
            proc=subprocess.Popen(command,env=launch_env,cwd=cwd,stdin=slave,stdout=slave,stderr=slave,preexec_fn=setup)
            os.close(slave);out=bytearray();sent=False;deadline=time.monotonic()+65
            try:
                while time.monotonic()<deadline:
                    if select.select([master],[],[],.1)[0]:
                        try:out.extend(os.read(master,8192))
                        except OSError:break
                    if answer is not None and not sent and b"Continue synthetic update? [y/N]" in out:
                        os.write(master,(answer+"\n").encode());sent=True
                    assert len(out)<=32768
                    if proc.poll() is not None and not select.select([master],[],[],0)[0]:break
                rc=proc.wait(timeout=5);transcript=out.decode(errors="replace")
                print("CLI FIXTURE",{"rc":rc,"paths":list(requests),"output":transcript[-1600:]},flush=True)
                return rc,transcript,list(requests)
            finally:
                if proc.poll() is None:os.killpg(proc.pid,signal.SIGTERM);proc.wait(timeout=10)
                os.close(master)
        try:
            selected(CURRENT)
            rc,out,paths=invoke()
            check("actual CLI same version no script request or state change",rc==0 and "already the latest" in out and paths==["/install/linux-release.json"] and snapshot(prefix)==before and not sentinel.exists())
            selected("v0.2.3")
            rc,out,paths=invoke()
            check("actual CLI downgrade refused without script request",rc!=0 and "no downgrade" in out and paths==["/install/linux-release.json"] and snapshot(prefix)==before)
            selected(NEXT,extra={"url":"https://other.invalid"})
            rc,out,paths=invoke()
            check("actual CLI arbitrary origin field denied",rc!=0 and "invalid Linux release metadata" in out and len(paths)==1 and snapshot(prefix)==before)
            routes["/install/linux-release.json"]=(302,{"Location":ORIGIN+"/redirect-target"},b"")
            rc,out,paths=invoke()
            check("actual CLI metadata redirect refused",rc!=0 and paths==["/install/linux-release.json"])
            selected(NEXT);selected_path=f"/install/{NEXT}/linux.sh"
            routes[selected_path]=(302,{"Location":ORIGIN+"/redirect-target"},b"")
            rc,out,paths=invoke()
            check("actual CLI immutable script redirect refused",rc!=0 and paths==["/install/linux-release.json",selected_path])
            routes[selected_path]=(200,{},script+b"\n")
            rc,out,paths=invoke()
            check("actual CLI mutable/tampered installer SHA refused without execution",rc!=0 and "SHA-256 mismatch" in out and not sentinel.exists() and snapshot(prefix)==before)
            routes[selected_path]=(200,{},script)
            rc,out,paths=invoke("n")
            check("actual CLI newer exact script asks local tty consent; cancel retains state",rc!=0 and "Continue synthetic update? [y/N]" in out and paths==["/install/linux-release.json",selected_path] and not sentinel.exists() and snapshot(prefix)==before)
            rc,out,paths=invoke("Y")
            check("actual CLI only verified newer immutable script executes after explicit consent",rc==0 and sentinel.read_text()=="SYNTHETIC SCRIPT EXECUTED:en\n" and paths==["/install/linux-release.json",selected_path] and snapshot(prefix)==before)
            # A published legacy immutable script can include an extra blank
            # line. The earlier tamper case already proved mismatched hashes
            # are rejected; now verify the exact legacy bytes and local consent.
            sentinel.unlink()
            legacy=script+b"\n"
            selected(NEXT,sha(legacy))
            routes[selected_path]=(200,{},legacy)
            rc,out,paths=invoke("Y")
            check("actual CLI accepts exact verified legacy trailing blank line only after consent",rc==0 and sentinel.read_text()=="SYNTHETIC SCRIPT EXECUTED:en\n" and paths==["/install/linux-release.json",selected_path] and snapshot(prefix)==before)
            selected(NEXT)
            routes[selected_path]=(200,{},script)
            check("actual launcher identity unchanged throughout update checks",link_before==(cli.lstat().st_ino,cli.readlink()))
            rc,out,paths=invoke(args=[str(BIN),"update"])
            check("actual non-installed executable update refuses before network",rc!=0 and not paths)
            rc,out,paths=invoke(args=["ai-commander","update","https://other.invalid"])
            check("actual arbitrary update argument refuses before network",rc!=0 and not paths)
            selected(CURRENT)
            rc,out,paths=invoke(args=[str(cli),"update"],path="/usr/bin:/bin")
            check("actual explicit launcher path works without PATH",rc==0 and "already the latest" in out)
            changed=launcher("create",str(cli_dir)+":/usr/bin:/bin","zh")
            check("actual explicit locale switch saves exact private Chinese enum",changed.returncode==0 and locale_path.read_bytes()==b"zh\n" and stat.S_IMODE(locale_path.stat().st_mode)==0o600)
            zh_before=snapshot(prefix)
            env["AIC_INSTALL_LOCALE"]="INVALID CALLER VALUE"
            rc,out,paths=invoke()
            check("actual update uses persisted Chinese locale not arbitrary caller env",rc==0 and "最新版" in out and paths==["/install/linux-release.json"])
            selected(NEXT)
            rc,out,paths=invoke("y")
            check("actual verified neutral script receives only stored fixed locale",rc==0 and sentinel.read_text()=="SYNTHETIC SCRIPT EXECUTED:zh\n" and snapshot(prefix)==zh_before)
            locale_path.unlink()
            locale_path.symlink_to(sentinel)
            rc,out,paths=invoke()
            check("actual unsafe language symlink refuses before network",rc!=0 and not paths and sentinel.read_text()=="SYNTHETIC SCRIPT EXECUTED:zh\n")
            locale_path.unlink()
            locale_path.write_bytes(b"xx\n");locale_path.chmod(0o600)
            rc,out,paths=invoke()
            check("actual malformed persisted language refuses before network",rc!=0 and not paths)
        finally:
            server.shutdown();server.server_close();thread.join(timeout=5)
            cli.unlink();cli_dir.rmdir();shutil.rmtree(prefix)
            assert not prefix.exists() and not cli.exists()
if __name__=="__main__":main()
