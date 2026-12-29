#!/usr/bin/env python3
"""Run as root on a disposable Linux CI runner; tests use real release archives."""
import hashlib
import http.server
import ssl
import threading
import json
import os
import pathlib
import pty
import pwd
import re
import select
import shutil
import signal
import subprocess
import tarfile
import tempfile
import termios
import fcntl
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/install-remote-linux.sh"
CURRENT = ROOT / "scripts/install-remote-linux-preview1-current.sh"
JS = (ROOT / "frontend/src/dashboard-core.js").read_text(encoding="utf-8")
SHORT_COMMAND = json.loads(re.search(r'const installCommands=Object\.freeze\(\{linux:("(?:\\.|[^"\\])*"),windows:', JS).group(1))
SERVER_URL = "https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.1/ai-commander-v0.1.0-preview.1-linux-x86_64-server.tar.gz"
SERVER_SHA = "6ae2a92b977a74100d2360b1ca0a64c02b49ae8e1d485f761f7c3fbf1bfde114"
account = pwd.getpwnam("nobody")
assert os.geteuid() == 0 and account.pw_uid != 0 and account.pw_gid != 0
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

with tempfile.TemporaryDirectory(prefix="aic-linux-bootstrap-test-") as d:
    base = pathlib.Path(d)
    base.chmod(0o755)
    script = base / "install.sh"
    shutil.copyfile(SOURCE, script)
    script.chmod(0o755)
    current = base / "current.sh"
    shutil.copyfile(CURRENT, current)
    current.chmod(0o755)
    root_reject = subprocess.run(["sh", str(script)], capture_output=True, text=True)
    assert root_reject.returncode and "non-root" in root_reject.stderr

    def home(name):
        p = base / name
        p.mkdir(mode=0o700)
        os.chown(p, account.pw_uid, account.pw_gid)
        return p

    def invoke(h, args=(), answer=None, want=None, extra=None, command=None, answers=()):
        master, slave = pty.openpty()
        def preexec():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            os.setgroups([])
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
        env = {"HOME": str(h), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        env.update(extra or {})
        proc = subprocess.Popen(["sh", "-c", command] if command is not None else ["sh", str(script), *args], env=env, stdin=slave,
                                stdout=slave, stderr=slave, preexec_fn=preexec)
        os.close(slave)
        out = bytearray()
        sent = False
        position = 0
        deadline = time.monotonic() + 210
        try:
            while time.monotonic() < deadline:
                if select.select([master], [], [], .1)[0]:
                    try:
                        out.extend(os.read(master, 8192))
                    except OSError:
                        break
                if position < len(answers) and answers[position][0].encode() in out:
                    os.write(master, answers[position][1].encode() + b"\n")
                    position += 1
                if answer is not None and b"Type install to confirm:" in out and not sent:
                    os.write(master, answer.encode() + b"\n")
                    sent = True
                if want and want.encode() in out:
                    # Interrupt the foreground process group only once its actual
                    # pairing prompt has been observed.
                    os.killpg(proc.pid, signal.SIGINT)
                    break
                if proc.poll() is not None:
                    # Drain remaining buffered bytes.
                    while select.select([master], [], [], 0)[0]:
                        try:
                            chunk = os.read(master, 8192)
                        except OSError:
                            break
                        if not chunk:
                            break
                        out.extend(chunk)
                    break
            else:
                raise AssertionError("bootstrap timed out")
            try:
                rc = proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                rc = proc.wait()
            result = out.decode(errors="replace")
            if want:
                assert want in result, result
            return rc, result
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            os.close(master)

    h = home("unsafe")
    rc, out = invoke(h, ["--root", "/"], answer="install")
    assert rc and "filesystem root" in out and not (h / ".local").exists()
    h = home("cancel")
    rc, out = invoke(h, ["--install-only"], answer="cancel")
    assert rc and "Cancelled" in out and not (h / ".local").exists() and not (h / "aic-allowed").exists(), out

    fake = base / "fake-bin"
    fake.mkdir()
    fake_curl = fake / "curl"
    fake_curl.write_text("#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = -o ]; then shift; printf corrupt > \"$1\"; exit 0; fi; shift; done\nexit 1\n")
    fake_curl.chmod(0o755)
    h = home("bad-hash")
    rc, out = invoke(h, ["--install-only"], answer="install", extra={"PATH": str(fake)+":/usr/bin:/bin"})
    assert rc and "checksum mismatch" in out and not (h / ".local").exists(), out
    h = home("existing")
    prefix = h / ".local/share/ai-commander"
    prefix.mkdir(parents=True)
    marker = prefix / "keep"
    marker.write_text("do not alter")
    for p in (prefix, prefix.parent, prefix.parent.parent, marker):
        os.chown(p, account.pw_uid, account.pw_gid)
    rc, out = invoke(h, ["--install-only"], answer="install")
    assert rc and "Installation exists" in out and marker.read_text() == "do not alter", out

    # Execute the exact copied command with a synthetic outer transport only.
    # The actual current and versioned HTTP endpoints' bytes are independently
    # checked by the relay test. Package fetches still use system curl.
    short_bin = base / "short-bin"
    short_bin.mkdir()
    short_curl = short_bin / "curl"
    # No boot is requested in this fresh TTY regression. The separate boot
    # lifecycle regression tests the actual pairing-to-service transition.
    short_systemctl = short_bin / "systemctl"
    short_systemctl.write_text("""#!/bin/sh
[ "$*" = "show -p LoadState ai-commander.service" ] || exit 1
printf '%s\\n' LoadState=not-found
""")
    short_systemctl.chmod(0o755)
    cert=base/"fixture-cert.pem"
    key=base/"fixture-key.pem"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                    "-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1",
                    "-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
    cert.chmod(0o644)
    seen=[]
    class OuterFixture(http.server.BaseHTTPRequestHandler):
        protocol_version="HTTP/1.1"
        def log_message(self,*_): pass
        def do_GET(self):
            seen.append(self.path)
            status=200
            if self.path=="/exact":
                body=current.read_bytes()
            elif self.path=="/isolated":
                # Supply fixture-only local relay options before the unchanged
                # real installer body, still executed directly from pipe stdin.
                body=b'set -- --relay "$AIC_BOOTSTRAP_RELAY" --name synthetic-short-wrapper\n'+current.read_bytes()
            elif self.path=="/bad-inner":
                body=b'set -- --install-only\n'+current.read_bytes()
            else:
                status=404
                body=b""
            self.send_response(status)
            self.send_header("Content-Type","text/plain")
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Connection","close")
            self.end_headers()
            if body:self.wfile.write(body)
            self.close_connection=True
    outer=http.server.ThreadingHTTPServer(("127.0.0.1",0),OuterFixture)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert,key)
    outer.socket=tls.wrap_socket(outer.socket,server_side=True)
    threading.Thread(target=outer.serve_forever,daemon=True).start()
    fixture_origin=f"https://127.0.0.1:{outer.server_port}"
    # Rewrite only the fixed outer URL on this disposable runner, retaining
    # actual copied curl/pipe syntax and fixture certificate validation.
    # Package requests are real system curl except the deliberate bad-package
    # fixture, which writes a corrupt archive to exercise the actual inner gate.
    short_curl.write_text("""#!/usr/bin/python3
import os,sys
args=sys.argv[1:]
if args and args[-1]=='https://ai-commander.hcsi.cc/install/linux.sh':
    args[-1]=os.environ['AIC_OUTER_FIXTURE']+'/'+os.environ['AIC_SHORT_MODE']
    args.extend(['--cacert',os.environ['AIC_OUTER_CA']])
elif os.environ.get('AIC_SHORT_MODE')=='bad-inner' and args and 'releases/download/' in args[-1]:
    with open(args[args.index('-o')+1],'wb') as output: output.write(b'corrupt')
    sys.exit(0)
os.execv('/usr/bin/curl',['curl',*args])
""")
    short_curl.chmod(0o755)
    short_env={"PATH":str(short_bin)+":/usr/bin:/bin","AIC_BOOTSTRAP_SOURCE":str(script),
               "AIC_OUTER_FIXTURE":fixture_origin,"AIC_OUTER_CA":str(cert)}
    h=home("short-bad-inner")
    rc,out=invoke(h,command=SHORT_COMMAND,answer="install",extra={**short_env,"AIC_SHORT_MODE":"bad-inner"})
    assert rc and "checksum mismatch" in out and not (h/".local").exists() and not (h/"aic-allowed").exists(),out
    print("PASS exact direct pipe refuses corrupt released package before installation")
    h=home("short-cancel")
    chosen=h/"projects";chosen.mkdir();os.chown(chosen,account.pw_uid,account.pw_gid)
    prompts=[("Authorized directory: ",str(chosen)),("Type read-only or read-write: ","read-only"),("Exact allowed command (empty to finish): ","")]
    rc,out=invoke(h,command=SHORT_COMMAND,answer="cancel",answers=prompts,extra={**short_env,"AIC_SHORT_MODE":"exact"})
    assert rc and "Cancelled" in out and not (h/".local").exists() and not (h/"aic-allowed").exists(),out
    print("PASS exact direct curl pipe retains ordinary-user TTY cancellation")

    server_archive = base / "server.tar.gz"
    subprocess.run(["curl", "-fLSs", "--proto", "=https", "--proto-redir", "=https",
                    "--max-time", "180", "-o", str(server_archive), SERVER_URL], check=True)
    assert digest(server_archive) == SERVER_SHA
    server = base / "server"
    with tarfile.open(server_archive, "r:gz") as tar:
        member = tar.getmember("server")
        assert member.isfile()
        server.write_bytes(tar.extractfile(member).read())
    server.chmod(0o755)
    fixture = base / "fixture"
    fixture.mkdir(mode=0o700)
    log = fixture / "server.log"
    with log.open("wb") as output:
        relay = subprocess.Popen([str(server), "127.0.0.1:0", str(fixture / "fixture.sqlite")],
                                 env={**os.environ, "AIC_TEST_OWNER_TOKEN": "synthetic-test-owner-" + "x"*48},
                                 stdout=output, stderr=subprocess.STDOUT)
    try:
        port = None
        for _ in range(200):
            body = log.read_text()
            m = re.search(r"127\.0\.0\.1:(\d+)", body)
            if m:
                port = int(m.group(1))
                break
            assert relay.poll() is None, body
            time.sleep(.05)
        assert port and port > 0, log.read_text()
        h = home("pair")
        rc, out = invoke(h, ["--relay", f"http://127.0.0.1:{port}", "--name", "synthetic-online-install"],
                         answer="install", want="Pairing code:")
        assert "Installed verified agent" in out, out
        prefix = h / ".local/share/ai-commander"
        assert (prefix / "agent").is_file() and (h / "aic-allowed").is_dir()
        assert (prefix / "agent").stat().st_uid == account.pw_uid
        assert (prefix / "agent").stat().st_mode & 0o111
        h=home("short-pair")
        chosen=h/"projects";chosen.mkdir();os.chown(chosen,account.pw_uid,account.pw_gid)
        prompts=[("Authorized directory: ",str(chosen)),("Type read-only or read-write: ","read-only"),("Exact allowed command (empty to finish): ","")]
        rc,out=invoke(h,command=SHORT_COMMAND,answer="install",answers=prompts,want="Pairing code:",
                      extra={**short_env,"AIC_SHORT_MODE":"isolated","AIC_BOOTSTRAP_RELAY":f"http://127.0.0.1:{port}"})
        assert "Installed verified agent" in out,out
        short_prefix=h/".local/share/ai-commander"
        assert (short_prefix/"agent").is_file() and chosen.is_dir() and not (h/"aic-allowed").exists()
        cfg=json.loads((short_prefix/"launch.json").read_text())
        assert cfg["root"]==str(chosen) and not cfg["allow_write"] and cfg["commands"]==[]
        assert digest(short_prefix/"agent")==digest(prefix/"agent")
        assert (short_prefix/"agent").stat().st_uid==account.pw_uid
        print("PASS exact current direct pipeline, user-selected scope, actual published package install, isolated pairing prompt")
        print("PASS actual public release download, nonroot install and isolated foreground pairing; checksum/root/existing/cancel failures")
    finally:
        relay.terminate()
        try:
            relay.wait(timeout=8)
        except subprocess.TimeoutExpired:
            relay.kill()
            relay.wait()
        outer.shutdown()
        outer.server_close()
