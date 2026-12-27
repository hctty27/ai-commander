#!/usr/bin/env python3
"""Run as root on a disposable Linux CI runner; tests use real release archives."""
import hashlib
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
JS = (ROOT / "web/dashboard.js").read_text(encoding="utf-8")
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
    root_reject = subprocess.run(["sh", str(script)], capture_output=True, text=True)
    assert root_reject.returncode and "non-root" in root_reject.stderr

    def home(name):
        p = base / name
        p.mkdir(mode=0o700)
        os.chown(p, account.pw_uid, account.pw_gid)
        return p

    def invoke(h, args=(), answer=None, want=None, extra=None, command=None):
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
        deadline = time.monotonic() + 210
        try:
            while time.monotonic() < deadline:
                if select.select([master], [], [], .1)[0]:
                    try:
                        out.extend(os.read(master, 8192))
                    except OSError:
                        break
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
    # The actual versioned HTTP endpoint's unmodified bytes are independently
    # checked by the relay test. Package fetches still use system curl.
    short_bin = base / "short-bin"
    short_bin.mkdir()
    short_curl = short_bin / "curl"
    short_curl.write_text("""#!/bin/sh
case "$*" in
  *https://ai-commander.hcsi.cc/install/v0.1.0-preview.1/linux.sh*)
    case "$AIC_SHORT_MODE" in
      failure) printf '%s\\n' 'touch "$HOME/download-failure-executed"'; exit 22;;
      exact) cat "$AIC_BOOTSTRAP_SOURCE";;
      isolated) printf '%s\\n' 'exec sh "$AIC_BOOTSTRAP_SOURCE" --relay "$AIC_BOOTSTRAP_RELAY" --name synthetic-short-wrapper';;
      *) exit 1;;
    esac;;
  *) exec /usr/bin/curl "$@";;
esac
""")
    short_curl.chmod(0o755)
    short_env={"PATH":str(short_bin)+":/usr/bin:/bin","AIC_BOOTSTRAP_SOURCE":str(script)}
    h=home("short-failed-download")
    rc,out=invoke(h,command=SHORT_COMMAND,extra={**short_env,"AIC_SHORT_MODE":"failure"})
    assert rc and not (h/"download-failure-executed").exists() and not (h/".local").exists(),out
    h=home("short-cancel")
    rc,out=invoke(h,command=SHORT_COMMAND,answer="cancel",extra={**short_env,"AIC_SHORT_MODE":"exact"})
    assert rc and "Cancelled" in out and not (h/".local").exists() and not (h/"aic-allowed").exists(),out
    print("PASS exact short command rejects partial failed response and preserves ordinary-user TTY cancellation")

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
        rc,out=invoke(h,command=SHORT_COMMAND,answer="install",want="Pairing code:",
                      extra={**short_env,"AIC_SHORT_MODE":"isolated","AIC_BOOTSTRAP_RELAY":f"http://127.0.0.1:{port}"})
        assert "Installed verified agent" in out,out
        short_prefix=h/".local/share/ai-commander"
        assert (short_prefix/"agent").is_file() and (h/"aic-allowed").is_dir()
        assert digest(short_prefix/"agent")==digest(prefix/"agent")
        assert (short_prefix/"agent").stat().st_uid==account.pw_uid
        print("PASS exact short command wrapper, actual published package install, isolated foreground pairing")
        print("PASS actual public release download, nonroot install and isolated foreground pairing; checksum/root/existing/cancel failures")
    finally:
        relay.terminate()
        try:
            relay.wait(timeout=8)
        except subprocess.TimeoutExpired:
            relay.kill()
            relay.wait()
