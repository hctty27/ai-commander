#!/usr/bin/env python3
"""Disposable full-system VM boot proof; synthetic guest-only administrator fixture."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

FIXTURE = Path("/opt/aic-boot-fixture")
PROOF = Path("/var/lib/aic-boot-proof")
RELAY_HOME = Path("/var/lib/aic-boot-relay")
ROOT = Path("/home/aicdev/allowed")
PREFIX = Path("/home/aicdev/device")
CRED = PREFIX / "state" / "credential.json"
UNIT = Path("/etc/systemd/system/ai-commander.service")
OBS = Path("/etc/systemd/system/aic-boot-observer.service")
OBS_TIMER = Path("/etc/systemd/system/aic-boot-observer.timer")
WATCH = Path("/etc/systemd/system/aic-boot-watchdog.service")
WATCH_TIMER = Path("/etc/systemd/system/aic-boot-watchdog.timer")
RELAY = Path("/etc/systemd/system/aic-boot-relay.service")
RELAY_ENV = Path("/etc/aic-boot-relay.env")
STATE = PROOF / "expected.json"
NAME = "boot-fixture"
BASE = "http://127.0.0.1:8765/"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
session = None
protocol = "2025-11-25"
seq = 0

def emit(message):
    # Linux ttyS0 is also the kernel/getty console. A separate unclaimed
    # serial device keeps proof observable without systemd tty ownership.
    print(message, flush=True)
    fd = os.open("/dev/ttyS1", os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        data = (message + "\n").encode()
        assert os.write(fd, data) == len(data), "short proof serial write"
    finally:
        os.close(fd)

def check(label, condition):
    assert condition, label
    emit("AIC-BOOT PASS " + label)

def run(*args, must=True, **kwargs):
    p = subprocess.run([str(a) for a in args], text=True, capture_output=True,
                       timeout=90, **kwargs)
    if must and p.returncode:
        raise AssertionError(f"{args[0]} failed: {p.returncode}: {p.stderr[-2000:]}")
    return p

def wait(f, timeout=90):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        v = f()
        if v:
            return v
        time.sleep(.25)
    raise AssertionError("timeout waiting for fixture state")

def write_new(path, text, mode=0o644):
    # Administrator fixture writes only fixed synthetic paths on the VM.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())

def save_state(value):
    temp = PROOF / "expected.next"
    write_new(temp, json.dumps(value) + "\n", 0o600)
    temp.replace(STATE)
    fd = os.open(PROOF, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()

def fixture_token():
    return RELAY_ENV.read_text().strip().split("=", 1)[1]

def req(path, body=None, mcp=False):
    headers = {"Content-Type": "application/json",
               "Authorization": "Bearer " + fixture_token()}
    if mcp:
        headers["Accept"] = "application/json, text/event-stream"
        if session:
            headers["Mcp-Session-Id"] = session
        if body.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = protocol
    request = urllib.request.Request(BASE.rstrip("/") + path,
        data=None if body is None else json.dumps(body).encode(), headers=headers)
    try:
        response = opener.open(request, timeout=5)
    except urllib.error.HTTPError as e:
        response = e
    with response:
        raw = response.read().decode()
        if raw.startswith(("event:", "data:")):
            vals = [json.loads(x[5:].strip()) for x in raw.splitlines()
                    if x.startswith("data:")]
            body = next((v for v in reversed(vals) if "result" in v or "error" in v), {})
        else:
            body = json.loads(raw) if raw else {}
        return response.status, body, response.headers

def devices():
    try:
        status, body, _ = req("/devices")
        if status == 200 and isinstance(body, list):
            return body
    except (OSError, urllib.error.URLError):
        pass
    return None

def online(device):
    return any(d["id"] == device and d["status"] == "online"
               for d in (devices() or []))

def offline(device):
    ds = devices()
    return ds is not None and not any(d["id"] == device and d["status"] == "online"
                                     for d in ds)

def rpc(method, params):
    global seq, session, protocol
    seq += 1
    status, body, headers = req("/mcp",
        {"jsonrpc": "2.0", "id": seq, "method": method, "params": params}, mcp=True)
    assert status == 200 and "result" in body, (status, body)
    if headers.get("Mcp-Session-Id"):
        session = headers["Mcp-Session-Id"]
    if method == "initialize":
        protocol = body["result"]["protocolVersion"]
    return body["result"]

def init():
    global session, protocol
    session = None
    protocol = "2025-11-25"
    rpc("initialize", {"protocolVersion": protocol, "capabilities": {},
        "clientInfo": {"name": "boot-fixture", "version": "1"}})
    req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)

def call(name, args):
    result = rpc("tools/call", {"name": name, "arguments": args})
    cid = result.get("structuredContent", {}).get("call_id")
    if cid and name != "get_tool_result":
        return wait(lambda: rpc("tools/call", {"name": "get_tool_result",
            "arguments": {"call_id": cid}})["structuredContent"].get("result"))
    return result

def account_kwargs():
    a = pwd.getpwnam("aicdev")
    assert a.pw_uid != 0 and a.pw_gid != 0
    return {"user": a.pw_uid, "group": a.pw_gid, "extra_groups": [],
            "env": {"HOME": a.pw_dir, "USER": a.pw_name,
                    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}}

def manager():
    check("real systemd PID1 on full Ubuntu VM",
          Path("/proc/1/comm").read_text().strip() == "systemd"
          and 'VERSION_ID="22.04"' in Path("/etc/os-release").read_text())
    sessions = run("loginctl", "list-sessions", "--no-legend").stdout
    check("no dedicated account login session", "aicdev" not in sessions)

def prop(key):
    return run("systemctl", "show", "ai-commander.service", "-p", key, "--value").stdout.strip()

def service_identity(device, cred_hash):
    wait(lambda: online(device))
    a = pwd.getpwnam("aicdev")
    pid = int(prop("MainPID"))
    check("actual systemd active PID", pid > 1 and prop("ActiveState") == "active")
    status = Path(f"/proc/{pid}/status").read_text()
    uid = re.search(r"^Uid:\s+(.*)$", status, re.M).group(1).split()
    gid = re.search(r"^Gid:\s+(.*)$", status, re.M).group(1).split()
    check("actual agent uid/gid nonroot, no privilege gain",
          uid == [str(a.pw_uid)] * 4 and gid == [str(a.pw_gid)] * 4
          and re.search(r"^NoNewPrivs:\s+1$", status, re.M))
    check("matching saved credential and executable",
          digest(CRED) == cred_hash
          and Path(f"/proc/{pid}/exe").resolve() == PREFIX / "agent")
    check("actual persistent unit is resume-only and not auto-restart",
          "remote --resume-only --prefix" in prop("ExecStart")
          and prop("Restart") == "no")
    init()
    check("real authenticated MCP read",
          call("read_file", {"deviceId": device, "path": "fixture.txt"})["content"][0]["text"].endswith("one\ntwo"))
    check("unchanged local policy", call("write_file", {"deviceId": device,
          "path": "denied.txt", "content": "bad"}).get("isError")
          and not (ROOT / "denied.txt").exists()
          and call("start_process", {"deviceId": device, "command": "echo denied"}).get("isError"))

def setup():
    manager()
    assert not STATE.exists() and not UNIT.exists()
    PROOF.mkdir(mode=0o700)
    run("useradd", "-U", "-m", "-d", "/home/aicdev", "-s", "/usr/sbin/nologin", "aicdev")
    run("useradd", "-U", "-M", "-d", str(RELAY_HOME), "-s", "/usr/sbin/nologin", "aicrelay")
    r = pwd.getpwnam("aicrelay")
    RELAY_HOME.mkdir(mode=0o700)
    os.chown(RELAY_HOME, r.pw_uid, r.pw_gid)
    a = pwd.getpwnam("aicdev")
    ROOT.mkdir(mode=0o700)
    os.chown(ROOT, a.pw_uid, a.pw_gid)
    fixture = ROOT / "fixture.txt"
    write_new(fixture, "one\ntwo\n", 0o600)
    os.chown(fixture, a.pw_uid, a.pw_gid)
    # Random synthetic token generated only in isolated guest, never logged.
    write_new(RELAY_ENV, "AIC_TEST_OWNER_TOKEN=" + secrets.token_urlsafe(32) + "\n", 0o600)
    write_new(RELAY, f"""[Unit]
Description=Isolated boot proof local relay fixture
[Service]
User={r.pw_uid}
Group={r.pw_gid}
EnvironmentFile={RELAY_ENV}
ExecStart={FIXTURE}/server 127.0.0.1:8765 {RELAY_HOME}/relay.db
NoNewPrivileges=true
Restart=no
[Install]
WantedBy=multi-user.target
""")
    write_new(OBS, f"""[Unit]
Description=Disposable VM boot proof observer (fixture only)
Wants=systemd-logind.service
After=dbus.service systemd-logind.service network-online.target aic-boot-relay.service ai-commander.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {FIXTURE}/systemd_boot_guest.py observe
TimeoutStartSec=180
StandardOutput=journal
StandardError=journal
""")
    # Start the observer after normal boot jobs; not a multi-user target
    # dependency. It must never compete for the serial getty's terminal.
    write_new(OBS_TIMER, """[Unit]
Description=Disposable VM boot observer trigger (fixture only)
[Timer]
OnBootSec=100s
AccuracySec=1s
Unit=aic-boot-observer.service
[Install]
WantedBy=timers.target
""")
    # A bounded diagnostic on any stuck observer; never just wait for host timeout.
    write_new(WATCH, f"""[Unit]
Description=Disposable VM boot observer watchdog (fixture only)
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {FIXTURE}/systemd_boot_guest.py watchdog
TimeoutStartSec=60
StandardOutput=journal
StandardError=journal
""")
    write_new(WATCH_TIMER, """[Unit]
Description=Disposable VM boot proof deadline (fixture only)
[Timer]
OnBootSec=330s
AccuracySec=1s
Unit=aic-boot-watchdog.service
[Install]
WantedBy=timers.target
""")
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", "aic-boot-relay.service")
    wait(lambda: devices() is not None)
    expected_digest = (FIXTURE / "AGENT-SHA256").read_text().split()[0]
    check("same-run verified static agent digest", digest(FIXTURE / "agent") == expected_digest)
    result = run(FIXTURE / "agent", "install", "--prefix", PREFIX, "--sha256",
                 expected_digest, "--relay", BASE, "--root", ROOT, "--name", NAME,
                 **account_kwargs())
    check("verified install remains stopped and unpaired",
          "No device was started" in result.stdout and not CRED.exists())
    # Pair explicitly in foreground as the dedicated account, without a login.
    path = PROOF / "foreground.log"
    with path.open("w") as log:
        agent = subprocess.Popen([str(PREFIX / "agent"), "remote"], stdout=log,
            stderr=subprocess.STDOUT, start_new_session=True, **account_kwargs())
        try:
            match = wait(lambda: re.search(r"Pairing code: ([A-Z0-9]+)", path.read_text()))
            check("explicit foreground pairing approved by local fixture owner",
                  req("/device/approve", {"user_code": match.group(1)})[0] == 200)
            wait(lambda: "Device ready" in path.read_text())
            device = next(d["id"] for d in devices() if d["device_name"] == NAME)
            wait(lambda: online(device))
        finally:
            agent.terminate()
            agent.wait(timeout=15)
    wait(lambda: offline(device))
    cred_hash = digest(CRED)
    check("foreground stopped and saved credential retained", agent.returncode == 0 and CRED.exists())
    generated = run(PREFIX / "agent", "service", "--system", **account_kwargs()).stdout
    assert "remote --resume-only" in generated and f"User={a.pw_uid}\nGroup={a.pw_gid}\n" in generated
    write_new(UNIT, generated)
    run("systemd-analyze", "verify", UNIT)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "ai-commander.service")
    run("systemctl", "start", "ai-commander.service")
    service_identity(device, cred_hash)
    save_state({"stage": 2, "boot": boot_id(), "device": device, "credential": cred_hash})
    run("systemctl", "enable", "aic-boot-observer.timer", "aic-boot-watchdog.timer")
    emit("AIC-BOOT FIRST ACTIVATION COMPLETE")
    run("systemctl", "--no-block", "reboot")

def observe():
    emit("AIC-BOOT OBSERVER ENTERED")
    manager()
    expected = json.loads(STATE.read_text())
    check("genuine reboot changed kernel boot ID", boot_id() != expected["boot"])
    device = expected["device"]
    cred_hash = expected["credential"]
    wait(lambda: devices() is not None)
    if expected["stage"] == 2:
        check("systemd boot enabled without login",
              run("systemctl", "is-enabled", "ai-commander.service").stdout.strip() == "enabled")
        service_identity(device, cred_hash)
        check("owner revoked existing boot-connected device",
              req("/device/revoke", {"device_id": device})[0] == 200)
        wait(lambda: prop("ActiveState") in ("inactive", "failed") and offline(device))
        time.sleep(2)
        check("revocation stops service, no auto-restart",
              prop("MainPID") == "0" and prop("NRestarts") == "0")
        run("systemctl", "start", "ai-commander.service", must=False)
        wait(lambda: prop("ActiveState") in ("inactive", "failed") and offline(device))
        logs = run("journalctl", "-u", "ai-commander.service", "--no-pager").stdout
        check("revoked credential refuses reconnection and never pairs",
              "Pairing code:" not in logs and digest(CRED) == cred_hash)
        run("systemctl", "stop", "ai-commander.service")
        run("systemctl", "disable", "ai-commander.service")
        save_state({**expected, "stage": 3, "boot": boot_id()})
        emit("AIC-BOOT REBOOT ACTIVATION AND REVOCATION COMPLETE")
        run("systemctl", "--no-block", "reboot")
    elif expected["stage"] == 3:
        check("disabled boot does not run product",
              run("systemctl", "is-enabled", "ai-commander.service", must=False).stdout.strip() == "disabled"
              and prop("MainPID") == "0" and prop("ActiveState") == "inactive"
              and offline(device) and digest(CRED) == cred_hash)
        emit("AIC-BOOT FULL VM SUCCESS")
        run("systemctl", "--no-block", "poweroff")
    else:
        raise AssertionError("unknown proof stage")

def watchdog():
    emit("AIC-BOOT FAILURE observer deadline reached")
    for name in ("aic-boot-observer.service", "aic-boot-observer.timer",
                 "ai-commander.service", "aic-boot-relay.service", "systemd-logind.service"):
        p = run("systemctl", "show", name, "-p", "LoadState", "-p", "ActiveState",
                "-p", "SubState", "-p", "Result", "-p", "MainPID", "-p", "ExecMainStatus",
                must=False)
        emit("AIC-BOOT DIAGNOSTIC " + name + " " + p.stdout.strip().replace("\n", " "))
    # Deliberately omit auth/credential data, arbitrary service log output.
    run("systemctl", "--no-block", "poweroff")

try:
    assert os.geteuid() == 0 and len(sys.argv) == 2
    {"setup": setup, "observe": observe, "watchdog": watchdog}[sys.argv[1]]()
except BaseException as exc:
    # Do not print credential or arbitrary server response data.
    try:
        emit("AIC-BOOT FAILURE " + type(exc).__name__)
    except Exception:
        print("AIC-BOOT FAILURE proof serial unavailable", flush=True)
    try:
        run("systemctl", "--no-block", "poweroff")
    finally:
        raise
