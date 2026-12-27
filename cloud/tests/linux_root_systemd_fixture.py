#!/usr/bin/env python3
"""Optional actual transient Linux-root systemd demand-start proof in a disposable VM.

Called only from a genuine synthetic signed-owner/OIDC loopback test after
an explicitly root-consented native device has been paired and stopped.
Never run this on the runner host or a real server. A separate VM bootstrap
must create a private nonce marker and isolated network namespace.
No public service, persistent boot enable, host-network access or fake
systemd manager. The actual wrapper has a separate package/prompt proof.
"""
import hashlib
import json
import os
import pathlib
import pwd
import grp
import re
import subprocess
import socket
import tempfile
import time
import uuid

READY = b"Verified native OS-user runtime ready (foreground session)."
STOPPED = b"runtime stopped by owner"
SYSTEMCTL = "/usr/bin/systemctl"
SYSTEMD_RUN = "/usr/bin/systemd-run"


def execute(prefix, issuer, ca_cert, device_id, sentinel_path, online, disconnect, selected_read, check):
    """selected_read(device_id, absolute_path) returns exact synthetic file content."""
    nonce = os.environ.get("AIC_TEST_ROOT_VM_NONCE", "")
    assert re.fullmatch(r"[0-9a-f]{32}", nonce), "explicit disposable VM fixture required"
    uid, gid = os.geteuid(), os.getegid()
    assert uid == os.getuid() == gid == os.getgid() == 0
    assert subprocess.run(["/usr/bin/systemd-detect-virt", "--vm", "--quiet"],
                          capture_output=True, timeout=5).returncode == 0, "disposable VM required"
    marker = pathlib.Path("/run/aic-disposable-root-proof")
    m = marker.lstat()
    assert marker.is_file() and not marker.is_symlink() and m.st_uid == 0 and m.st_mode & 0o777 == 0o600 and m.st_nlink == 1
    assert marker.read_text() == nonce + "\n", "disposable VM bootstrap nonce mismatch"
    assert re.fullmatch(r"https://localhost:[0-9]+", issuer), "synthetic named TLS issuer only"
    prefix = pathlib.Path(prefix).resolve()
    ca = pathlib.Path(ca_cert).resolve()
    temp = pathlib.Path('/run/aic-root-proof-' + nonce).resolve()
    assert temp.is_dir() and temp.stat().st_uid == 0 and temp.stat().st_mode & 0o777 == 0o700
    assert prefix.is_relative_to(temp) and ca.is_relative_to(temp)
    assert prefix.is_dir() and prefix.stat().st_uid == uid and ca.is_file()
    sentinel = pathlib.Path(sentinel_path)
    assert sentinel.is_absolute() and sentinel == sentinel.resolve() and sentinel.is_relative_to(temp)
    assert not sentinel.is_relative_to(prefix)
    sm = sentinel.lstat()
    assert sentinel.is_file() and not sentinel.is_symlink() and sm.st_uid == 0 and sm.st_mode & 0o777 == 0o600 and sm.st_nlink == 1
    expected = "aic-root-proof:" + nonce + "\n"
    assert sentinel.read_text() == expected, "only synthetic nonce sentinel may be queried"
    native = prefix / "agent"
    launch = prefix / "launch.json"
    pair = prefix / "os-user-pair.json"
    assert {p.name for p in prefix.iterdir()} == {"agent", "launch.json", "os-user-pair.json"}
    receipt = json.loads(pair.read_bytes())
    config = json.loads(launch.read_bytes())
    assert receipt["device_id"] == device_id and receipt["local_receipt"] == config["os_user_grant"]
    assert config["version"] == 4 and config["os_user_grant"]["relay_origin"] == issuer
    assert config["os_user_grant"]["access_mode"] == "linux-root"
    assert receipt["access_grant"]["mode"] == "full_linux_root_v1"
    assert config["os_user_grant"]["consent_subject"] == "uid:" + str(uid)
    token = receipt["device_token"].encode()
    assert not online(device_id), "device must be offline before actual systemd fixture"

    # Refuse to silently replace actual systemd with a fake manager.
    assert pathlib.Path("/proc/1/comm").read_text().strip() == "systemd", "runner does not have systemd PID1"
    for path in (SYSTEMCTL, SYSTEMD_RUN):
        assert pathlib.Path(path).is_file(), "actual systemd tool unavailable"
    netns = pathlib.Path(f"/proc/{os.getpid()}/ns/net")
    own_ns = os.readlink(netns)
    assert {name for _, name in socket.if_nameindex()} == {'lo'}, 'root proof must have loopback-only network namespace'
    # The caller must have isolated this fixture from the host network.
    host_ns=subprocess.run(["/usr/bin/readlink","/proc/1/ns/net"],capture_output=True,timeout=5)
    assert host_ns.returncode==0 and own_ns!=host_ns.stdout.decode().strip(), "systemd proof requires isolated network namespace"

    def snapshot():
        result = {}
        for p in (native, launch, pair):
            m = p.stat()
            result[p.name] = (hashlib.sha256(p.read_bytes()).hexdigest(), m.st_dev, m.st_ino, m.st_mode, m.st_uid, m.st_mtime_ns, m.st_nlink)
        return result
    before = snapshot()
    name = "aic-native-systemd-proof-" + uuid.uuid4().hex + ".service"

    def root_command(args, timeout=10):
        return subprocess.run(args, capture_output=True, timeout=timeout)
    def properties():
        fields=("LoadState","ActiveState","MainPID","User","Group","Restart","UMask","NoNewPrivileges","KillMode","ExecMainStatus","NetworkNamespacePath")
        r = root_command([SYSTEMCTL,"show",name,*["--property="+p for p in fields]])
        values = dict(line.split("=",1) for line in r.stdout.decode(errors="replace").splitlines() if "=" in line)
        assert r.returncode == 0 or values.get("LoadState") == "not-found", "actual unit query failed"
        return values
    assert properties().get("LoadState") == "not-found", "synthetic unit unexpectedly exists"

    with tempfile.TemporaryDirectory(prefix="aic-actual-root-systemd-", dir=temp) as td:
        log=pathlib.Path(td)/"native.log"
        log.touch(mode=0o600)
        # Exactly the wrapper's execution identity/command/restart/cleanup
        # properties, plus fixture-only CA, isolated network and output log.
        args=[SYSTEMD_RUN,"--wait","--unit="+name,
              "--property=Type=simple","--property=User="+str(uid),"--property=Group="+str(gid),
              "--property=Restart=no","--property=UMask=0077","--property=NoNewPrivileges=true",
              "--property=KillMode=control-group","--property=TimeoutStopSec=30",
              "--property=NetworkNamespacePath="+str(netns),
              "--property=StandardOutput=append:"+str(log),"--property=StandardError=append:"+str(log),
              "--setenv=AIC_TLS_CA="+str(ca),
              str(native),"remote","--resume-os-user","--prefix",str(prefix)]
        waiter=None
        def transcript():
            raw=log.read_bytes()
            assert len(raw)<=8192 and token not in raw,"unsafe synthetic service transcript"
            return raw
        def wait(predicate,label,seconds=40):
            deadline=time.monotonic()+seconds
            while not predicate():
                assert time.monotonic()<deadline,label
                time.sleep(.05)
            check(label,True)
        try:
            waiter=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            wait(lambda:waiter.poll() is None and properties().get("LoadState")=="loaded",
                 "actual systemd transient Linux-root unit accepted")
            wait(lambda: waiter.poll() is None and READY in transcript() and online(device_id),
                 "actual systemd native foreground reached ReadyAck and signed owner sees online")
            p=properties()
            pid=int(p["MainPID"])
            check("actual systemd unit has exact root UID/GID and no automatic restart",
                  pid>0 and p["ActiveState"]=="active" and p["User"] in (str(uid),pwd.getpwuid(uid).pw_name) and p["Group"] in (str(gid),grp.getgrgid(gid).gr_name)
                  and p["Restart"]=="no" and p["UMask"]=="0077" and p["NoNewPrivileges"]=="yes"
                  and p["KillMode"]=="control-group" and p["NetworkNamespacePath"]==str(netns))
            proc=pathlib.Path("/proc")/str(pid)
            ids={line.split(":",1)[0]:line.split(":",1)[1].split() for line in (proc/"status").read_text().splitlines() if line.startswith(("Uid:","Gid:"))}
            cmd=(proc/"cmdline").read_bytes().split(b"\0")
            check("actual systemd MainPID is exact installed executable and isolated root account",
                  (proc/"exe").resolve()==native and os.readlink(proc/"ns/net")==own_ns
                  and all(int(x)==uid for x in ids["Uid"]) and all(int(x)==gid for x in ids["Gid"])
                  and cmd==[os.fsencode(native),b"remote",b"--resume-os-user",b"--prefix",os.fsencode(prefix),b""])
            check("actual root systemd native device serves selected OAuth client on synthetic root-only sentinel",selected_read(device_id, str(sentinel)) == expected)
            disconnect(device_id)
            wait(lambda:not online(device_id) and STOPPED in transcript() and
                         properties().get("ActiveState") in ("inactive","failed"),
                 "actual signed owner disconnect stops native systemd unit without restart",20)
            service_output,_=waiter.communicate(timeout=20)
            latest=properties()
            check("actual systemd native process exited cleanly and same private receipt retained",
                  waiter.returncode==0 and len(service_output)<=8192 and token not in service_output
                  and latest.get("MainPID","0")=="0"
                  and transcript().count(READY)==1 and b"Native runtime reconnecting" not in transcript()
                  and snapshot()==before and not online(device_id))
        finally:
            if waiter is not None:
                # Only the fixture's generated transient unit, never a
                # production or pre-existing service. No enable/boot action.
                root_command([SYSTEMCTL,"stop",name],timeout=40)
                root_command([SYSTEMCTL,"reset-failed",name])
                if waiter.poll() is None:
                    waiter.communicate(timeout=15)
                state=properties()
                assert state.get("ActiveState") in ("inactive","failed"),"synthetic unit still running"
        print("PASS actual disposable Linux-root systemd demand-start, not reboot/boot enable",flush=True)
