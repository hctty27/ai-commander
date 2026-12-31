#!/usr/bin/env python3
"""Synthetic package/provenance regression; no production key or publication."""
import hashlib
import io
import tarfile
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from release import ROOT, RELEASE_ORIGIN, numbers, sequence


def cmd(*args, env=None, cwd=None, fail=False):
    result = subprocess.run(args, env=env, cwd=cwd, text=True, capture_output=True)
    assert (result.returncode != 0) == fail, (args, result.stdout, result.stderr)
    return result.stdout.strip()


def py(path, *args, **kw):
    return cmd(sys.executable, str(ROOT / path), *map(str, args), **kw)


def write(root, path, text):
    p = root / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def elf(tag):
    data = bytearray(256)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", data, 18, 0x3e)
    data[128:128+len(tag)] = tag.encode()
    return data


def pe(tag, subsystem):
    data = bytearray(512)
    data[:2] = b"MZ"
    off = 64
    struct.pack_into("<I", data, 0x3c, off)
    data[off:off+4] = b"PE\0\0"
    struct.pack_into("<H", data, off+4, 0x8664)
    struct.pack_into("<H", data, off+24, 0x20b)
    struct.pack_into("<H", data, off+24+68, subsystem)
    data[256:256+len(tag)] = tag.encode()
    return data



def test_linux_receipt_order(installer, temp):
    """Run the actual generated, independent installer preflight on receipt fixtures."""
    script = installer.decode()
    start = script.index("    bytes=$(LC_ALL=C awk '")
    end = script.index("    [ \"$bytes\" = \"$(stat", start)
    verifier = "fail() { exit 1; }\n" + script[start:end] + '\n[ "$bytes" = "$(stat -c %s "$receipt")" ]\n'
    digest = "a" * 64
    old_digest = "f3a635995410c4e1701c9764a8f921d485f6eef19e72da557909e7017ee49b52"
    for uid, schema, profile in (("0", "4", "linux-root"), ("1001", "3", "os-user")):
        grant = {"access_mode": profile, "consent_version": 1, "consent_subject": "uid:" + uid,
                 "cwd": "/home/Unicode-目录", "relay_origin": RELEASE_ORIGIN}
        receipt = {"version": int(schema), "relay": RELEASE_ORIGIN + "/", "root": grant["cwd"],
                   "name": "fixture-host", "sha256": digest, "allow_write": False,
                   "allow_remote_https": True, "commands": [], "os_user_grant": grant}
        path = temp / "receipt-order-fixture.json"
        env = dict(os.environ, receipt=str(path), uid=uid, installed_sha=digest, relay=RELEASE_ORIGIN,
                   access_mode=profile, receipt_version=schema, journal_present="0", agent_sha=digest)
        def invoke(raw, fail=False, **overrides):
            path.write_bytes(raw.encode("utf-8"))
            before = path.read_bytes()
            cmd("sh", "-c", verifier, env=dict(env, **overrides), fail=fail)
            assert path.read_bytes() == before
        serialize = lambda obj, **kw: json.dumps(obj, indent=2, ensure_ascii=False, **kw)
        original = serialize(receipt)
        sorted_receipt = serialize(receipt, sort_keys=True)
        invoke(original)
        invoke(sorted_receipt)
        reordered = dict(reversed(list(receipt.items())))
        reordered["os_user_grant"] = dict(reversed(list(grant.items())))
        invoke(serialize(reordered))
        for k, v in (("version", 99), ("sha256", old_digest), ("allow_write", True),
                     ("allow_remote_https", False), ("commands", ["bad"]), ("extra", True)):
            invoke(serialize(dict(receipt, **{k: v}), sort_keys=True), fail=True)
        for k, v in (("consent_subject", "uid:999"), ("cwd", "/other"), ("access_mode", "unknown")):
            invoke(serialize(dict(receipt, os_user_grant=dict(grant, **{k: v})), sort_keys=True), fail=True)
        invoke(original.replace('  "version": ', '  "version": 3,\n  "version": '), fail=True)
        invoke(sorted_receipt.replace('  "allow_remote_https": true,', '  "allow_remote_https": true'), fail=True)
        invoke(sorted_receipt.replace('  "commands": [],', '  "commands": [],,'), fail=True)
        invoke(sorted_receipt + "\n", fail=True)
        # Journal recovery accepts only exact known historic hash, and only
        # with the running image equal to the intended target.
        recovery = serialize(dict(receipt, sha256=old_digest), sort_keys=True)
        invoke(recovery, journal_present="1")
        invoke(recovery, fail=True, journal_present="1", agent_sha="b" * 64)
        invoke(serialize(dict(receipt, sha256="c" * 64), sort_keys=True), fail=True, journal_present="1")
    print("PASS Linux receipt preflight: root/ordinary, original/sorted/reordered and invalid fixtures")


def test_linux_idle_stop_renderer(installer, historical, temp):
    """Exercise the actual generated stop function, without touching systemd."""
    script = installer.decode("utf-8")
    old = historical.decode("utf-8")
    begin = script.index("stop_existing_gracefully() {")
    end = script.index("confirm_local_operation() {", begin)
    stop = script[begin:end]
    assert "--stop-if-idle" in stop and "systemctl kill" not in stop and "SIGKILL" not in stop
    assert "systemctl kill --signal=SIGTERM --kill-who=main" in old
    assert "--stop-if-idle" not in old
    # An already active service still records was_running before stop; only
    # the successful paired upgrade branch restarts that same verified unit.
    assert 'was_running=1' in script and 'if [ "$was_running" = 1 ]; then\n            stop_existing_gracefully || fail' in script
    paired = script[script.index("'Verified OS-user pairing status: paired.')"):script.index("'Verified OS-user pairing status: revoked.'")]
    old_paired = old[old.index("'Verified OS-user pairing status: paired.')"):old.index("'Verified OS-user pairing status: revoked.'")]
    assert paired == old_paired and 'start_existing_verified || fail' in paired
    prefix = temp / "synthetic prefix"
    prefix.mkdir()
    installed = prefix / "agent"
    installed.write_text("""#!/bin/sh
set -eu
[ "$#" = 8 ] && [ "$1" = remote ] && [ "$2" = --stop-if-idle ] &&
[ "$3" = --prefix ] && [ "$4" = "$prefix" ] && [ "$5" = --pid ] &&
[ "$6" = 4321 ] && [ "$7" = --start-ticks ] && [ "$8" = 99 ]
printf '%s\\n' helper >"$called"
case "$mode" in
  busy) printf '%s\\n' 'AI Commander is busy; no stop requested.' >&2; exit 1;;
  legacy) printf '%s\\n' 'unsupported old agent operation' >&2; exit 1;;
  wrong-marker) printf '%s\\n' 'not a verified idle stop'; exit 0;;
  accepted) : >"$stopped"; printf '%s\\n' 'Verified local runtime idle stop accepted.';;
  *) exit 99;;
esac
""")
    installed.chmod(0o700)
    stopped, called, forbidden, task = (temp / x for x in ("idle-stopped", "idle-called", "idle-forbidden", "task-sentinel"))
    task.write_bytes(b"synthetic owned active task")
    original = installed.read_bytes()
    harness = """
verify_existing_unit() { return 0; }
existing_stopped() { [ -f "$stopped" ]; }
existing_pid() { printf '%s\\n' 4321; }
proc_stamp() { [ "$1" = 4321 ] && printf '%s\\n' 99; }
systemctl() {
    case "$*" in
      'is-active --quiet ai-commander.service') [ ! -f "$stopped" ];;
      'show -p MainPID ai-commander.service')
         if [ -f "$stopped" ]; then printf '%s\\n' MainPID=0; else printf '%s\\n' MainPID=4321; fi;;
      *) : >"$forbidden"; return 99;;
    esac
}
admin() { : >"$forbidden"; return 99; }
timeout() {
    [ "$1" = --foreground ] && [ "$2" = --signal=TERM ] && [ "$3" = 8s ] || return 99
    shift 3
    "$@"
}
sleep() { return 0; }
""" + stop + "\nstop_existing_gracefully\n"
    for mode in ("busy", "legacy", "wrong-marker", "accepted", "already-stopped"):
        for path in (stopped, called, forbidden):
            path.unlink(missing_ok=True)
        if mode == "already-stopped":
            stopped.touch()
        env = dict(os.environ, prefix=str(prefix), installed=str(installed), mode=mode,
                   stopped=str(stopped), called=str(called), forbidden=str(forbidden))
        cmd("sh", "-c", harness, env=env, fail=mode not in ("accepted", "already-stopped"))
        assert called.exists() == (mode != "already-stopped"), mode
        assert stopped.exists() == (mode in ("accepted", "already-stopped")), mode
        assert not forbidden.exists() and installed.read_bytes() == original and task.read_bytes() == b"synthetic owned active task", mode
    print("PASS future generated Linux idle-stop: Busy/old/invalid decision retain active task, exact accepted/already-stopped only, no service signal fallback")


def test_windows_active_task_warning():
    from build_release_channel import pin, render_windows
    artifact={name:pin(("fixture "+name).encode()) for name in ("archive","agent","tray","boot_helper")}
    old=[("v0.3.0","11"*32,1024,"22"*32,1024,True)]
    historical,_=render_windows("v0.4.2",artifact,"ab"*20,old)
    current,repair=render_windows("v0.4.3",artifact,"ab"*20,old)
    for raw in (current,repair):
        text=raw.decode()
        confirm=text.split("function ConfirmLocalOperation",1)[1].split("$approved = @{",1)[0]
        assert confirm.count("Read-Host")==1
        assert "Existing active tasks may be interrupted" in confirm
        assert "可能中断正在执行的任务" in confirm
        assert "$operation -ceq 'INSTALL'){''}" in confirm
        assert "$answer -cnotin @('y','Y')" in confirm
        assert "Manual setup cannot independently verify that tasks are idle" in text
        assert "Use tray Exit first" in text
        assert text.index("Manual setup cannot independently verify")<text.rindex("ConfirmLocalOperation $operation")<text.rindex("StopApprovedTrayAfterConsent")
        assert "Exact compatible tray stops safely only after confirmation" not in text
    assert b"Manual setup cannot independently verify" not in historical
    assert b"Existing active tasks may be interrupted" not in historical
    print("PASS future Windows manual installer active-task warning and one explicit local confirmation; historical rendering unchanged")


def test_owner_managed_disclosure():
    from build_release_channel import LINUX_LEGACY, pin, render_linux, render_windows
    linux_artifact={name:pin(("fixture "+name).encode()) for name in ("archive","agent")}
    linux_old=render_linux("v0.5.1",linux_artifact,LINUX_LEGACY)
    linux_new=render_linux("v0.5.2",linux_artifact,LINUX_LEGACY)
    notice=b"The paired Cloud owner may share this device"
    assert notice not in linux_old and notice in linux_new
    assert "无需再次本机确认".encode() in linux_new and b"UID 0 means machine-wide root access" in linux_new
    with tempfile.TemporaryDirectory() as td:
        path=Path(td)/"future-sharing.sh"
        path.write_bytes(linux_new)
        cmd("sh","-n",path)
    windows_artifact={name:pin(("fixture "+name).encode()) for name in ("archive","agent","tray","boot_helper")}
    old=[("v0.3.0","11"*32,1024,"22"*32,1024,True)]
    old_windows,_=render_windows("v0.5.0",windows_artifact,"ab"*20,old)
    windows,repair=render_windows("v0.5.1",windows_artifact,"ab"*20,old)
    assert notice not in old_windows
    for raw in (windows,repair):
        assert notice in raw and "无需本机再次确认".encode() in raw
        assert raw.index(notice)<raw.rindex(b"ConfirmLocalOperation $operation")
    print("PASS owner-managed sharing disclosure only in future signed installers; previous bytes preserved")


def main():
    from build_release_channel import LINUX_LEGACY, pin, render_linux
    test_windows_active_task_warning()
    test_owner_managed_disclosure()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        artifact={"archive":pin(b"fixture archive"),"agent":pin(b"fixture agent")}
        installer=render_linux("v0.3.11",artifact,LINUX_LEGACY)
        # This is the exact old v0.3.8/v0.3.10 native parser shape gate.
        assert installer.startswith(b"#!/bin/sh\n") and installer.endswith(b")\n") and b"\0" not in installer
        assert installer.decode("utf-8").endswith(")\n")
        shell=root/"linux.sh";shell.write_bytes(installer)
        cmd("sh","-n",shell)
        test_linux_receipt_order(installer,root)
        future=render_linux("v0.4.3",artifact,LINUX_LEGACY)
        shell.write_bytes(future)
        cmd("sh","-n",shell)
        test_linux_idle_stop_renderer(future,installer,root)


if __name__ == "__main__":
    main()
