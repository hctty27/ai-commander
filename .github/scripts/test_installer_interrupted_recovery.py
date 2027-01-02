#!/usr/bin/env python3
"""Exercise the generated v0.7.1 interrupted-install paths with synthetic local fixtures.

No actual service, credential, relay, package download or production path is
used. Test the outer orchestration, not native authentication (existing native
compatibility tests cover that). Historical renderer snapshots remain unchanged.
"""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from build_release_channel import render_linux, render_windows, LINUX_LEGACY, WINDOWS_LEGACY


def pin(text):
    raw = text.encode()
    return {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}


def rendered(version):
    linux = {"archive": pin("synthetic archive"), "agent": pin("synthetic agent")}
    windows = dict(linux, tray=pin("synthetic tray"), boot_helper=pin("synthetic helper"))
    return (render_linux(version, linux, LINUX_LEGACY).decode(),
            render_windows(version, windows, "a" * 40, WINDOWS_LEGACY)[0].decode())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def linux_case(src, initial, *, consent=True, conflict=False, marker=False, verify=True, ready=True, drift=False, policy_drift=False):
    # Extract exact generated recovery and common dormant-proof section. The
    # fixture only redirects systemd-path inventory into its disposable tree,
    # suppresses /dev/tty printing, and substitutes native responses. It does
    # not exercise real administrator registration, nor simulate a real grant.
    helper = src[src.index("# An interrupted first installation"):src.index('if [ "$existing" = 1 ]; then\n    make_existing_stage')]
    section = src[src.index("private_exact() {"):src.index("# The already-approved fixed unit")]
    with tempfile.TemporaryDirectory(prefix="aic-interrupted-recovery-fixture-") as td:
        root = Path(td)
        prefix = root / "home/.local/share/ai-commander"
        prefix.mkdir(parents=True, mode=0o700)
        home = root / "home"
        system = root / "systemd"
        system.mkdir()
        native = prefix / "agent"
        receipt = prefix / "launch.json"
        pair = prefix / "os-user-pair.json"
        log = root / "calls.log"
        status = root / "status"
        status.write_text(initial + "\n")
        receipt.write_text("synthetic existing local policy; not an actual consent record")
        receipt.chmod(0o600)
        if initial != "unpaired":
            pair.write_text("synthetic original pair; no credentials")
            pair.chmod(0o600)
        if marker:
            (prefix / "installer-locale").write_text("en\n")
        if conflict:
            (system / "ai-commander.service").symlink_to(system / "absent-target")
        # Each invocation is logged outside the installation directory. Use
        # fixed non-secret markers exclusively in the mock response.
        native.write_text(r'''#!/bin/sh
set -eu
printf '%s\n' "$2" >>"$FIX_LOG"
case "$2" in
 --status-os-user-pair)
    state=$(cat "$FIX_STATUS")
    case "$state" in paired|revoked|unpaired) printf 'Verified OS-user pairing status: %s.\n' "$state";;
      *) exit 1;; esac
    if [ "$FIX_DRIFT" = 1 ]; then printf '%s\n' revoked >"$FIX_STATUS"; fi;;
 --repair-os-user-pair)
    umask 077
    printf '%s\n' 'synthetic newly owner-paired fixture, not a credential' >"$FIX_PAIR"
    printf '%s\n' paired >"$FIX_STATUS";;
 --verify-os-user)
    [ "$FIX_VERIFY" = 1 ] || exit 1
    printf '%s\n' 'Dormant grant verified. Device remains inactive; no tool access was enabled.';;
 --probe-os-user-ready)
    [ "$FIX_READY" = 1 ] || exit 1
    printf '%s\n' 'Verified native OS-user readiness probe completed and stopped.';;
 *) exit 9;;
esac
''')
        native.chmod(0o700)
        fixture_helper = helper.replace("/etc/systemd/system /run/systemd/system /usr/lib/systemd/system /lib/systemd/system", '"$FIX_SYSTEM"').replace(">/dev/tty", ">/dev/null")
        preamble = r'''
set -eu
uid=$(id -u)
prefix=$FIX_PREFIX
home=$FIX_HOME
system=$FIX_SYSTEM
tmp=$FIX_TEMP
existing_dest="$system/ai-commander.service"
locale_path="$prefix/installer-locale"
installed="$prefix/agent"
receipt="$prefix/launch.json"
before_hash=$(sha256sum "$receipt" | awk '{print $1}')
installed_sha=$(sha256sum "$installed" | awk '{print $1}')
agent_sha=$installed_sha
before_receipt=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$receipt")
before_image=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$installed")
journal_present=0
upgrade_needed=0
chinese=0
canonical_directory() { (cd -P "$1" && pwd); }
root_safe_ancestors() { return 0; }
fail() { printf '%s\n' "$*" >&2; exit 1; }
systemctl() {
   case "$3" in
      LoadState) printf 'LoadState=not-found\n';;
      MainPID) printf 'MainPID=0\n';;
      ActiveState) printf 'ActiveState=inactive\n';;
      FragmentPath) printf 'FragmentPath=\n';;
      DropInPaths) printf 'DropInPaths=\n';;
      *) exit 9;;
   esac
   return 1
}
confirm_local_operation() {
    printf '%s\n' consent >>"$FIX_LOG"
    [ "$FIX_CONSENT" = 1 ] || fail "$1"
    if [ "$FIX_POLICY_DRIFT" = 1 ]; then printf '%s\n' changed >>"$receipt"; fi
}
download_package() { fail 'unexpected package download in same-version fixture'; }
'''
        env = {**os.environ, "FIX_PREFIX": str(prefix), "FIX_HOME": str(home),
               "FIX_SYSTEM": str(system), "FIX_TEMP": str(root), "FIX_LOG": str(log),
               "FIX_PAIR": str(pair), "FIX_STATUS": str(status),
               "FIX_CONSENT": str(int(consent)), "FIX_VERIFY": str(int(verify)),
               "FIX_READY": str(int(ready)), "FIX_DRIFT": str(int(drift)), "FIX_POLICY_DRIFT": str(int(policy_drift))}
        original = digest(pair) if pair.exists() else None
        # Stop before real boot code. If a refusal occurred, the marker MUST
        # never appear. Check ordering and exactly which native commands ran.
        result = subprocess.run(["sh"], env=env, text=True, capture_output=True,
                                input=preamble + fixture_helper + "\nrecover_first_install\n" + section + "\nprintf 'would register only after proofs\\n' >>\"$FIX_LOG\"\n")
        calls = log.read_text().splitlines() if log.exists() else []
        current = digest(pair) if pair.exists() else None
        return result, calls, original, current


def linux_tests(src):
    subprocess.run(["sh", "-n"], input=src.encode(), check=True)
    for state in ("paired", "revoked", "unpaired"):
        res, calls, before, after = linux_case(src, state)
        assert res.returncode == 0, (state, res.stderr, calls)
        assert calls.count("consent") == 1 and calls.count("--verify-os-user") == 1
        assert calls.count("--probe-os-user-ready") == 1 and calls[-1] == "would register only after proofs"
        assert calls.index("consent") < calls.index("--verify-os-user") < calls.index("--probe-os-user-ready")
        if state == "paired":
            assert before == after and "--repair-os-user-pair" not in calls
        else:
            assert calls.count("--repair-os-user-pair") == 1 and calls.index("consent") < calls.index("--repair-os-user-pair")
            assert before != after and calls.index("--repair-os-user-pair") < calls.index("--verify-os-user")
    for label, kw in (("unknown", {"initial":"unknown"}), ("cancelled", {"consent":False}),
                      ("edited startup/dangling service", {"conflict":True}), ("completed locale", {"marker":True}),
                      ("grant verify failure", {"verify":False}), ("ready failure", {"ready":False}),
                      ("status changes after consent", {"drift":True}), ("receipt changed after consent", {"policy_drift":True})):
        res, calls, before, after = linux_case(src, kw.pop("initial", "paired"), **kw)
        assert res.returncode != 0 and "would register only after proofs" not in calls, (label, calls, res.stdout, res.stderr)
        assert before == after and "--repair-os-user-pair" not in calls
        if label not in ("grant verify failure", "ready failure"):
            assert "--verify-os-user" not in calls and "--probe-os-user-ready" not in calls, (label, calls)
        if label != "ready failure":
            assert "--probe-os-user-ready" not in calls
    # The fresh/old signed path remains in the same emitted script; it must
    # still use native pairing, verification, probe and no-clobber admin unit.
    assert src.index('remote --pair-os-user') < src.index('verify_output=$(') < src.index('remote --probe-os-user-ready', src.index('verify_output=$(')) < src.index('boot_receipt=$(admin sh -c')
    print("PASS generated Linux recovery: paired/revoked/unpaired paths, consent, status drift, invalid startup/marker, native Verify and probe failure.")


def windows_tests(src):
    # Actual Windows PowerShell 5 parser and an isolated file inventory
    # fixture using the exact generated function. No Windows task, startup
    # directory, native agent, credentials or real account are touched.
    ps = shutil.which("powershell.exe") or shutil.which("powershell")
    assert ps, "Windows PowerShell required"
    with tempfile.TemporaryDirectory(prefix="aic-first-install-win-fixture-") as td:
        root = Path(td)
        rendered_file = root / "installer.ps1"
        rendered_file.write_text(src, encoding="utf-8-sig")
        helper = src[src.index("function RecoveryPathPresent("):src.index("$existing=Test-Path -LiteralPath $prefix")]
        fixture = root / "fixture.ps1"
        fixture.write_text(r'''
param([string]$Root)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
[Management.Automation.Language.Parser]::ParseFile((Join-Path $Root 'installer.ps1'),[ref]$tokens,[ref]$errors)|Out-Null
if($errors.Count){$errors|ForEach-Object {Write-Output $_.Message};throw 'generated installer PowerShell syntax invalid'}
$prefix=Join-Path $Root 'private-fixture'
New-Item -ItemType Directory $prefix|Out-Null
$inventory=@{Kind='none'};$observedTray='absent';$trayRecovery=$false;$script:legacyAclNeeded=$false
$script:shortcutPath=Join-Path $Root 'synthetic-startup.lnk';$backupPath=Join-Path $Root 'synthetic-backup.lnk'
function ReopenShortcutPath { Join-Path $Root 'synthetic-reopen.lnk' }
foreach($name in @('agent.exe','launch.json','os-user-pair.json')){
 [IO.File]::WriteAllText((Join-Path $prefix $name),'synthetic non-credential marker')
}
function Assert([bool]$value,[string]$message){if(!$value){throw $message}}
''' + helper + r'''
Assert (IsInterruptedFirstInstall) 'exact first install prior to startup publication'
$inventory.Kind='tray-task';Assert (!(IsInterruptedFirstInstall)) 'existing task is never first-install recovery';$inventory.Kind='none'
$observedTray='present';Assert (!(IsInterruptedFirstInstall)) 'existing tray is not inferred incomplete';$observedTray='absent'
$trayRecovery=$true;Assert (!(IsInterruptedFirstInstall)) 'tray upgrade is not first install';$trayRecovery=$false
$script:legacyAclNeeded=$true;Assert (!(IsInterruptedFirstInstall)) 'legacy ACL is not first install';$script:legacyAclNeeded=$false
$unexpected=Join-Path $prefix 'tray-locale.txt';[IO.File]::WriteAllText($unexpected,'en')
Assert (!(IsInterruptedFirstInstall)) 'completed locale marker is not inferred incomplete';[IO.File]::Delete($unexpected)
$reopen=ReopenShortcutPath;[IO.File]::WriteAllText($reopen,'synthetic');Assert (!(IsInterruptedFirstInstall)) 'reopen shortcut present';[IO.File]::Delete($reopen)
Assert (IsInterruptedFirstInstall) 'unchanged synthetic original layout remains eligible'
Write-Output 'PASS generated Windows recovery inventory and full installer parser'
''', encoding="utf-8-sig")
        subprocess.run([ps, "-NoProfile", "-NonInteractive", "-File", str(fixture), "-Root", str(root)], check=True)
    # Emitted order: authenticated native status, local confirmation, native
    # repair (if appropriate), dormant verification, native readiness, then
    # existing no-duplicate task registration. No direct activation branch.
    i = src.index("if($interruptedFirstInstall){", src.index("$pairHash=$pairBefore"))
    v = src.index("remote --verify-os-user", i)
    p = src.index("$probe=@(& $installed remote --probe-os-user-ready", v)
    b = src.index("PublishVerifiedPreferences", p)
    t = src.index("StartTrayTask $now.Kind", b)
    assert i < v < p < b < t


if __name__ == "__main__":
    old_linux, old_windows = rendered("v0.7.0")
    assert "recovering_first_install" not in old_linux and "IsInterruptedFirstInstall" not in old_windows
    linux, windows = rendered("v0.7.1")
    if "--windows" in sys.argv:
        windows_tests(windows)
    else:
        linux_tests(linux)
