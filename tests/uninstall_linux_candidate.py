"""Synthetic local uninstaller tests. Never access a real install or relay.

Only fixture copies are generated, with explicit temporary account/service
paths and mock OS/native operations. Production scripts contain no test mode.
"""
import hashlib
import os
from pathlib import Path
import pty
import select
import shlex
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "scripts/release-templates/uninstall-remote-linux.sh"
RELAY = "https://ai-commander.hcsi.cc"
MOCK_AGENT = r"""#!/bin/sh
set -eu
echo "$*" >> "$FIXTURE_LOG"
case "$*" in
    version) echo "AI Commander v0.7.1";;
    "remote --status-os-user-pair --prefix "*)
        [ "$SCENARIO" != unknown-status ] || exit 2
        if [ ! -f "$FIXTURE_PREFIX/os-user-pair.json" ]; then
            echo "Verified OS-user pairing status: unpaired."
        elif [ "$SCENARIO" = revoked ]; then
            echo "Verified OS-user pairing status: revoked."
        else echo "Verified OS-user pairing status: paired."; fi;;
    "remote --logout-os-user --prefix "*)
        [ "$SCENARIO" != logout-failed ] || exit 2
        if [ -f "$FIXTURE_PREFIX/os-user-pair.json" ]; then
            rm -- "$FIXTURE_PREFIX/os-user-pair.json"
            echo "Verified OS-user device revocation and local unpair. Existing local consent retained."
        else echo "Verified OS-user pairing status: unpaired."; fi;;
    *) exit 3;;
esac
"""
SYSTEMCTL = r"""#!/bin/sh
set -eu
case "$*" in
  "show -p LoadState ai-commander.service")
    if [ -e "$FIXTURE_UNIT" ]; then echo LoadState=loaded; else echo LoadState=not-found; fi;;
  "show -p FragmentPath ai-commander.service")
    if [ -e "$FIXTURE_UNIT" ]; then echo "FragmentPath=$FIXTURE_UNIT"; else echo FragmentPath=; fi;;
  "show -p DropInPaths ai-commander.service") echo DropInPaths=;;
  "show -p MainPID ai-commander.service")
    if [ "$SCENARIO" = active-unknown ] && [ -e "$FIXTURE_UNIT" ]; then echo MainPID=999999; else echo MainPID=0; fi;;
  "show -p ActiveState ai-commander.service")
    if [ "$SCENARIO" = active-unknown ] && [ -e "$FIXTURE_UNIT" ]; then echo ActiveState=active; else echo ActiveState=inactive; fi;;
  "disable ai-commander.service"|"daemon-reload") echo "systemctl $*" >> "$FIXTURE_LOG";;
  *) exit 4;;
esac
"""


def replace_once(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


def write_executable(path, text):
    path.write_text(text)
    path.chmod(0o700)


def exec_tty(script, env, answer):
    pid, fd = pty.fork()
    if pid == 0:
        os.execve("/bin/sh", ["sh", str(script)], env)
    data = b""
    sent = False
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if not select.select([fd], [], [], 0.1)[0]:
            continue
        try:
            part = os.read(fd, 4096)
        except OSError:
            break
        if not part:
            break
        data += part
        if b"[y/N]" in data and not sent:
            os.write(fd, answer.encode() + b"\n")
            sent = True
    else:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        raise AssertionError("synthetic uninstaller timed out")
    os.close(fd)
    _, result = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(result), data.decode(errors="replace")


def fixture(scenario, service=False, should_pass=False, answer="y"):
    with tempfile.TemporaryDirectory(prefix="aic-uninstall-test-") as directory:
        root = Path(directory)
        home = root / "home"
        parent = home / ".local/share"
        prefix = parent / "ai-commander"
        prefix.mkdir(parents=True, mode=0o700)
        prefix.chmod(0o700)
        cli_dir = home / ".local/bin"
        cli_dir.mkdir()
        launcher = cli_dir / "ai-commander"
        agent = prefix / "agent"
        write_executable(agent, MOCK_AGENT)
        launcher.symlink_to(agent if scenario != "unknown-launcher" else home / "personal")
        (home / "personal").write_text("DO NOT CHANGE")
        sha = hashlib.sha256(agent.read_bytes()).hexdigest()
        if scenario == "wrong-image":
            sha = "a" * 64 if sha != "a" * 64 else "b" * 64
        launch = prefix / "launch.json"
        launch.write_text('{\n  "relay": "' + RELAY + '/",\n  "name": "fixture",\n  "os_user_grant": {\n    "relay_origin": "' + RELAY + '"\n  }\n}\n')
        launch.chmod(0o600)
        (prefix / "preferences").write_text("preserve")
        if scenario != "unpaired":
            pair = prefix / "os-user-pair.json"
            pair.write_text("synthetic noncredential")
            pair.chmod(0o600)
        unit = root / "systemd/ai-commander.service"
        unit.parent.mkdir()
        if service:
            unit.write_text(f"""[Unit]
Description=AI Commander independent device agent
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User={os.getuid()}
Group={os.getgid()}
ExecStart="{prefix}/agent" remote --resume-os-user --prefix "{prefix}"
Restart=no
UMask=0077
NoNewPrivileges=true
KillMode=control-group
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
""")
            unit.chmod(0o644)
            if scenario == "unknown-unit":
                unit.write_text(unit.read_text() + "# unknown edit\n")
        log = root / "events.log"
        log.touch()
        mock = root / "bin"
        mock.mkdir()
        write_executable(mock / "systemctl", SYSTEMCTL)
        write_executable(mock / "getent",
                         '#!/bin/sh\nprintf "fixture:x:%s:%s::%s:/bin/sh\\n" '
                         '"$(/usr/bin/id -u)" "$(/usr/bin/id -g)" "$FIXTURE_HOME"\n')
        write_executable(mock / "id",
                         '#!/bin/sh\nif [ "$#" = 1 ] && [ "$1" = -u ] && [ "${FIXTURE_ADMIN:-}" = 1 ]; then echo 0; else exec /usr/bin/id "$@"; fi\n'.replace("\\$", "$"))
        write_executable(mock / "sudo",
                         '#!/bin/sh\nFIXTURE_ADMIN=1;export FIXTURE_ADMIN;exec "$@"\n')
        write_executable(mock / "stat",
                         '#!/bin/sh\nif [ "$#" = 3 ] && [ "$1" = -c ] && [ "$2" = "%u:%g:%a:%h" ] && [ "$3" = "$FIXTURE_UNIT" ]; then echo 0:0:644:1; else exec /usr/bin/stat "$@"; fi\n')
        text = TEMPLATE.read_text()
        for key, value in {"VERSION": "v0.7.1", "AGENT_SHA256": sha, "AGENT_SIZE": str(agent.stat().st_size), "RELEASE_ORIGIN": RELAY}.items():
            text = replace_once(text, "@AIC_" + key + "@", value)
        # Redirect only the shell fixture copy; it never calls actual systemd
        # or sudo. Actual filesystem checks and the archive move are exercised.
        text = replace_once(text, "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                            "PATH=" + shlex.quote(str(mock)) + ":/usr/sbin:/usr/bin:/sbin:/bin")
        assert text.count("/etc/systemd/system/ai-commander.service") == 2
        text = text.replace("/etc/systemd/system/ai-commander.service", str(unit))
        text = replace_once(text, '[ "$walk" != / ] || break',
                            '[ "$walk" != ' + shlex.quote(str(root)) + ' ] || break')
        script = root / "uninstall.fixture.sh"
        script.write_text(text)
        env = dict(os.environ, SCENARIO=scenario, FIXTURE_HOME=str(home), FIXTURE_PREFIX=str(prefix),
                   FIXTURE_UNIT=str(unit), FIXTURE_LOG=str(log))
        rc, output = exec_tty(script, env, answer)
        events = log.read_text()
        assert (home / "personal").read_text() == "DO NOT CHANGE"
        if should_pass:
            assert rc == 0, (scenario, rc, output, events)
            assert not prefix.exists() and not launcher.is_symlink() and not unit.exists()
            backups = list(parent.glob(".ai-commander.uninstalled.*/installation"))
            assert len(backups) == 1
            assert (backups[0] / "agent").read_bytes() == MOCK_AGENT.encode()
            assert (backups[0] / "preferences").read_text() == "preserve"
            assert not (backups[0] / "os-user-pair.json").exists()
            assert "remote --logout-os-user" in events
            if service:
                assert events.index("remote --logout-os-user") < events.index("systemctl disable")
                assert "systemctl daemon-reload" in events
            assert "Uninstalled /" in output
        else:
            assert rc != 0, (scenario, output, events)
            assert prefix.exists() and agent.exists() and launcher.is_symlink()
            assert not list(parent.glob(".ai-commander.uninstalled.*"))
            assert "systemctl disable" not in events
            if scenario != "unpaired":
                assert (prefix / "os-user-pair.json").exists()
            if scenario != "logout-failed":
                assert "remote --logout-os-user" not in events
            if service:
                assert unit.exists()
        print("PASS", scenario, "service", service, "uninstall", should_pass)


def main():
    subprocess.run(["sh", "-n", str(TEMPLATE)], check=True)
    # An unrendered template must stop before identifying any local account.
    result = subprocess.run(["sh", str(TEMPLATE)], capture_output=True, text=True)
    assert result.returncode != 0 and "Unrendered" in result.stderr
    fixture("unpaired", should_pass=True)
    fixture("paired", service=True, should_pass=True)
    fixture("revoked", service=True, should_pass=True)
    fixture("cancel", service=True, answer="n")
    fixture("unknown-unit", service=True)
    fixture("unknown-status", service=True)
    fixture("active-unknown", service=True)
    fixture("logout-failed", service=True)
    fixture("unknown-launcher")
    fixture("wrong-image", service=True)


if __name__ == "__main__":
    main()
