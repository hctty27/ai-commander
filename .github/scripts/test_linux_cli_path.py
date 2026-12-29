#!/usr/bin/env python3
"""Exercise the exact future generated installer PATH helpers on disposable homes."""
import hashlib
import os
import pwd
from pathlib import Path
import subprocess
import tempfile

from build_release_channel import LINUX_LEGACY, RELEASE_ORIGIN, render_linux


def segment(text, start, end):
    return text[text.index(start):text.index(end, text.index(start))]


def invoke(home, helper, action, success=True, path="/usr/bin:/bin"):
    env = dict(HOME=str(home), PATH=path, LC_ALL="C", TERM="dumb")
    prelude = (
        'set -eu\numask 077\nhome=$HOME\nuid=$(id -u)\nchinese=0\n'
        'prefix="$home/.local/share/ai-commander"\n'
        'agent_sha=$(sha256sum "$prefix/agent" | awk \'{print $1}\')\n'
        'locale_path="$prefix/installer-locale"\ninstaller_locale=en\ncaller_path=$PATH\n'
    )
    result = subprocess.run(
        ["/bin/sh", "-c", prelude + helper + "\n" + action],
        env=env, text=True, capture_output=True,
    )
    assert (result.returncode == 0) == success, (action, result.stdout, result.stderr)
    return result.stdout


def read_profile(home, file, login):
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", LC_ALL="C", TERM="dumb")
    check = 'test "$(command -v ai-commander)" = "$HOME/.local/bin/ai-commander" && ai-commander version'
    if login:
        # A fresh Bash login-style shell with system startup suppressed to
        # isolate the fixture from the runner's real /etc/profile. Reproduce
        # documented first-readable-file selection, not a manual PATH export.
        command = (
            'for f in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do '
            'if [ -f "$f" ] && [ -r "$f" ]; then . "$f"; break; fi; done\n'
            + check
        )
        cmd = ["/bin/bash", "--noprofile", "--norc", "--login", "-c", command]
    else:
        # Real fresh interactive Bash reads the synthetic rc file itself.
        cmd = ["/bin/bash", "--noprofile", "--rcfile", str(file), "-ic", check]
    result = subprocess.run(cmd, env=env, text=True, capture_output=True)
    assert result.returncode == 0 and result.stdout.strip() == "AI Commander v0.3.4", result


def main():
    artifact = {"archive": {"sha256": "1" * 64}, "agent": {"sha256": "2" * 64}}
    old_hashes = {
        "v0.3.1": "43a7c632e01b8ba4f1f108106671de4c4358269d30061266b2e0b117f7072602",
        "v0.3.2": "d9c999613d9b77bb3f008d7034f6093b29413a69f24568541a9ce149b7e85a29",
        "v0.3.3": "934ef04f38fdf96524b223bca9aa2a4b7707ea4391d095201439004167d92814",
    }
    for version, digest in old_hashes.items():
        old = render_linux(version, artifact, LINUX_LEGACY)
        assert b"BEGIN generated per-account Bash CLI PATH helper" not in old
        if version != "v0.3.3" or RELEASE_ORIGIN == "https://ai-commander.hcsi.cc":
            assert hashlib.sha256(old).hexdigest() == digest, version
    # Existing signed renderer snapshots above must not change. The first
    # future Linux release must satisfy the old native exact footer check.
    future = render_linux("v0.3.11", artifact, LINUX_LEGACY)
    assert future.startswith(b"#!/bin/sh\n") and future.endswith(b")\n") and b"\0" not in future
    subprocess.run(["/bin/sh", "-n"], input=future, check=True)
    text = render_linux("v0.3.4", artifact, LINUX_LEGACY).decode()
    subprocess.run(["/bin/sh", "-n"], input=text, text=True, check=True)
    prelude = segment(text, "canonical_directory() {", "# Reject any control character")
    prelude += segment(text, "root_safe_ancestors() {", 'root_safe_ancestors "$home" || fail')
    helper = prelude + segment(text, "read_cli_locale() {", 'if [ "$existing" = 1 ] && { [ -e "$locale_path" ]')
    helper += segment(text, "install_cli_launcher() {", 'tmp=$(mktemp -d "/tmp/aic-os-user.')
    assert text.count('report_cli_path_missing "$1" "$found"') == 1
    assert text.count('install_cli_path_profiles "$login_shell"') == 1
    assert '[ "$1" = create ] || return 0' in helper
    assert 'if [ "$found" = "$cli" ]; then\n            configure_cli_path_profiles "$1"' in helper
    assert "If needed, append the CLI PATH" in text

    # When run as actual UID 0, the helper's original ancestor checks still
    # apply: use an isolated temporary ROOT-owned home, not world-writable /tmp.
    # Never edit or source the runner's real user/root profile.
    parent = "/root" if os.getuid() == 0 else None
    with tempfile.TemporaryDirectory(prefix=".aic-path-test-", dir=parent) as scratch:
        root = Path(scratch)

        def fixture(name):
            home = root / name
            home.mkdir(mode=0o700)
            cli = home / ".local/bin/ai-commander"
            cli.parent.mkdir(parents=True, mode=0o700)
            agent = home / ".local/share/ai-commander/agent"
            agent.parent.mkdir(parents=True, mode=0o700)
            agent.write_text("#!/bin/sh\nprintf '%s\\n' 'AI Commander v0.3.4'\n")
            agent.chmod(0o700)
            cli.symlink_to(agent)
            return home

        home = fixture("fresh")
        # No profile writes on a same-version no-op or when an existing
        # unrelated command shadows the account-local CLI.
        out = invoke(home, helper, 'report_cli_launcher existing')
        assert 'ai-commander version' in out and 'ai-commander update' in out
        assert not (home / ".bashrc").exists() and not (home / ".profile").exists()
        shadow = home / "shadow"
        shadow.mkdir()
        other = shadow / "ai-commander"
        other.write_text("#!/bin/sh\nexit 0\n")
        other.chmod(0o700)
        out = invoke(home, helper, 'report_cli_launcher create', path=f"{shadow}:/usr/bin:/bin")
        assert 'export PATH=' not in out
        assert not (home / ".bashrc").exists() and not (home / ".profile").exists()
        # Unsupported/custom account shell: do not make Bash profiles.
        invoke(home, helper, 'install_cli_path_profiles /usr/bin/fish', success=False)
        assert not (home / ".bashrc").exists()
        if pwd.getpwuid(os.getuid()).pw_shell.endswith("/bash"):
            invoke(home, helper, 'report_cli_launcher create')
        else:
            invoke(home, helper, 'install_cli_path_profiles /bin/bash')
        for name in (".bashrc", ".profile"):
            p = home / name
            assert p.stat().st_mode & 0o777 == 0o600
            assert p.read_bytes().count(b"# >>> AI Commander CLI PATH >>>") == 1
        read_profile(home, home / ".bashrc", login=False)
        read_profile(home, home / ".profile", login=True)
        before = {p.name: p.read_bytes() for p in (home / ".bashrc", home / ".profile")}
        invoke(home, helper, 'install_cli_path_profiles /bin/bash')
        assert all((home / name).read_bytes() == raw for name, raw in before.items())

        # Regression for the Huawei user's temporary manual export: executing
        # the confirmed local launcher setup in a shell where PATH already
        # works must still persist the configuration for a later shell.
        home = fixture("temporary-export")
        exported = f"/usr/bin:/bin:{home}/.local/bin"
        invoke(home, helper, 'report_cli_launcher existing', path=exported)
        assert not (home / ".bashrc").exists() and not (home / ".profile").exists()
        if pwd.getpwuid(os.getuid()).pw_shell.endswith("/bash"):
            invoke(home, helper, 'report_cli_launcher create', path=exported)
            read_profile(home, home / ".bashrc", login=False)
            read_profile(home, home / ".profile", login=True)

        # Recognized user-owned PATH assignments are preserved verbatim,
        # including their existing command order. Do not insert a marker.
        home = fixture("user-path")
        user_path = b'export PATH="$HOME/.local/bin:$PATH"\n'
        for name in (".bashrc", ".profile"):
            (home / name).write_bytes(user_path)
        invoke(home, helper, 'install_cli_path_profiles /bin/bash')
        assert all((home / name).read_bytes() == user_path for name in (".bashrc", ".profile"))
        read_profile(home, home / ".bashrc", login=False)
        read_profile(home, home / ".profile", login=True)

        home = fixture("existing")
        marker = home / "profile-was-executed"
        original = b'printf "%s" harmless > "$HOME/profile-was-executed"\n'
        for p in (home / ".bashrc", home / ".bash_profile"):
            p.write_bytes(original)
            p.chmod(0o640)
            os.setxattr(p, "user.aic_path_fixture", b"unchanged")
        skipped = home / ".profile"
        skipped.write_text("# existing lower-priority login file\n")
        invoke(home, helper, 'install_cli_path_profiles /bin/bash')
        assert not marker.exists(), "installer executed profile"
        for name in (".bashrc", ".bash_profile"):
            p = home / name
            assert p.read_bytes().startswith(original)
            assert p.stat().st_mode & 0o777 == 0o640
            assert os.getxattr(p, "user.aic_path_fixture") == b"unchanged"
        assert skipped.read_text() == "# existing lower-priority login file\n"
        assert not (home / ".bash_login").exists()
        read_profile(home, home / ".bashrc", login=False)
        read_profile(home, home / ".bash_profile", login=True)
        assert marker.exists()
        # Append never changes precedence of an unrelated command.
        shadow = home / "shadow"
        shadow.mkdir()
        p = shadow / "ai-commander"
        p.write_text("#!/bin/sh\nprintf '%s\\n' shadow\n")
        p.chmod(0o700)
        result = subprocess.check_output(
            ["/bin/bash", "--noprofile", "--norc", "-c",
             '. "$HOME/.bashrc"; . "$HOME/.bashrc"; ai-commander; printf "%s\\n" "$PATH"'],
            env=dict(HOME=str(home), PATH=f"{shadow}:/usr/bin:/bin"), text=True,
        ).splitlines()
        assert result == ["shadow", f"{shadow}:/usr/bin:/bin:{home}/.local/bin"]

        home = fixture("unsafe")
        outside = root / "untouched"
        outside.write_text("# untouched\n")
        (home / ".bashrc").symlink_to(outside)
        (home / ".bash_profile").write_text("# unsafe writable profile\n")
        (home / ".bash_profile").chmod(0o666)
        invoke(home, helper, 'install_cli_path_profiles /bin/bash', success=False)
        assert outside.read_text() == "# untouched\n"
        assert (home / ".bashrc").is_symlink()
        assert (home / ".bash_profile").read_text() == "# unsafe writable profile\n"
        assert not (home / ".profile").exists()
        (home / ".bashrc").unlink()
        os.link(outside, home / ".bashrc")
        (home / ".bash_profile").chmod(0o444)
        invoke(home, helper, 'install_cli_path_profiles /bin/bash', success=False)
        assert outside.read_text() == "# untouched\n"
        assert (home / ".bash_profile").stat().st_mode & 0o777 == 0o444
        # A syntactically invalid profile is also left alone.
        (home / ".bashrc").unlink()
        broken = b'if true; then\n'
        (home / ".bashrc").write_bytes(broken)
        invoke(home, helper, 'install_cli_path_profiles /bin/bash', success=False)
        assert (home / ".bashrc").read_bytes() == broken
        if os.getuid() == 0:
            (home / ".bash_profile").chmod(0o600)
            os.chown(home / ".bash_profile", 65534, 65534)
            invoke(home, helper, 'install_cli_path_profiles /bin/bash', success=False)
            assert (home / ".bash_profile").stat().st_uid == 65534
            assert (home / ".bash_profile").read_text() == "# unsafe writable profile\n"

        home = fixture("untrusted-home")
        home.chmod(0o777)
        invoke(home, helper, 'install_cli_path_profiles /bin/bash', success=False)
        assert not (home / ".bashrc").exists()
        assert not (home / ".profile").exists()

    print(f"PASS uid={os.getuid()}: generated release CLI PATH, fresh Bash shells, idempotence, historical bytes, no-op/conflict, unsafe files refused")


if __name__ == "__main__":
    main()
