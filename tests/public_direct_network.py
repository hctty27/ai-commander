#!/usr/bin/env python3
"""Actual public-direct lower-layer test on disposable GitHub Linux runner.

Only the test processes enter the two namespaces. The global-shaped
addresses are attached to a private veth pair after both ends leave the
host namespace. Each namespace has exactly one peer-only IPv4 host route,
no default IPv4/IPv6 route and no connection to any host/external network.
Never use this fixture on a production server or a paired device.
"""
import argparse
import getpass
import json
import os
import pathlib
import subprocess
import tempfile
import time
import uuid

SRC = "11.11.1.2"
DST = "12.12.2.2"
TEST = "file_transfer_direct::tests::public_direct_cross_namespace_actor"
CASES = ("success", "resume", "wrong_cert", "wrong_secret", "wrong_identity",
         "wrong_peer", "cancel", "timeout", "no_clobber")


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def sudo(*args, **kwargs):
    return run("sudo", "-n", *args, **kwargs)


def quiet(*args):
    return subprocess.run(("sudo", "-n", *args), check=False, text=True,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def test_binary(explicit):
    if explicit:
        path = pathlib.Path(explicit).resolve(strict=True)
        if not path.is_file():
            raise RuntimeError("test binary must be a file")
        return path
    # Use the actual native unit-test harness, not a synthetic transport.
    result = run("cargo", "test", "--locked", "--lib", "--no-run",
                 "--message-format=json", stdout=subprocess.PIPE)
    matches = []
    for line in result.stdout.splitlines():
        msg = json.loads(line)
        if (msg.get("reason") == "compiler-artifact"
                and msg.get("profile", {}).get("test")
                and "lib" in msg.get("target", {}).get("kind", [])
                and msg.get("executable")):
            matches.append(pathlib.Path(msg["executable"]).resolve(strict=True))
    if len(matches) != 1:
        raise RuntimeError(f"expected one native library test binary, got {len(matches)}")
    return matches[0]


def namespace_link(name):
    return sudo("ip", "netns", "exec", name, "readlink", "/proc/self/ns/net",
                stdout=subprocess.PIPE).stdout.strip()


def verify_routes(name, peer, dev):
    routes = json.loads(sudo("ip", "netns", "exec", name, "ip", "-j", "-4",
                             "route", "show", "table", "main",
                             stdout=subprocess.PIPE).stdout)
    if (len(routes) != 1 or routes[0].get("dst") not in (peer, peer + "/32")
            or routes[0].get("dev") != dev):
        raise RuntimeError("isolated namespace does not have exactly one peer-only host route")
    v6_defaults = sudo("ip", "netns", "exec", name, "ip", "-6", "route",
                       "show", "default", stdout=subprocess.PIPE).stdout
    if v6_defaults.strip():
        raise RuntimeError("isolated namespace unexpectedly has an IPv6 default route")


def actor(ns, namespace, host_namespace, role, case, coord, binary, log, user):
    # root is used only to enter the test namespace; the Agent kernel asserts
    # and uses the ordinary account's actual OS identity.
    env = {
        "GITHUB_ACTIONS": "true",
        "AIC_PUBLIC_DIRECT_NAMESPACE": namespace,
        "AIC_PUBLIC_DIRECT_HOST_NAMESPACE": host_namespace,
        "AIC_PUBLIC_DIRECT_ROLE": role,
        "AIC_PUBLIC_DIRECT_CASE": case,
        "AIC_PUBLIC_DIRECT_COORD": str(coord),
        "TMPDIR": str(coord),
    }
    command = [
        "sudo", "-n", "ip", "netns", "exec", ns,
        "runuser", "-u", user, "--", "env",
        *[f"{key}={value}" for key, value in env.items()],
        str(binary), "--ignored", "--exact", TEST, "--nocapture",
    ]
    # One isolated actor process per native file-transfer kernel.
    return subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                            text=True)


def stop_namespace_processes(ns):
    result = quiet("ip", "netns", "pids", ns)
    # quiet intentionally discards output; query only the exact ephemeral
    # namespace, never host processes or another task's namespace.
    if result.returncode != 0:
        return
    pids = sudo("ip", "netns", "pids", ns, stdout=subprocess.PIPE).stdout.split()
    if pids and all(pid.isdecimal() and int(pid) > 1 for pid in pids):
        quiet("kill", "-TERM", "--", *pids)
        time.sleep(0.1)
        pids = sudo("ip", "netns", "pids", ns, stdout=subprocess.PIPE).stdout.split()
        if pids and all(pid.isdecimal() and int(pid) > 1 for pid in pids):
            quiet("kill", "-KILL", "--", *pids)


def run_case(case, src_ns, dst_ns, src_link, dst_link, host_link, binary, user, base):
    coord = base / case
    coord.mkdir(mode=0o700)
    actors = []
    with (coord / "source.log").open("w+") as source_log, (coord / "destination.log").open("w+") as dest_log:
        try:
            actors.append(actor(src_ns, src_link, host_link, "source", case, coord, binary, source_log, user))
            if case != "timeout":
                actors.append(actor(dst_ns, dst_link, host_link, "destination", case, coord, binary, dest_log, user))
            deadline = time.monotonic() + 45
            statuses = [p.wait(timeout=max(0.1, deadline - time.monotonic())) for p in actors]
        finally:
            for p in actors:
                if p.poll() is None:
                    p.terminate()
            for label, log in (("source", source_log), ("destination", dest_log)):
                log.seek(0)
                output = log.read()
                if output:
                    print(f"=== public-direct {case} {label} ===", flush=True)
                    print(output, flush=True)
        if any(status != 0 for status in statuses):
            raise RuntimeError(f"public-direct {case} failed: {statuses}")
        source_log.seek(0)
        source_output = source_log.read()
        dest_log.seek(0)
        dest_output = dest_log.read()
        # Never accept an --exact selector that silently ran zero tests.
        if "1 passed; 0 failed" not in source_output or (
                case != "timeout" and "1 passed; 0 failed" not in dest_output):
            raise RuntimeError(f"public-direct {case} did not execute both required actors")
        if case in ("success", "resume", "no_clobber") and "PUBLIC_DIRECT_TRANSFER" not in dest_output:
            raise RuntimeError(f"public-direct {case} lacks native byte/throughput evidence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-binary", help="existing cargo --lib test harness executable")
    args = parser.parse_args()
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.getuid() == 0
            or not os.environ.get("RUNNER_TEMP")):
        raise SystemExit("Refusing: this network namespace test is for a disposable ordinary-user GitHub Linux runner only.")
    user = getpass.getuser()
    # Verify the ordinary current UID really matches the name to which root
    # will drop. Never rely on a user-controlled environment name alone.
    import pwd
    if pwd.getpwnam(user).pw_uid != os.getuid():
        raise RuntimeError("runner UID/user mismatch")
    binary = test_binary(args.test_binary)
    suffix = uuid.uuid4().hex[:9]
    src_ns = "aic-public-s-" + suffix
    dst_ns = "aic-public-d-" + suffix
    src_dev = "aics" + suffix
    dst_dev = "aicd" + suffix
    host_link = os.readlink("/proc/self/ns/net")
    with tempfile.TemporaryDirectory(prefix="aic-public-direct-", dir=os.environ["RUNNER_TEMP"]) as tmp:
        base = pathlib.Path(tmp)
        created = []
        created_veth = False
        try:
            for ns in (src_ns, dst_ns):
                sudo("ip", "netns", "add", ns)
                created.append(ns)
            sudo("ip", "link", "add", src_dev, "type", "veth", "peer", "name", dst_dev)
            created_veth = True
            sudo("ip", "link", "set", src_dev, "netns", src_ns)
            sudo("ip", "link", "set", dst_dev, "netns", dst_ns)
            # Only now, when neither interface belongs to the host, assign
            # isolated /32 addresses. There is no bridge, NAT or Internet route.
            for ns, dev, own, peer in ((src_ns, src_dev, SRC, DST), (dst_ns, dst_dev, DST, SRC)):
                sudo("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
                sudo("ip", "netns", "exec", ns, "ip", "addr", "add", own + "/32", "dev", dev)
                sudo("ip", "netns", "exec", ns, "ip", "link", "set", dev, "up")
                sudo("ip", "netns", "exec", ns, "ip", "route", "add", peer + "/32",
                     "dev", dev, "scope", "link", "src", own)
                verify_routes(ns, peer, dev)
            src_link, dst_link = namespace_link(src_ns), namespace_link(dst_ns)
            if len({host_link, src_link, dst_link}) != 3:
                raise RuntimeError("network namespace separation not verified")
            for case in CASES:
                run_case(case, src_ns, dst_ns, src_link, dst_link, host_link, binary, user, base)
            print("PUBLIC_DIRECT_NETWORK_PASS: all nine native cross-namespace cases", flush=True)
        finally:
            for ns in reversed(created):
                try:
                    stop_namespace_processes(ns)
                finally:
                    quiet("ip", "netns", "delete", ns)
            # If moving a veth failed part-way, remove only our uniquely
            # named unconfigured fixture links (if still present in host).
            if created_veth:
                quiet("ip", "link", "delete", src_dev)
                quiet("ip", "link", "delete", dst_dev)


if __name__ == "__main__":
    main()
