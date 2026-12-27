"""Create a tiny synthetic newc archive for an isolated CentOS 7 kernel VM.
No filesystem from the host is mounted into the guest; no device credentials.
"""
import gzip
import hashlib
import os
import pathlib
import stat
import sys

if len(sys.argv) != 4:
    raise SystemExit("usage: legacy_agent_initramfs.py BUSYBOX BINARY_DIRECTORY OUTPUT")
busybox = pathlib.Path(sys.argv[1])
binaries = pathlib.Path(sys.argv[2])
output = pathlib.Path(sys.argv[3])
init = b"""#!/bin/sh
set -eu
export PATH=/bin
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox ifconfig lo up
echo "Legacy guest kernel: $(/bin/busybox uname -r)"
test "$(/bin/busybox uname -r)" = "3.10.0-1160.el7.x86_64"
cd /
/bin/busybox sha256sum -c /bin/agent.sha256
result=0
/bin/busybox su -s /bin/sh legacy -c '/bin/local-proof /home/legacy/work --confirm-local-os-user-access LEGACY_ORDINARY_SENTINEL' || result=1
/bin/local-proof /root/work --confirm-local-linux-root-access LEGACY_ROOT_SENTINEL || result=1
if test "$result" -eq 0; then
  echo AIC_LEGACY_AGENT_VM_PASS
else
  echo AIC_LEGACY_AGENT_VM_FAIL
fi
/bin/busybox poweroff -f
exit "$result"
"""
proof = b"""#!/bin/sh
set -eu
work=$1
scope=$2
sentinel=$3
{
    printf '%s\\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"legacy-agent-proof","version":"1"}}}'
    printf '%s\\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
    printf '%s\\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
    printf '%s\\n' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"sentinel.txt"}}}'
    printf '%s\\n' '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"written.txt","content":"LEGACY_AGENT_WRITE","mode":"rewrite"}}}'
    printf '%s\\n' '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"written.txt"}}}'
} | /bin/agent mcp "$scope" --cwd "$work" > "$work/result.jsonl"
test "$(/bin/busybox grep -c '"jsonrpc":"2.0"' "$work/result.jsonl")" = 5
/bin/busybox grep -F '"name":"read_file"' "$work/result.jsonl" >/dev/null
/bin/busybox grep -F '"name":"start_search"' "$work/result.jsonl" >/dev/null
/bin/busybox grep -F "$sentinel" "$work/result.jsonl" >/dev/null
/bin/busybox grep -F 'LEGACY_AGENT_WRITE' "$work/result.jsonl" >/dev/null
test "$(/bin/busybox cat "$work/written.txt")" = LEGACY_AGENT_WRITE
! /bin/busybox grep -F '"isError":true' "$work/result.jsonl" >/dev/null
echo "PASS isolated legacy native Agent stdio $scope"
"""
with gzip.open(output, "wb", compresslevel=5) as out:
    ino = 0

    def add(name, mode, data=b"", uid=0, gid=0, major=0, minor=0):
        global ino
        ino += 1
        filename = name.encode() + b"\0"
        fields = (ino, mode, uid, gid, 1, 0, len(data), 0, 0, major, minor, len(filename), 0)
        header = b"070701" + b"".join(f"{x:08x}".encode() for x in fields)
        out.write(header + filename + b"\0" * (-(len(header) + len(filename)) % 4))
        out.write(data + b"\0" * (-len(data) % 4))

    for name in (".", "bin", "etc", "proc", "sys", "dev", "home"):
        add(name, stat.S_IFDIR | 0o755)
    add("tmp", stat.S_IFDIR | 0o1777)
    for name in ("home/legacy", "home/legacy/work"):
        add(name, stat.S_IFDIR | 0o700, uid=1000, gid=1000)
    for name in ("root", "root/work"):
        add(name, stat.S_IFDIR | 0o700)
    add("home/legacy/work/sentinel.txt", stat.S_IFREG | 0o600, b"LEGACY_ORDINARY_SENTINEL\n", uid=1000, gid=1000)
    add("root/work/sentinel.txt", stat.S_IFREG | 0o600, b"LEGACY_ROOT_SENTINEL\n")
    add("dev/console", stat.S_IFCHR | 0o600, major=5, minor=1)
    add("dev/null", stat.S_IFCHR | 0o666, major=1, minor=3)
    add("etc/passwd", stat.S_IFREG | 0o644,
        b"root:x:0:0:root:/root:/bin/sh\nlegacy:x:1000:1000:legacy:/home/legacy:/bin/sh\n")
    add("etc/group", stat.S_IFREG | 0o644, b"root:x:0:\nlegacy:x:1000:\n")
    add("bin/busybox", stat.S_IFREG | 0o755, busybox.read_bytes())
    add("bin/sh", stat.S_IFLNK | 0o777, b"busybox")
    add("init", stat.S_IFREG | 0o755, init)
    add("bin/local-proof", stat.S_IFREG | 0o755, proof)
    add("bin/agent", stat.S_IFREG | 0o755, (binaries / "agent").read_bytes())
    add("bin/agent.sha256", stat.S_IFREG | 0o444,
        (hashlib.sha256((binaries / "agent").read_bytes()).hexdigest() + "  /bin/agent\n").encode())
    add("TRAILER!!!", 0)
