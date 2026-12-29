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
    raise SystemExit("usage: legacy_initramfs.py BUSYBOX BINARY_DIRECTORY OUTPUT")
busybox = pathlib.Path(sys.argv[1])
binaries = pathlib.Path(sys.argv[2])
output = pathlib.Path(sys.argv[3])
init = b"""#!/bin/sh
export PATH=/bin
/bin/busybox mount -t proc proc /proc || exit 1
/bin/busybox mount -t sysfs sysfs /sys || exit 1
/bin/busybox mount -t devtmpfs devtmpfs /dev || exit 1
/bin/busybox ifconfig lo up || exit 1
echo "Legacy guest kernel: $(/bin/busybox uname -r)"
test "$(/bin/busybox uname -r)" = "3.10.0-1160.el7.x86_64" || exit 1
/bin/busybox su -s /bin/sh legacy -c '/bin/legacy_smoke /bin/server /bin/agent /home/legacy/work'
result=$?
if test "$result" -eq 0; then
  echo AIC_LEGACY_VM_PASS
else
  echo AIC_LEGACY_VM_FAIL
fi
/bin/busybox poweroff -f
exit "$result"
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
    add("dev/console", stat.S_IFCHR | 0o600, major=5, minor=1)
    add("dev/null", stat.S_IFCHR | 0o666, major=1, minor=3)
    add("etc/passwd", stat.S_IFREG | 0o644,
        b"root:x:0:0:root:/:/bin/sh\nlegacy:x:1000:1000:legacy:/home/legacy:/bin/sh\n")
    add("etc/group", stat.S_IFREG | 0o644, b"root:x:0:\nlegacy:x:1000:\n")
    add("bin/busybox", stat.S_IFREG | 0o755, busybox.read_bytes())
    add("bin/sh", stat.S_IFLNK | 0o777, b"busybox")
    add("init", stat.S_IFREG | 0o755, init)
    for name in ("server", "agent", "examples/legacy_smoke"):
        add("bin/" + pathlib.Path(name).name, stat.S_IFREG | 0o755,
            (binaries / name).read_bytes())
    # Independent checksum generated outside the guest, as with a published artifact.
    add("bin/agent.sha256", stat.S_IFREG | 0o444, (hashlib.sha256((binaries / "agent").read_bytes()).hexdigest() + "\n").encode())
    if os.environ.get("AIC_TEST_CJK") == "1":
        for name in ("usr", "usr/share", "usr/share/fonts", "usr/share/fonts/opentype",
                     "usr/share/fonts/opentype/noto", "usr/share/doc", "usr/share/doc/fonts-noto-cjk"):
            add(name, stat.S_IFDIR | 0o755)
        for name in ("usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                     "usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
                     "usr/share/doc/fonts-noto-cjk/copyright"):
            source = pathlib.Path("/") / name
            if not source.is_file() or source.stat().st_size > 24 * 1024 * 1024:
                raise RuntimeError("missing or oversized OFL test font/license: " + name)
            add(name, stat.S_IFREG | 0o644, source.read_bytes())
    add("TRAILER!!!", 0)
