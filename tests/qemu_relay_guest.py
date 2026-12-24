"""Synthetic actual Linux relay guest: build secrets only on the host executing it.
No host mounts, no disks, no external networking, no code or account data.
"""
import gzip, hashlib, os, pathlib, re, stat, sys

def make_guest(bundle, output, cert, key, token):
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)
    members = []
    def add(name, mode, data=b"", uid=0, gid=0, major=0, minor=0):
        members.append((name, mode, data, uid, gid, major, minor))
    for name in (".", "bin", "etc", "proc", "sys", "dev", "home", "modules"):
        add(name, stat.S_IFDIR | 0o755)
    add("tmp", stat.S_IFDIR | 0o1777)
    add("home/legacy", stat.S_IFDIR | 0o700, uid=1000, gid=1000)
    add("dev/console", stat.S_IFCHR | 0o600, major=5, minor=1)
    add("dev/null", stat.S_IFCHR | 0o666, major=1, minor=3)
    add("etc/passwd", stat.S_IFREG | 0o644,
        b"root:x:0:0:root:/:/bin/sh\nlegacy:x:1000:1000:legacy:/home/legacy:/bin/sh\n")
    add("etc/group", stat.S_IFREG | 0o644, b"root:x:0:\nlegacy:x:1000:\n")
    add("bin/busybox", stat.S_IFREG | 0o755, (bundle/"busybox").read_bytes())
    add("bin/server", stat.S_IFREG | 0o755, (bundle/"server").read_bytes())
    add("bin/forwarder", stat.S_IFREG | 0o755, (bundle/"forwarder").read_bytes())
    add("bin/sh", stat.S_IFLNK | 0o777, b"busybox")
    add("home/legacy/cert.pem", stat.S_IFREG | 0o600, cert.read_bytes(), 1000, 1000)
    add("home/legacy/key.pem", stat.S_IFREG | 0o600, key.read_bytes(), 1000, 1000)
    add("home/legacy/owner", stat.S_IFREG | 0o600, token.encode(), 1000, 1000)
    order = (bundle/"module-order.txt").read_text().splitlines()
    assert order and order[-1]=="e1000.ko"
    for name in order:
        assert re.fullmatch(r"[A-Za-z0-9_-]+\.ko", name)
        add("modules/"+name,stat.S_IFREG|0o644,(bundle/name).read_bytes())
    start = b"""#!/bin/sh
set -eu
export PATH=/bin
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox ifconfig lo up
echo "Actual Linux relay guest kernel: $(/bin/busybox uname -r)"
test "$(/bin/busybox uname -r)" = "3.10.0-1160.el7.x86_64"
"""
    start += "".join("/bin/busybox insmod /modules/"+name+"\n" for name in order).encode()
    start += b"""
/bin/busybox ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up
/bin/busybox ifconfig eth0
/bin/busybox --list | /bin/busybox grep -E "^su$"
/bin/busybox su -s /bin/sh legacy -c '/bin/run-relay' &
/bin/busybox su -s /bin/sh legacy -c '/bin/forwarder' &
echo AIC_GUEST_LOOPBACK_FORWARD_STARTED
# Neither the guest nor the real server has a routable Internet address.
/bin/busybox sleep 600
/bin/busybox poweroff -f
"""
    add("init",stat.S_IFREG|0o755,start)
    add("bin/run-relay",stat.S_IFREG|0o755,b"""#!/bin/sh
set -eu
export AIC_TEST_OWNER_TOKEN=$(/bin/busybox cat /home/legacy/owner)
export AIC_TLS_CERT=/home/legacy/cert.pem
export AIC_TLS_KEY=/home/legacy/key.pem
exec /bin/server 127.0.0.1:8765 /home/legacy/relay.db
""")
    add("TRAILER!!!",0)
    with gzip.open(output,"wb",compresslevel=3) as out:
        for ino,(name,mode,data,uid,gid,major,minor) in enumerate(members,1):
            filename=name.encode()+b"\0"
            fields=(ino,mode,uid,gid,1,0,len(data),0,0,major,minor,len(filename),0)
            header=b"070701"+b"".join(f"{x:08x}".encode() for x in fields)
            out.write(header+filename+b"\0"*(-(len(header)+len(filename))%4))
            out.write(data+b"\0"*(-len(data)%4))
