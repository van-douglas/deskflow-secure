#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
set -eu

# Map three separate UIDs. No host bus, real credentials, network or writable
# host files are available inside the fixture.
signer=$(realpath "${1:?Pass the path to deskflow-identity}")
helper=$(realpath "${2:?Pass the path to deskflow-network-setup}")
ulimit -c 0
timeout 30s unshare --user --map-auto --map-root-user --mount --net --ipc --pid --fork --kill-child \
  bwrap --unshare-net --unshare-ipc --unshare-pid --die-with-parent \
  --cap-add CAP_SETUID --cap-add CAP_SETGID --cap-add CAP_CHOWN --cap-add CAP_DAC_OVERRIDE --cap-add CAP_SYS_PTRACE \
  --ro-bind /usr /usr --ro-bind-try /lib /lib --ro-bind-try /lib64 /lib64 --ro-bind-try /bin /bin \
  --dev /dev --proc /proc --tmpfs /tmp --tmpfs /etc --tmpfs /run --tmpfs /var \
  --ro-bind "$signer" /signer --ro-bind "$helper" /helper \
  --clearenv --setenv PATH /usr/bin:/usr/sbin --setenv HOME /tmp --chdir /tmp \
  --setenv DBUS_SYSTEM_BUS_ADDRESS unix:path=/tmp/test.bus /bin/sh -eu <<'FIXTURE'
chmod 1777 /tmp
printf 'root:x:0:0:Test:/tmp:/bin/sh\ndeskflow-id:x:444:444:Signer:/tmp:/bin/sh\nuser:x:1000:1000:User:/tmp:/bin/sh\n' >/etc/passwd
printf 'root:x:0:\ndeskflow-id:x:444:\nuser:x:1000:\n' >/etc/group
dbus-uuidgen >/etc/machine-id
mkdir -p /var/lib/deskflow-identity /etc/deskflow
chmod 700 /var/lib/deskflow-identity
chown 444:444 /var/lib/deskflow-identity
printf 'test0 192.168.5.2 24800\naccept 192.168.5.3\n' >/etc/deskflow/network-1000.conf
chmod 600 /etc/deskflow/network-1000.conf
# Deliberately permissive bus to test the signer's own caller authorization.
cat >/tmp/bus.conf <<'BUS'
<busconfig>
  <type>system</type>
  <listen>unix:path=/tmp/test.bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
BUS
dbus-daemon --config-file=/tmp/bus.conf --fork
setpriv --reuid=444 --regid=444 --clear-groups /signer &
gdbus wait --system --timeout 5 org.deskflow.Identity1
/helper &
gdbus wait --system --timeout 5 org.deskflow.NetworkSetup1
# Approve rotation only when the test explicitly requests it. Record any
# unexpected approval request from an unrelated process.
cat >/tmp/authority.py <<'AUTHORITY'
from pathlib import Path
import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
class Authority(dbus.service.Object):
    @dbus.service.method("org.freedesktop.PolicyKit1.Authority",
                         in_signature="(sa{sv})sa{ss}us", out_signature="(bba{ss})")
    def CheckAuthorization(self, subject, action, details, flags, cancel):
        if action != "org.deskflow.network.rotate-identity":
            Path("/tmp/unexpected").touch()
            return (False, False, {})
        assert subject[0] == "system-bus-name" and flags == 1
        assert "Replace" in details["polkit.message"]
        return (Path("/tmp/approve").exists(), False, {})

bus = dbus.SystemBus()
name = dbus.service.BusName("org.freedesktop.PolicyKit1", bus)
authority = Authority(name, "/org/freedesktop/PolicyKit1/Authority")
GLib.MainLoop().run()
AUTHORITY
python3 /tmp/authority.py &
gdbus wait --system --timeout 5 org.freedesktop.PolicyKit1
cat >/tmp/test.py <<'PY'
import array
import hashlib
import os
from pathlib import Path
import socket
import subprocess

import dbus

bus = dbus.SystemBus()
def interface(name):
    return dbus.Interface(bus.get_object("org.deskflow." + name, "/org/deskflow/" + name,
                                         introspect=False), "org.deskflow." + name)

def denied(method, *args):
    try:
        method(*args)
    except dbus.DBusException as error:
        assert error.get_dbus_name().endswith(".Denied"), error
        return
    raise AssertionError("expected denial")

signer = interface("Identity1")
setup = interface("NetworkSetup1")
uid = dbus.UInt32(os.getuid())
pid = dbus.UInt32(os.getpid())
der = bytes(setup.GetIdentity(byte_arrays=True))
digest = dbus.ByteArray(hashlib.sha256(der).digest())
subprocess.run(["openssl", "x509", "-inform", "DER", "-noout"], check=True, input=der)
key = Path("/var/lib/deskflow-identity", str(uid) + ".pem")
if uid:
    assert uid == 1000
    try:
        key.open("rb")
    except PermissionError:
        pass
    else:
        raise AssertionError("desktop could open the private key")
    denied(signer.Certificate, uid)
    denied(signer.Session, uid, pid, True, digest)
    denied(signer.Replace, uid, digest)
    denied(setup.OpenIdentity, True, digest)
    assert not Path("/tmp/unexpected").exists()
    denied(setup.RotateIdentity, digest)
    assert bytes(setup.GetIdentity(byte_arrays=True)) == der
    print("Desktop account cannot open key, call signer or impersonate the core")
    raise SystemExit

assert key.stat().st_uid == 444 and key.stat().st_mode & 0o777 == 0o600
assert der == bytes(signer.Certificate(uid, byte_arrays=True))
assert der != bytes(signer.Certificate(dbus.UInt32(1000), byte_arrays=True))
denied(signer.Replace, uid, dbus.ByteArray(bytes(32)))
denied(signer.Session, uid, pid, True, dbus.ByteArray(bytes(32)))

def channel(server=True):
    fd = signer.Session(uid, pid, server, digest).take()
    sock = socket.socket(fileno=fd)
    sock.settimeout(2)
    return sock

def closed(sock):
    try:
        assert sock.recv(128) == b""
    except ConnectionResetError:
        pass
    sock.close()

server = b" " * 64 + b"TLS 1.3, server CertificateVerify\0"
client = b" " * 64 + b"TLS 1.3, client CertificateVerify\0"
for role, prefix in [(True, server), (False, client)]:
    with channel(role) as sock:
        for size in (32, 48):
            sock.sendall(prefix + bytes(size))
            assert len(sock.recv(128)) == 64
for data in (b"arbitrary", client + bytes(32), server + bytes(33), server + bytes(200),
             b"!" + server[1:] + bytes(32), server[:-1] + b"!" + bytes(48)):
    sock = channel()
    sock.sendall(data)
    closed(sock)
sock = channel()
sock.sendmsg([server + bytes(32)], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [1]))])
closed(sock)
sock = channel()
child = os.fork()
if not child:
    sock.sendall(server + bytes(32))
    os._exit(0)
assert os.waitpid(child, 0)[1] == 0
closed(sock)
print("Both TLS roles accepted, invalid messages, ancillary FDs and copied channel denied")

sock = channel()
Path("/tmp/approve").touch()
setup.RotateIdentity(digest)
closed(sock)
assert der != bytes(setup.GetIdentity(byte_arrays=True))
denied(signer.Session, uid, pid, True, digest)
key.chmod(0o644)
denied(signer.Certificate, uid)
key.chmod(0o600)
key.rename(key.with_suffix(".original"))
key.symlink_to(key.with_suffix(".original"))
denied(signer.Certificate, uid)
print("Rotation invalidated live sessions and stale requests, unsafe key files rejected")
PY
setpriv --reuid=1000 --regid=1000 --clear-groups python3 /tmp/test.py
python3 /tmp/test.py
FIXTURE
