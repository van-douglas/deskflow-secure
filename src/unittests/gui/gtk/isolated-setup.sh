#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
set -eu

# Test the real service as namespace root. The only writable policy directory
# and the only system bus exist inside this fixture.
helper=$(realpath "${1:?Pass the path to deskflow-network-setup}")
timeout 30s bwrap --unshare-user --uid 0 --gid 0 --unshare-net --cap-add CAP_NET_ADMIN \
  --unshare-pid --unshare-ipc --die-with-parent --ro-bind /usr /usr \
  --ro-bind-try /lib /lib --ro-bind-try /lib64 /lib64 --ro-bind-try /bin /bin \
  --dev /dev --proc /proc --tmpfs /tmp --tmpfs /etc --dir /run --ro-bind "$helper" /helper \
  --clearenv --setenv PATH /usr/bin:/usr/sbin --setenv HOME /tmp --chdir /tmp \
  --setenv DBUS_SYSTEM_BUS_ADDRESS unix:path=/tmp/test.bus /bin/sh -eu <<'FIXTURE'
ip link add test0 type dummy
ip address add 192.168.5.2/24 dev test0
ip link set test0 up
printf 'root:x:0:0:Test:/tmp:/bin/sh\n' > /etc/passwd
printf 'root:x:0:\n' > /etc/group
dbus-uuidgen > /etc/machine-id
cat > /tmp/bus.conf <<'BUS'
<busconfig>
  <type>system</type>
  <listen>unix:path=/tmp/test.bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="root"/>
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
BUS
dbus-daemon --config-file=/tmp/bus.conf --fork

# A stand-in for Polkit lets the test deny a request without displaying a
# password prompt or granting any permissions on the developer's machine.
cat > /tmp/authority.py <<'AUTHORITY'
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
        assert subject[0] == "system-bus-name" and subject[1]["name"].startswith(":")
        assert flags == 1
        message = details["polkit.message"]
        if action == "org.deskflow.network.pair":
            import time
            assert "Verify this code" in message and "Keyboard" in message and "Clipboard" in message
            Path("/tmp/grant").write_text(message)
            if Path("/tmp/delay").exists():
                time.sleep(1)
        else:
            assert action == "org.deskflow.network.configure"
            assert "on test0, TCP port 24800" in message
        Path("/tmp/requested").touch()
        return (not Path("/tmp/deny").exists(), False, {})

bus = dbus.SystemBus()
name = dbus.service.BusName("org.freedesktop.PolicyKit1", bus)
authority = Authority(name, "/org/freedesktop/PolicyKit1/Authority")
GLib.MainLoop().run()
AUTHORITY
python3 /tmp/authority.py &
gdbus wait --timeout 5 --system org.freedesktop.PolicyKit1
/helper &
gdbus wait --timeout 5 --system org.deskflow.NetworkSetup1
python3 - <<'TEST'
import hashlib
from pathlib import Path
import subprocess
import dbus

bus = dbus.SystemBus()
service = "org.deskflow.NetworkSetup1"
setup = dbus.Interface(bus.get_object(service, "/org/deskflow/NetworkSetup1", introspect=False), service)
policy = Path("/etc/deskflow/network-0.conf")
valid = "test0 192.168.5.2 24800\naccept 192.168.5.3\n"

def check(data, revision="", error=None):
    try:
        setup.Install(data, revision)
    except dbus.DBusException as exc:
        if not error or exc.get_dbus_name() != service + "." + error:
            raise
    else:
        assert not error, "unexpected write"

for invalid in ["lo 127.0.0.1 24800\naccept 127.0.0.1\n", valid + "# comment\n",
                valid.replace("test0", "../test"), valid.replace("5.3", "7.3"),
                valid.replace("192.168.5.3", "server.example"), valid + "connect 192.168.5.4\n"]:
    check(invalid, error="Invalid")
assert not Path("/tmp/requested").exists()
deny = Path("/tmp/deny")
deny.touch()
check(valid, error="Denied")
assert not policy.exists() and Path("/tmp/requested").exists()
deny.unlink()
check(valid)
assert policy.read_text() == valid
assert policy.stat().st_uid == 0 and policy.stat().st_mode & 0o777 == 0o640
acl = subprocess.check_output(["getfacl", "-ncp", str(policy)], text=True)
assert "group::---" in acl and "user:0:r--" in acl and "other::---" in acl
update = valid.replace("accept", "connect")
check(update, error="Changed")
check(update, "0" * 64, "Changed")
assert policy.read_text() == valid
check(update, hashlib.sha256(valid.encode()).hexdigest())
assert policy.read_text() == update
target = policy.with_name("original")
policy.rename(target)
policy.symlink_to(target)
check(valid, hashlib.sha256(update.encode()).hexdigest(), "Changed")
assert policy.is_symlink() and target.read_text() == update
print("Network setup validation, denial, installation, ACL and replacement checks passed.")

import json
import time
from sys import executable
clients = Path("/etc/deskflow/clients-0.json")
servers = Path("/etc/deskflow/servers-0.json")
prompt = Path("/tmp/grant")
pin = "A" * 64

def revision(path):
    if not path.exists():
        return ""
    st = path.stat()
    sec, ns = divmod(st.st_ctime_ns, 10**9)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashlib.sha256(f"{digest}:{st.st_ino}:{sec}:{ns}".encode()).hexdigest()

def change(name, keys=False, clip=False, digest=pin, path=clients, error=None, expected=None):
    if expected is None:
        expected = revision(path)
    try:
        setup.ChangePairing(path == clients, digest, name, keys, clip, expected)
    except dbus.DBusException as exc:
        if not error or exc.get_dbus_name() != service + "." + error:
            raise
    else:
        assert not error, "unexpected change"

change("../guest", error="Invalid")
change("guest", digest="B", error="Invalid")
change("guest", path=servers, error="Invalid")
change("[192.168.5.2]:24800", error="Invalid")
change("[example.com]:24800", path=servers, error="Invalid")
assert not prompt.exists()

deny.touch()
change("guest", error="Denied")
assert not clients.exists() and "Client guest" in prompt.read_text()
deny.unlink()
change("guest")
assert clients.stat().st_uid == 0 and clients.stat().st_mode & 0o777 == 0o640
acl = subprocess.check_output(["getfacl", "-ncp", str(clients)], text=True)
assert "group::---" in acl and "user:0:r--" in acl and "other::---" in acl
before = revision(clients)
change("guest", digest="B" * 64, error="Invalid")
change("other", error="Invalid")
deny.touch()
change("guest", keys=True, error="Denied")
assert revision(clients) == before
deny.unlink()
change("guest", keys=True)
change("guest", expected=before, error="Changed")
deny.touch()
change("guest", clip=True, error="Denied")
change("", keys=True, error="Invalid")
prompt.unlink()
change("guest")
assert not json.loads(clients.read_text())[0]["keyboard"] and not prompt.exists()
deny.unlink()

# A delayed grant cannot overwrite a revocation, or block it behind a prompt.
delay = Path("/tmp/delay")
delay.touch()
code = """
import dbus, sys
service = 'org.deskflow.NetworkSetup1'
bus = dbus.SystemBus()
setup = dbus.Interface(bus.get_object(service, '/org/deskflow/NetworkSetup1', introspect=False), service)
try:
    setup.ChangePairing(True, 'A' * 64, 'guest', True, False, sys.argv[1])
except dbus.DBusException as exc:
    assert exc.get_dbus_name() == service + '.Changed'
else:
    raise AssertionError('Stale grant accepted')
"""
child = subprocess.Popen([executable, "-c", code, revision(clients)])
for _ in range(100):
    if prompt.exists():
        break
    time.sleep(0.01)
assert prompt.exists()
change("")
assert child.wait(timeout=5) == 0 and json.loads(clients.read_text()) == []
delay.unlink()
change("[192.168.5.2]:24800", clip=True, path=servers)
assert "Server [192.168.5.2]:24800" in prompt.read_text()
assert json.loads(clients.read_text()) == [] and len(json.loads(servers.read_text())) == 1
deny.touch()
prompt.unlink()
change("", path=servers)
assert not prompt.exists()
clients.chmod(0o666)
change("guest", error="WriteFailed")
clients.unlink()
clients.symlink_to(servers)
change("guest", error="WriteFailed")
assert clients.is_symlink() and json.loads(servers.read_text()) == []
print("Pairing grants, reductions, revocation during approval, isolation and tamper checks passed.")
TEST
FIXTURE
