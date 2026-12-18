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
        assert action == "org.deskflow.network.configure" and flags == 1
        assert "on test0, TCP port 24800" in details["polkit.message"]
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
TEST
FIXTURE
