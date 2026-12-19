#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
set -eu
binary=$(realpath "${1:?Pass the path to PrivateChannelTests}")
portal=$(realpath "$(dirname "$0")/input-portal.py")
# Only the synthetic session bus and portal exist inside this namespace.
exec timeout 20s bwrap --unshare-user --uid 0 --gid 0 --unshare-net --unshare-ipc --unshare-pid --die-with-parent \
  --ro-bind /usr /usr --ro-bind-try /lib /lib --ro-bind-try /lib64 /lib64 \
  --dev /dev --proc /proc --tmpfs /tmp --tmpfs /etc --dir /etc/deskflow \
  --ro-bind "$binary" /test --ro-bind "$portal" /portal.py --clearenv --setenv PATH /usr/bin \
  --setenv HOME /tmp --setenv XDG_CONFIG_HOME /tmp/config --setenv XDG_RUNTIME_DIR /tmp \
  --setenv XDG_SESSION_TYPE wayland --setenv DBUS_SESSION_BUS_ADDRESS unix:path=/tmp/test.bus \
  --chdir /tmp /usr/bin/sh -eu <<'EOF'
umask 077
chmod 700 /etc/deskflow /tmp
printf 'root:x:0:0:Test:/tmp:/bin/sh\n' >/etc/passwd
printf 'root:x:0:\n' >/etc/group
printf '[\n    {\n        "clipboard": false,\n        "identity": "test",\n        "keyboard": false,\n        "sha256": "%064d"\n    }\n]\n' 0 >/etc/deskflow/clients-0.json
dbus-uuidgen >/etc/machine-id
cat >/tmp/bus.conf <<'BUS'
<busconfig>
  <type>session</type>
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
python3 /portal.py &
portal=$!
while ! test -f /tmp/ready; do kill -0 "$portal"; sleep 0.02; done
export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
export DESKFLOW_TEST_ISOLATED_WAYLAND=1
# The confined workers cannot fork LeakSanitizer's tracing helper.
export ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1
/test waylandWorker
for event in lock suspend logout; do
  DESKFLOW_TEST_INTERRUPT="$event" /test lockWorker
done
touch /tmp/v2
mkdir -p /tmp/config/Deskflow
printf '[server]\nenableClipboard=true\n[core]\nclipboardShortcut=Ctrl+Alt+K\n' >/tmp/config/Deskflow/Deskflow.conf
sed -i 's/"clipboard": false/"clipboard": true/' /etc/deskflow/clients-0.json
exec /test waylandClipboard
EOF
