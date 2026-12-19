#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
set -eu
umask 077

# Give the fixture namespace-local ownership. Do not touch host policy or interfaces.
binary=$(realpath "${1:?Pass the path to SecureSocketTests}")
policy=$(mktemp -d)
file=$policy/network-0.conf
trap 'rm -f "$file" "$policy/original"; rmdir "$policy"' EXIT

run_isolated() {
  bwrap --unshare-user --uid 0 --gid 0 --unshare-net --unshare-ipc --unshare-pid --die-with-parent \
    --ro-bind /usr /usr --ro-bind-try /lib /lib --ro-bind-try /lib64 /lib64 \
    --dev /dev --proc /proc --tmpfs /tmp --dir /etc --tmpfs /etc/deskflow --ro-bind "$policy" /policy \
    --ro-bind "$binary" /test --clearenv --setenv HOME /tmp --setenv XDG_CONFIG_HOME /tmp/config \
    --setenv XDG_RUNTIME_DIR /tmp --chdir /tmp --setenv PATH /usr/bin /usr/bin/sh -eu -c '
      chmod --reference=/policy /etc/deskflow
      cp -a /policy/. /etc/deskflow/
      exec /test "$1"
    ' sh "$1"
}

run_isolated --expect-blocked
for ip in 127.0.0.1 ::1; do
  printf '%s\n' "lo $ip 24800" "accept $ip" "connect $ip" > "$file"
  run_isolated --confined
done
chmod 0644 "$file"
run_isolated --expect-blocked
chmod 0660 "$file"
run_isolated --expect-blocked
chmod 0600 "$file"
chmod 0770 "$policy"
run_isolated --expect-blocked
chmod 0700 "$policy"
mv "$file" "$policy/original"
ln -s original "$file"
run_isolated --expect-blocked
