#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
set -eu
binary=$(realpath "${1:?Pass the path to PrivateChannelTests}")
# The test never connects to a compositor. A pipe stands in for the portal.
exec bwrap --unshare-user --uid 0 --gid 0 --unshare-net --unshare-ipc --unshare-pid --die-with-parent \
  --ro-bind /usr /usr --ro-bind-try /lib /lib --ro-bind-try /lib64 /lib64 \
  --dev /dev --proc /proc --tmpfs /tmp --dir /etc --tmpfs /etc/deskflow \
  --ro-bind "$binary" /test --clearenv --setenv HOME /tmp --setenv XDG_CONFIG_HOME /tmp/config \
  --setenv XDG_SESSION_TYPE wayland --setenv DESKFLOW_TEST_ISOLATED_DESKTOP 1 \
  --setenv PATH /usr/bin --chdir /tmp /usr/bin/sh -eu -c '
    umask 077
    chmod 700 /etc/deskflow
    mkdir -p /tmp/config/Deskflow
    printf "[server]\nenableClipboard=true\n" >/tmp/config/Deskflow/Deskflow.conf
    printf "[\n    {\n        \"clipboard\": true,\n        \"identity\": \"test\",\n        \"keyboard\": false,\n        \"sha256\": \"%064d\"\n    }\n]\n" 0 >/etc/deskflow/clients-0.json
    exec /test clipboardWorker
  '
