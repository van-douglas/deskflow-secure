#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
set -eu
examples=$(realpath "$(dirname "$0")/../../../deploy/linux")
# Keep both machines, their addresses and all nft changes inside a disposable sandbox.
timeout 30s bwrap --unshare-user --uid 0 --gid 0 --unshare-net --unshare-ipc --unshare-pid --die-with-parent \
  --cap-add CAP_NET_ADMIN --cap-add CAP_SYS_ADMIN --ro-bind /usr /usr --ro-bind-try /lib /lib \
  --ro-bind-try /lib64 /lib64 --dev /dev --proc /proc --tmpfs /tmp --tmpfs /etc \
  --ro-bind "$examples/deskflow.nft.example" /server.nft \
  --ro-bind "$examples/deskflow-client.nft.example" /client.nft \
  --clearenv --setenv HOME /tmp --setenv PATH /usr/bin:/usr/sbin --chdir /tmp python3 - <<'PY'
import subprocess as sp
import sys

def run(*args):
    sp.run(args, check=True)

# Only enter the network namespace of this child in the new PID namespace.
peer = sp.Popen(["unshare", "--net", "sh", "-c", "echo ready && exec sleep 30"], stdout=sp.PIPE)
if peer.stdout.readline() != b"ready\n":
    sys.exit("Could not create the client network")
client = ["nsenter", "--target", str(peer.pid), "--net"]
server = []
run("ip", "link", "add", "enp3s0", "type", "veth", "peer", "name", "enp2s0")
run("ip", "link", "set", "enp2s0", "netns", str(peer.pid))
for side, dev, addr, other in [(server, "enp3s0", "2", "4"), (client, "enp2s0", "3", "5")]:
    run(*side, "ip", "link", "set", dev, "up")
    for ip in [addr, other]:
        run(*side, "ip", "addr", "add", "192.168.50." + ip + "/24", "dev", dev)
    run(*side, "ip", "-6", "addr", "add", "fd00::" + addr + "/64", "nodad", "dev", dev)

listen = """
import socket, sys
addr, port = sys.argv[1:]
with socket.socket(socket.AF_INET6 if ':' in addr else socket.AF_INET) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, int(port)))
    s.listen()
    print('ready', flush=True)
    with s.accept()[0] as conn:
        conn.sendall(b'OK')
"""
connect = """
import socket, sys
src, dst, port, expected, sport = sys.argv[1:]
with socket.socket(socket.AF_INET6 if ':' in src else socket.AF_INET) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((src, int(sport)))
    s.settimeout(0.6)
    try:
        s.connect((dst, int(port)))
    except TimeoutError:
        if expected != 'blocked':
            raise
    else:
        if expected != 'allowed' or s.recv(2) != b'OK':
            sys.exit('Unexpected connection or reply')
"""

def probe(src, dst, port, expected, reverse=False, sport=0):
    sender, receiver = (server, client) if reverse else (client, server)
    print(src, sport or "ephemeral", "->", dst, port, expected, flush=True)
    with sp.Popen([*receiver, "python3", "-c", listen, dst, str(port)], stdout=sp.PIPE) as child:
        try:
            if child.stdout.readline() != b"ready\n":
                sys.exit("Listener failed")
            run(*sender, "python3", "-c", connect, src, dst, str(port), expected, str(sport))
        finally:
            child.terminate()

# First prove reachability. Then test each endpoint independently.
for side, role in [(None, "baseline"), (server, "server"), (client, "client")]:
    print(role, flush=True)
    if side is not None:
        for args in [["--check"], [], []]:
            run(*side, "nft", *args, "-f", "/" + role + ".nft")
    expected = "allowed" if side is None else "blocked"
    probe("192.168.50.3", "192.168.50.2", 24800, "allowed")
    probe("192.168.50.5", "192.168.50.2", 24800, expected)
    probe("192.168.50.3", "192.168.50.4", 24800, expected)
    probe("192.168.50.2", "192.168.50.3", 24800, expected, reverse=True)
    # A new connection from the service port must never count as a reply.
    probe("192.168.50.2", "192.168.50.3", 24801, expected, reverse=True, sport=24800)
    probe("fd00::3", "fd00::2", 24800, expected)
    probe("192.168.50.5", "192.168.50.4", 24801, "allowed")
    if side is not None:
        run(*side, "nft", "delete", "table", "inet", "deskflow_24800")
peer.terminate()
peer.wait()
PY
