# Linux network policy

Linux sharing is off until an administrator approves a network on each machine. These rules apply to GTK, the Qt interface and direct launches of `deskflow-core`. They also apply to encrypted sessions. The Linux controls require [Landlock ABI 4 or newer](https://docs.kernel.org/userspace-api/landlock.html), [seccomp filtering](https://man7.org/linux/man-pages/man2/seccomp.2.html) and access to `/proc/self/fd`. The application refuses normal startup if it cannot establish kernel isolation. The exact commands `--help` and `--version` can print metadata without starting sharing.

**Upgrading from an older build?** Install the current system package and [pair both machines again](LinuxHardening.md). Linux requires administrator approval to start a sharing session, trust new peer identities and add permissions. User-owned pairing files are ignored.

## Set up two computers in GTK

Start Deskflow on both computers. **Network Setup** opens automatically when there is no usable policy file. If you cancel, sharing stays blocked. Choose **Set Up Network** to continue later. To change an existing policy, stop sharing and choose **Network Setup** from the main menu or **Preferences → Connection**.

1. Choose **Server** on the computer with the keyboard and mouse. Choose **Client** on the computer you want to control.
2. Choose the connection to your trusted local network on each computer. The wizard lists active private addresses without scanning for peers. Use the refresh button after connecting to a different network. Leave the TCP port at `24800` unless you need a different port. Both computers must use the same one.
3. Enter the address shown on the **other** computer. Your own address stays visible below the entry. The server accepts connections from the client addresses you list. The client connects to the listed server addresses. Use commas for multiple computers.
4. Review the role, local address, interface, port and each peer. **Authorize** opens the system’s administrator prompt. Check the request before approving it. GTK never asks you to type a password into Deskflow.
5. After **Deskflow policy saved**, review **Firewall not checked**. Select **Quit Deskflow** and reopen it from the desktop on both computers. A fresh launch starts the restricted socket helper with the approved policy. The client’s server address is filled in automatically.
6. On the server, add the client’s exact Deskflow computer name in **Screen layout**. Choose **Start Sharing** on the server and **Connect** on the client. Approve local identity use for the role and addresses you selected. Verify both pairing codes on the actual computers before granting keyboard or clipboard permissions.

The wizard sets up one role at a time. **Replace current policy** replaces the entire per-user file, including rules for the other role and any comments. For a machine that needs to act in both roles, use the manual procedure below. Keep addresses stable, for example with DHCP reservations.

### If the client keeps retrying

Open **Preferences → Connection** on both computers. **Firewall not checked** lists the traffic Deskflow needs. This is guidance for your administrator. Deskflow does not inspect the host firewall or request permission to change it.

- The client initiates an **outbound** TCP connection to the approved server address and port. The client needs no incoming listening port for this role.
- The server accepts **inbound** TCP connections on its approved address and port from the listed clients. If an exception is needed, restrict it to those addresses on the trusted network. Keep your usual administrator authentication requirements in place.

For example, the client at `192.168.50.3` connects from an ephemeral source port to the server at `192.168.50.2` on TCP port `24800`. A firewall can block that connection even after Deskflow’s policy has been approved.

If both firewalls already permit this traffic, check **View Log** on the client and server. A retry can also mean the server is stopped, a desktop permission was denied or pairing is incomplete. **Screen layout** shows saved positions. A client appears as connected only after authentication and the Deskflow handshake.

### Administrator approval

The Linux system package installs a small [Polkit](https://polkit.pages.freedesktop.org/polkit/polkit.8.html) service on the system D-Bus. It authenticates each change for an active local session. The service identifies the caller from the bus, validates the interface and peers again, and atomically installs a root-owned policy. A [file access control list](https://man7.org/linux/man-pages/man5/acl.5.html) gives the calling user read access. The owning group and other users have no access. The network wizard does not grant pairing permissions or change firewall rules. A separate action in the same service manages [pairing and permission changes](LinuxHardening.md).

If authorization is unavailable, make sure the system package, Polkit daemon and desktop authentication agent are installed and running. Use the installed core. Manual network configuration still requires the [identity service and authorization](LinuxHardening.md). A filesystem without POSIX ACL support, an unsafe file, or an unreadable existing policy requires administrator attention. Do not run the GUI as root.

## Manual setup for administrators

1. On each machine, run `id -u` as the desktop user and `ip -brief address` to identify the local interface and address. Use stable addresses on the same directly connected, trusted network. Confirm both computers' identities independently.
2. An administrator creates `/etc/deskflow/network-UID.conf` on each machine, substituting the local numeric user ID for `UID`. For example, user 1000 reads `/etc/deskflow/network-1000.conf`. Use a root-owned directory such as `root:root` mode `0755`. Make the regular file owned by root with a private group containing only the intended user, mode `0640`. Deskflow rejects symlinks, world-readable policy files and group- or world-writable files or directories. The user must have read access to the file. Keep secrets out of this file.
3. Replace the example device names and addresses below with the ones you verified. Include only the directions needed. Both machines must use the same TCP service port.
4. Restart Deskflow on both machines. In GTK, **Preferences → Connection** shows the policy for the selected role. Select **Server** on the machine sharing its keyboard and mouse. On the other machine select **Client** and enter the approved numeric server address without a port.
5. Verify both pairing codes on the actual devices and grant only the needed keyboard and clipboard permissions. An allowed IP alone cannot authorize a peer to access input or clipboard data.

The server at `192.168.50.2` accepts just one client.

```text
enp3s0 192.168.50.2 24800
accept 192.168.50.3
```

The client at `192.168.50.3` can initiate connections only to that server.

```text
enp2s0 192.168.50.3 24800
connect 192.168.50.2
```

The first line gives the interface name, local address and TCP service port from 1024 through 65535. A client uses an ephemeral source port. Add up to 32 distinct `accept` and 32 distinct `connect` entries. At least one entry is required. Blank lines and lines beginning with `#` are ignored. The whole file must fit in 8192 bytes.

Use one address family per file. The parser accepts canonical private IPv4 addresses in `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`, or IPv6 unique local addresses in `fc00::/7`. Enter individual addresses, without CIDR suffixes, brackets, zones, hostnames or wildcards. Loopback tests can use `lo` with only `127.0.0.1` or only `::1`. Every listed peer must pass the interface subnet check. Point-to-point links are excluded.

## Restrict the TCP port on both computers

The kernel can complete a TCP handshake before Deskflow rejects a source address. Use the host firewall to drop those packets. In GTK, choose **Export firewall rules** beside **Firewall not checked** after setup or in **Preferences → Connection**. Export separately on each computer. The [server example](../deploy/linux/deskflow.nft.example) and [client example](../deploy/linux/deskflow-client.nft.example) match the manual setup above.

The export reserves the port **for every application and user on the host**. It allows the approved direction, address pairs and interface through this filter, with replies on established connections. It drops other traffic using that TCP port, including IPv6 on an IPv4 setup. Existing firewall rules can still deny the connection. Keep any required exceptions equally narrow. The client needs no inbound exception for a new connection.

Have an administrator review the entire file, including both directions if the policy supports both roles. Use a protected, administrator-owned copy. On systems with [nftables](https://netfilter.org/projects/nftables/manpage.html) supporting `destroy table`, the following commands check, load and display the example port's rules.

```sh
sudo nft --check --file /etc/deskflow/deskflow-24800.nft &&
sudo nft --file /etc/deskflow/deskflow-24800.nft &&
sudo nft list table inet deskflow_24800
```

Loading replaces the entire `inet deskflow_24800` table. Check for conflicts first. Configure persistence using the existing firewall manager and verify after reboot. Export and review again after a change to addresses, interface, peers or role. A port change uses a new table. Review and retire the old table and any obsolete exceptions separately.

## Change or revoke access

Stop sharing before maintenance. Remove an address or direction to revoke it, or remove the policy to block all sharing. Restart Deskflow after a change, including replacement of the file with an identical copy. A running core checks the policy, interface and helper once per second and requests shutdown on failure. Scheduling, helper timeouts and clean shutdown can delay this. For an immediate packet cutoff, use the host firewall. Also revoke the pairing under **Identity and pairings** if the machine is no longer trusted.

If GTK still displays **Network access blocked** after reopening Deskflow, verify the numeric user ID, ownership, file permissions and syntax. If the approved interface is unavailable, check that the exact address is still assigned and that all peers are on its subnet. Portable settings and command-line settings files cannot widen the policy. Linux also disables pointer enter and leave commands. The application no longer checks for updates. Arrange security updates through your software distribution process.

## What the controls cover

- The GUI and core cannot create IP sockets or initiate a direct TCP bind or connect. A separate unprivileged helper starts before Deskflow loads identities or input data. It closes unrelated descriptors and restricts filesystem reads to the original policy file. The kernel limits the helper to the selected IP family, TCP socket type and permitted bind and connect ports.
- The helper accepts requests by peer index over a private Unix socket. It binds TCP sockets to the named interface and address, disables gateway routing and sets a hop limit of one. It keeps the listening socket and passes only approved connections to the core. The core rechecks the endpoint before TLS. Deskflow performs no forward or reverse DNS lookups for sharing.
- [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) handshakes exchange public certificates before pairing. Each side checks the certificate against its saved pairing before sending or accepting Deskflow application data. The client also checks the pinned server address and port. The server checks the paired client name in the authenticated greeting before starting sharing. Verify pairing codes on both machines. A device that takes over a previously approved IP still needs the paired private key.
- This is a limit on Deskflow's direct networking. The helper, operating system, local IPC services and approved computers remain trusted. An approved peer, VPN, bridge, desktop service or another local application could relay traffic. A hostile process with control of the desktop session or administrator privileges is outside this boundary. The GUI and core still need local access to desktop services, settings and identities. Filesystem isolation of the helper does not isolate all desktop applications from each other.
