# Linux malware hardening

For the current Linux package, follow both the pairing instructions and the [Phase 2 upgrade steps](#upgrade-from-phase-1).

## Phase 1 — Protect pairing decisions

A program running as your desktop user can normally edit files owned by that user. Deskflow now keeps Linux peer identities and keyboard and clipboard grants under administrator control. This applies to GTK, Qt and the standalone core. Network permission and pairing are separate requirements. An approved address alone grants no access to input.

### Upgrade and use

1. Quit old copies on both computers. Install the matching system package on each, including its setup helper, system D-Bus service and Polkit actions. Launch the installed application as your regular user. Keep the network policy and firewall restricted to the intended peers as described in [Linux Network Setup](LinuxNetwork.md).
2. Pair each computer again. Deskflow ignores the old user-owned `*.paired.json` files and leaves them untouched. Importing them automatically could grant access based on an untrusted edit. Older builds still use those files, so avoid running them after the upgrade.
3. Choose only the permissions you need. Mouse access is part of every pairing. Keyboard and clipboard start disabled in the GTK pairing dialog. Check both verification codes on the physical devices. In the system approval prompt, check the other computer’s code, its name or endpoint, and every requested permission. Cancel unexpected prompts.
4. In GTK, use **Identity and Pairings** to change permissions or forget a peer. Adding a peer or enabling either permission requires administrator authorization. Turning permissions off and forgetting a peer need no password. If a change adds one permission and removes another, the entire change requires approval. To revoke immediately, remove permissions in a separate operation first.
5. If the service is unavailable or you cannot confirm a revocation, stop sharing. Keep it stopped until the protected record has been checked. Revoke the corresponding pairing on the other computer too. Data already delivered to a peer cannot be recalled.

### Administration and enforcement

The system bus activates `org.deskflow.NetworkSetup1`. Its `ChangePairing` method derives the account from the bus connection and accepts one peer change. It never accepts a destination path, UID or replacement database from a caller. The helper compares the proposed change against the protected state. [Polkit](https://polkit.pages.freedesktop.org/polkit/polkit.8.html) action `org.deskflow.network.pair` requests fresh administrator authentication for each grant in an active local session. Local administrator rules can change how Polkit authenticates. Deskflow does not configure a hardware token or require a particular authentication factor.

The service rechecks the sender after authorization and the file revision under a lock before committing. A revocation can proceed while a prompt is open. An older approval cannot restore a revoked grant. The service atomically replaces a root-owned file and gives just the requesting account a read ACL.

| File | Contents |
| --- | --- |
| `/etc/deskflow/clients-UID.json` | Client certificate fingerprints, names and permissions accepted by this server |
| `/etc/deskflow/servers-UID.json` | Server certificate fingerprints, numeric endpoints and permissions accepted by this client |
| `/etc/deskflow/network-UID.conf` | Separately approved interface, addresses and directions |

Replace `UID` with the numeric desktop user ID. A missing pairing file means no peers are trusted for that role. An unsafe, unreadable or malformed file blocks authentication. Service-generated files use a canonical JSON encoding. Manage pairings through the UI to preserve validation and ACLs.

The core checks the pairing file used during authentication before processing connected socket events. It also polls idle connections every 250 milliseconds. A replacement, removal or change to that file ends **all sessions using that role’s previous file**, including unaffected peers. A reconnect requires fresh verification against the current record. Scheduling and in-flight work can delay disconnection.

Check the installed actions and service registration with the following commands. The helper normally exits when idle.

```sh
pkaction --action-id org.deskflow.network.configure
pkaction --action-id org.deskflow.network.pair
busctl --system --activatable list | grep org.deskflow.NetworkSetup1
```

## Phase 2 — Isolate the private identity

Linux now keeps the long-term Ed25519 private key in a separate service. The GUI can display the public certificate fingerprint. The core can ask the service to sign a TLS handshake during an approved session. Neither process receives the private key. This applies to GTK, Qt and direct core launches.

### Upgrade from Phase 1

1. Stop sharing on both computers. In **Identity and Pairings**, forget the old pairing on **both** sides. Retiring an identity locally cannot remove trust in the old key on another computer. Repeat for every peer. Keep your network policy, firewall rules and screen layout.
2. Install the [complete Linux package](dev/build.md) on both computers. Start the installed application as your desktop user. The service creates a new identity for your numeric user ID on first use. The old certificate path, PEM files and desktop keyring entries are ignored and left untouched. Secure any backups and retire the old secrets separately after verifying the upgrade.
3. Choose **Start Sharing** or **Connect**. Check the system prompt for the role, local address, interface, port and peers. Approve only a session you intended to start. Automatic startup also requires approval. Each new core process needs a fresh authorization under the shipped policy. Retries in the same process reuse that authorization.
4. Compare the new codes on both physical computers, pair again and review the requested permissions. The identity prompt authorizes local key use. The separate pairing prompt authorizes a particular peer and its permissions.
5. To replace a key later, stop sharing and choose **Identity and Pairings → Replace Certificate**. Approve the replacement, forget that computer on its peers and pair again. Certificates last one year. Replace an expired certificate explicitly. If an unexpected fingerprint appears, stop and check the other machine independently.

### What the system checks

- The system bus activates the root-owned setup helper and the separate `org.deskflow.Identity1` signer. The helper derives the UID and PID from the bus. The public certificate request takes no account argument. Only root can call the signer directly.
- Before and after Polkit approval the helper checks the installed, root-owned core executable by device and inode, the caller and the network policy for the requested role. A process descriptor tracks the original process across the prompt. A small child makes the executable comparison before returning a yes or no answer. It runs outside the helper's [Landlock domain](https://docs.kernel.org/userspace-api/landlock.html#ptrace-restrictions) because accessing another domain's process metadata is restricted. Seccomp permits only metadata checks, reading and writing its private channel, and exiting.
- The signer runs as `deskflow-id`. Its systemd unit denies IP networking, hides home directories, drops capabilities and restricts persistent writes to `/var/lib/deskflow-identity` (0700). Each `UID.pem` (0600) contains the certificate and an **unencrypted software private key**. Protect offline disks and backups. Before reassigning a numeric UID, retire its identity, network policy and trust records.
- The signer checks the expected certificate fingerprint before opening a session or replacing a key. The [OpenSSL provider](https://docs.openssl.org/3.5/man7/provider-signature/) in the core holds a public key and a private Unix socket. On every request the signer checks the live process, [kernel-supplied UID and PID](https://man7.org/linux/man-pages/man7/unix.7.html) and the role-specific [TLS 1.3 CertificateVerify format](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.3). It accepts only the two transcript hash sizes used by Deskflow. Peer certificate pinning and permission checks still precede application data.
- Replacing a key closes that user's signing channels. The core checks the channel once per second and requests shutdown on loss. There can be a delay while the core stops. If authorization or signing fails, sharing cannot fall back to a desktop key or passwordless mode.

### Troubleshooting

Use the following checks after installation. Requesting the public certificate activates the services and creates the identity if missing. The command discards the public bytes.

```sh
getent passwd deskflow-id
pkaction --action-id org.deskflow.network.use-identity
pkaction --action-id org.deskflow.network.rotate-identity
busctl --system call org.deskflow.NetworkSetup1 /org/deskflow/NetworkSetup1 org.deskflow.NetworkSetup1 GetIdentity >/dev/null
systemctl status deskflow-identity.service
```

If authorization fails, check that the desktop has a Polkit agent and that the installed core and services came from the same package. A development build in a writable checkout cannot obtain a signing channel. Restrictive local policies that prevent the helper from checking the executable also block startup. Do not run the GUI as root.

### Remaining risks and hardware options

Same-user malware can still cause prompts, revoke access, disrupt the desktop or attempt to influence a legitimate launch. Checking the executable cannot establish the integrity of all libraries or code running inside it. A compromised approved core can request correctly formatted signatures for its role and observe session data. The signer cannot establish which network peer a supplied transcript hash represents. The network broker, TLS verification and protected pairing records enforce separate checks. Root, the signer, the operating system and both endpoints remain trusted.

The shipped service uses software keys. A YubiKey used for administrator authentication does not automatically store Deskflow's key. [Yubico documents Ed25519 support on compatible PIV firmware](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-piv.html). A future token backend would need on-device generation, restricted access, PIN or touch policy, reconnect testing and recovery on token loss. The [TPM2 OpenSSL provider](https://github.com/tpm2-software/tpm2-openssl/blob/master/docs/asymmetric.md) documents RSA and ECDSA signing. Those signature schemes cannot directly replace Deskflow's required Ed25519 identity. No hardware backend is enabled.

## Planned phases

| Phase | Work | Verification goal |
| --- | --- | --- |
| 3 — Separate sensitive capabilities | Separate input handling, network access, identity operations and authorization. Give each process only the needed IPC and desktop permissions. | Compromising a single component does not automatically expose every capability. |
| 4 — Minimize sensitive data | Request clipboard access only when enabled, offer one-time transfers, stop sharing on lock, clear buffers and provide an emergency disconnect. | A mouse-only session never requests clipboard access, and lock or disconnect stops further sharing. |
| 5 — Enforce application isolation | Constrain files, D-Bus services and process execution. Evaluate AppArmor or SELinux profiles and maintain negative tests. | Attempts to open unrelated data, call unrelated services or execute arbitrary programs fail in automated tests. |

See [build and test instructions](dev/build.md) for the isolated policy and TLS tests.
