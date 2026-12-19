# Linux malware hardening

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

### Limits

Phase 1 protects the trust decisions that the installed core enforces. A program with the same UID can still revoke access, cause prompts or disrupt sharing. It may also reach an unlocked desktop credential store. The local private key, desktop session, running code, operating system, administrator and paired devices remain trusted. A compromised endpoint can observe data legitimately shared with it. Keep untrusted programs isolated from the session and credential store. A writable build directory is unsuitable for enforcing the integrity of the executable.

## Planned phases

| Phase | Work | Verification goal |
| --- | --- | --- |
| 2 — Isolate the private identity | Move key operations into a restricted service with its own account. Authenticate callers and evaluate hardware-backed keys. | The GUI cannot export the private key, and unrelated programs cannot request signatures. |
| 3 — Separate sensitive capabilities | Separate input handling, network access, identity operations and authorization. Give each process only the needed IPC and desktop permissions. | Compromising a single component does not automatically expose every capability. |
| 4 — Minimize sensitive data | Request clipboard access only when enabled, offer one-time transfers, stop sharing on lock, clear buffers and provide an emergency disconnect. | A mouse-only session never requests clipboard access, and lock or disconnect stops further sharing. |
| 5 — Enforce application isolation | Constrain files, D-Bus services and process execution. Evaluate AppArmor or SELinux profiles and maintain negative tests. | Attempts to open unrelated data, call unrelated services or execute arbitrary programs fail in automated tests. |

See [build and test instructions](dev/build.md) for the isolated policy and TLS tests.
