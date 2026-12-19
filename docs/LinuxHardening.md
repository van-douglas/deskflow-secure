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

## Phase 3 — Separate desktop access from the network core

Install the matching GUI, core and system services together. Quit any older instance before launching the new package. Existing Phase 2 identities, pairings and network rules still apply. No additional service or listening port is required. The core starts two children from the installed executable. While sharing, `ps -C deskflow-core,deskflow-input,deskflow-clip -o pid,ppid,comm` shows the three roles. All run under your desktop account.

| Process | Access it needs | Limits during sharing |
| --- | --- | --- |
| `deskflow-core` | Approved LAN sockets, TLS, the signer channel, layout and session routing | Cannot open a new desktop or D-Bus socket. It can still see plaintext exchanged with approved peers. |
| `deskflow-input` | Local display, portal session, pointer and keyboard | No LAN broker or signer. Keyboard events require a keyboard grant. Only a client can receive synthetic network input. |
| `deskflow-clip` | Selection cache, bounded transfers and the protected grant file | Cannot create sockets after setup. On X11 it retains a dedicated display connection. On Wayland it receives selection pipes. |

### Private control channels

The GUI passes the core a private socket at launch. Linux has no named core control socket to find or reconnect to. A standalone core has no GUI controller. The GUI checks the child process and the core checks its launcher. This binds a running session to its launcher. It does not certify the launcher's executable or environment.

Each worker has separate request and event channels. A third channel carries local clipboard requests between the two workers. The channels use [Unix sequenced packets and per-message credentials](https://man7.org/linux/man-pages/man7/unix.7.html), a process descriptor for the expected peer, increasing sequence numbers and a 16 KiB payload limit. The receiver rejects unexpected senders, duplicate or skipped sequence numbers, malformed lengths and unsolicited descriptors. An unknown operation, lost worker or failed sandbox stops sharing. Restart Deskflow after fixing the reported error.

### Input and clipboard grants

The core reports the fingerprints of authenticated, connected peers. Both workers independently read the system grants and check that the file is still current before using a permission. With multiple clients, the workers enable the capabilities needed by the group. The server enforces the permissions of each individual destination. Workers rely on the core to report which peers are live. A compromised core could claim an existing grant or misuse a capability within that grant.

The clipboard worker and core exchange sealed memory files, capped at the configured limit and an absolute 64 MiB. Incomplete pipe reads, excessive sizes and recognized private-key text are rejected. A change to the active grant set clears cached transfers. The clipboard worker releases only a snapshot requested by the local input worker. See [Phase 4](#phase-4--minimize-sensitive-data) for the controls.

On Wayland the [clipboard portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Clipboard.html) associates selection requests with the desktop session. The input worker opens the pipe and passes it to the clipboard worker for reading, conversion or writing. The input worker still holds session authority and briefly has the descriptor. Compromising that worker could expose the selection. X11 clients that share one display can also have broader desktop access than the application intends.

### System restrictions and remaining risks

The workers start before the core obtains its signing channel. The core discards unrelated inherited descriptors and closes its identity approval bus after startup. The existing network policy applies before desktop work. Role-specific [seccomp filters](https://man7.org/linux/man-pages/man2/seccomp.2.html) restrict process creation, execution, cross-process memory access and sockets. [Landlock](https://docs.kernel.org/userspace-api/landlock.html) limits new file opens. The input worker can update portal state in `$XDG_STATE_HOME/Deskflow/` (normally `~/.local/state/Deskflow/`). The first run moves an existing `Deskflow.state` file there. Logs, when enabled, use the configured file. External rotation or replacing an allowed configuration file can require a restart.

File restrictions apply after initialization. Already open descriptors retain their authority. Where the kernel and headers support Landlock thread synchronization, the rules also cover pre-existing threads. On older systems, existing library threads may retain broader file access. The GUI, login session, compositor, system services and installed software remain trusted. These controls limit the effects of a compromise. They cannot protect a fully compromised desktop. Use Wayland where possible and leave keyboard and clipboard permissions off unless needed.

## Phase 4 — Minimize sensitive data

Install the same package on both computers. Existing pairings and network rules still apply. The first Wayland connection after upgrading or changing permissions can prompt for desktop access again.

### Send one clipboard item

1. In GTK, open **Identity and Pairings** on each computer. Allow clipboard access only for the intended peer. Each new permission requires administrator approval.
2. On **both** computers, open **Preferences → Clipboard**, enable **Send and receive individual items**, and choose **Send current clipboard**. Save before connecting. The default shortcut is **Ctrl+Alt+C**. You can choose Ctrl+Alt or Ctrl+Super with a letter. Each computer uses its own shortcut. Avoid a combination already used by the desktop or another Deskflow shortcut.
3. To send from a Wayland desktop to a laptop, press **Ctrl+C**, release all keys, then press **Ctrl+Alt+C** (or your chosen shortcut) on the desktop keyboard. Move the pointer onto the laptop within **10 seconds** and paste with **Ctrl+V**. If the pointer is already on the laptop, the desktop shortcut sends immediately. To send back, leave the pointer on the laptop and use the laptop keyboard for its send shortcut.
4. Release the keys and press the full shortcut again for another transfer. During Wayland capture, Deskflow ignores a send shortcut if its modifiers carried over from a previous shortcut or came only from a desktop modifier report. A failed press creates no request for the next copy. If the shortcut is unavailable, check the desktop's global shortcut permissions and Deskflow log. Desktop shortcut assignments may override the requested keys.

Clipboard sharing defaults to off. Copying or switching screens alone never sends anything. While the pointer is on the Wayland server, the shortcut authorizes one crossing for the current clipboard offer. Deskflow reads the data only after the switch. A reported clipboard change, a peer change, stopping sharing or a timeout cancels the authorization. The desktop must report the offer before the shortcut. If it does not, move to the client and press the shortcut again on the server keyboard.

An X11 server with the pointer at home can send to a sole eligible client. With several eligible clients, move to the intended destination. A client sends only to its server. The server never forwards a client's clipboard to another client.

[Wayland clipboard access](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Clipboard.html) requires compatible portals on both desktops. InputCapture requires version 2 for clipboard support and allows access only during capture. If the portal declines or lacks clipboard access, input can still work. Deskflow does not fall back to polling or force another clipboard permission prompt.

### Diagnose a missing paste on GNOME

Send a harmless word. Within one minute, use the **Paste** menu in a plain text editor on the client. If the old item appears, open **View Log** on the client.

| What the client reports | What to check |
| --- | --- |
| Clipboard item blocked, or a zero limit on an older build | Check **Send and receive individual items**, a positive size limit and **Allow clipboard** for the intended pairing on both computers. |
| Received a clipboard item from the server | The network transfer completed. Older builds say “clipboard was updated” at this point, before checking desktop ownership. |
| No clipboard permission or a pending desktop session | Finish the GNOME **Remote Desktop** prompt. Check **Allow Remote Interaction** and **Allow Clipboard Access** if you intend to grant them. Send a new item after approval. |
| Requesting clipboard ownership | Deskflow asked the portal to publish the item. Look for an ownership confirmation or a warning. |
| Supplied the clipboard item to the desktop portal | Deskflow completed a write. A clipboard manager can request the item before the editor does. Try a fresh item in another editor. |

At startup Deskflow waits up to two seconds for the portal to process the clipboard request before starting the desktop session. The portal still has to grant clipboard access. This permission controls local publication. The receiving core can already have received the item over the authenticated connection. To prevent sending to a peer, remove its clipboard permission on the sending computer.

To review a remembered GNOME decision, select **Preferences → Clipboard → Ask for desktop permissions again** on the Wayland client and save. This forgets the client's saved session token for the next connection. Pairings and administrator permissions stay unchanged.

If **Ctrl+V** types a letter, open **Keyboard Check** in the client's main menu. Try **Ctrl+A** and **Ctrl+V** with the laptop keyboard, then with the shared keyboard. Compare the last Ctrl event and the modifiers GTK received with the letter. The check only runs while the dialog has focus. It does not read the clipboard or log keyboard events.

### Stop sharing

Use **Stop** in the main window or **Ctrl+Alt+Shift+Esc** on either computer. Global shortcuts depend on the desktop, its permissions and key conflicts. Verify the shortcut before relying on it. The main window remains available if a binding fails.

Linux requires a live session bus and an active, unlocked [logind session](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.login1.html). The input worker watches for lock, loss of session activity, logout, suspend, shutdown, loss of the bus or logind, and GNOME and freedesktop screensaver activation. A stop closes the private channels, releases held input and ends the sharing session. Unlocking or resuming does not restart it. Use **Start Sharing** and **Connect** again. The last authenticated peer disconnecting also ends sharing, including after loss of connectivity. A change to the set of required permissions can require restarting sharing. The initial connection can still retry before a peer is authenticated.

### What the controls cover

The input worker waits for verified peers before starting Wayland input sessions. It requests keyboard access only for a keyboard grant. Clipboard access requires an enabled local preference, a negotiated size limit and a clipboard grant. The portal can also ask to register the emergency shortcut independently of keyboard sharing. The input worker discards restore tokens from sessions with different permissions and omits tokens from logs.

Only the input worker can initiate a read over the private worker channel. The clipboard worker exposes one sealed snapshot to the core, consumed on the first fetch and discarded after three seconds if unused. The receiving cache is separate. Deskflow stops serving received items after 60 seconds and clears buffers on revocation or disconnect. The network core can see a transferred item in plaintext. The destination, applications and clipboard history tools may retain copies indefinitely.

These controls reduce accidental transfers. They cannot authenticate human intent on a compromised desktop. A peer allowed to send keyboard or pointer input can operate other applications. A trusted peer with clipboard access can replace the destination clipboard. Software on a shared X11 display can synthesize events or directly access selections. The desktop must report lock and session changes promptly. Private-key detection and recognized password-manager hints cannot identify every sensitive item. Leave clipboard permission off for peers that do not need it.

## Planned phases

| Phase | Work | Verification goal |
| --- | --- | --- |
| 5 — Enforce application isolation | Constrain files, D-Bus services and process execution. Evaluate AppArmor or SELinux profiles and maintain negative tests. | Attempts to open unrelated data, call unrelated services or execute arbitrary programs fail in automated tests. |

See [build and test instructions](dev/build.md) for the isolated policy and TLS tests.
