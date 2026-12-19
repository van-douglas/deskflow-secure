# Machine authentication and input privacy

**December 17, 2026 · Local changes based on 5254c3e9a**

This build requires both machines to upgrade and pair again. The previous plaintext and optional client authentication modes have been removed. The original audit and remediation remain historical records. The [Excel workbook](audit-findings.xlsx) tracks these eight follow-up items in **Transport**. DF-21 is a defense-in-depth upgrade. These entries come from engineering review and testing.

## What protects a connection

- Deskflow requires TLS 1.3 with mutual certificate authentication. Both sides verify a self-signed Ed25519 certificate, its validity period and a SHA-256 pin over the whole certificate. TLS verifies possession of each private key. Public certificate authorities are outside this trust model.
- [X25519MLKEM768](https://docs.openssl.org/master/man3/SSL_CTX_set1_groups_list/) combines classical X25519 and ML-KEM-768 for session key establishment. The two permitted record ciphers are AES-256-GCM and ChaCha20-Poly1305. Session tickets and session caching are disabled. If the required algorithms are unavailable, connection setup fails.
- [Ed25519](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ED25519/) provides classical signatures. **Authentication remains susceptible to a future quantum attack on Ed25519.** The post-quantum component covers key establishment.
- TLS covers input, clipboard contents and control messages between peers. Endpoints still see the plaintext. Packet sizes, timing, addresses and some diagnostic metadata remain visible. A compromised or malicious paired machine can use granted capabilities. Mouse control alone can trigger actions.

## Migration and operation

1. Upgrade both ends together. Build with OpenSSL 3.5 or later and a provider offering the required algorithms. On Linux install the [system identity service and matching core](../docs/LinuxHardening.md). On BSD install libsecret development files before building and run an unlocked Secret Service. A build without libsecret cannot generate GUI identities there.
2. Keep any required backup of the current settings and identity under access control. Existing RSA files are left in place. Outside Linux, use **Regenerate certificate** in Settings to replace a legacy or expired identity, or save a new unused certificate path to keep the old file. A new installation creates an identity automatically. No live user certificates were changed during this work.
3. Connect to the intended server address. On **each machine**, read the other machine's local verification code directly or through an independently authenticated channel. Compare the full fingerprints when possible. Type the other machine's 20 hexadecimal characters. On the server, enter the client's exact Deskflow computer name. The client binds the server to the configured host and port. The verification code is a stable 80-bit comparison value derived from the certificate fingerprint. It is public and is not a password or a one-time secret.
4. Pairing allows mouse control. Choose keyboard and clipboard access separately on each side. Both start unchecked. For clipboard sharing, also enable the server setting. Existing explicit server preferences may persist. Add the paired computer to the server layout if needed. The first untrusted connection closes and a new connection uses the saved grants. Declining an incoming pairing suppresses new server prompts for 30 seconds.
5. To revoke access, select **Forget a paired machine** in Settings for the current role. This removes the pin and restarts an active Core. Pair again to change grants, client name, server address or certificate. A failed check grants no access. If an unexpected change occurs, verify the machine independently before replacing any pin.
6. Generated certificates last 365 days. Regenerate before expiry and replace the pin on the other machine. Validity is checked at connection time. Rotation is manual. An already established session is not terminated solely because time has advanced. Remove retired secrets from the system credential store after checking that a rollback is unnecessary.

Linux uses [administrator-owned pairing files](../docs/LinuxHardening.md). On other platforms the pairing files are `tls/trusted-clients.paired.json` and `tls/trusted-servers.paired.json` under the settings directory. They contain public pins and local permissions. Protect the directory against writes by other accounts. Legacy unbound trust lists are ignored. Old security toggles can be removed by settings cleanup. The current PEM parser accepts up to 64 KiB, superseding the earlier DF-18 report.

## Changes and evidence

| ID and source | Risk | Change | Verification and limits |
|---|---|---|---|
| [DF-19](../src/lib/deskflow/ProtocolUtil.cpp) | High | Removed input identifiers from keyboard, mapping and numeric decoder traces and removed X11 property dumping. | Reviewed logging changes on all backends. Existing logs remain on disk. Timing, message sizes and mouse diagnostics can still be visible. |
| [DF-20](../src/lib/net/TCPSocketFactory.cpp) | High | Removed insecure modes from the factory, listeners, client, settings and GUI. Mutual TLS 1.3 is mandatory. | SecureUtilsTests rejected TLS 1.2 and missing client credentials. The secure socket test exchanged data on localhost. |
| [DF-21](../src/lib/net/SecureUtils.cpp) | Hardening | Required X25519MLKEM768, Ed25519 and AES-256-GCM or ChaCha20-Poly1305. No classical fallback. | Handshake tests checked the actual group, protocol and allowed cipher and rejected X25519 alone. Ed25519 signatures remain classical. |
| [DF-22](../src/lib/net/PeerTrust.cpp) | High | Added 20-character verification codes, full SHA-256 pins, host and port binding on clients, and an exact client name check on servers. | PairingTests checked code, name and grant inputs. PeerTrust tests covered wrong endpoints and duplicate identities. Full desktop pairing still needs a two-machine test. |
| [DF-23](../src/lib/gui/dialogs/SettingsDialog.cpp) | Medium | Check validity and signature at handshake. Generate one-year certificates. Support manual rotation and forgetting a peer with a Core restart. | Rejected expired and future-dated identities. Revoked client failed on localhost. No automatic renewal or forced expiry of an established session. |
| [DF-24](../src/apps/deskflow-identity/main.cpp) | High | Linux uses a dedicated signing account and per-session Polkit approval. Other interfaces use the platform credential store. | Linux isolation, key export denial and rotation tested with synthetic keys. Windows service access and macOS Keychain need native tests. |
| [DF-25](../src/lib/client/Client.cpp) | High | Both grants default off during pairing. Enforce local grants during transmission and handling. New server configurations default to clipboard off. | Tested disabled grants across five protocol versions, GUI defaults, socket grants and the configuration default. Mouse access is inherent in pairing. |
| [DF-26](../src/lib/deskflow/Clipboard.cpp) | Medium | Limit forwarding to 60 seconds per ownership change, honor selected privacy hints, block recognized private key headers and wipe selected buffers. | ClipboardTests covered a synthetic key header and clearing. Native clipboard markers, elapsed-time forwarding and OS clipboard history require separate checks. |

## Local verification

On Linux with OpenSSL 4.1.1 and Qt 6.12.1, all **36 of 36** CTest executables passed in Release and in the Clang AddressSanitizer and UndefinedBehaviorSanitizer build with leak detection. Tests used temporary settings and Qt's minimal platform.

- **SecureUtilsTests** exercised OpenSSL with two in-memory endpoints, a synthetic clipboard payload, negative handshake cases, pin persistence, duplicate identities, role-specific lookup, and POSIX permissions. The system-store case skips during ordinary CTest runs. It passed separately against a private temporary D-Bus session and GNOME keyring. A generated PEM held only a certificate and the matching key loaded successfully.
- **SecureSocketTests** used two distinct temporary identities on IPv4 localhost through Deskflow's socket multiplexer. A trusted client transferred test data. The server rejected a revoked client before granting access. A clean shutdown retest removed the unexpected EOF diagnostic.
- **PairingTests**, **ClientProxyTests**, **SettingsTests** and **ClipboardTests** exercised GUI validation, grant defaults, keyboard denial across multiple protocol versions, disabled clipboard defaults, synthetic private key filtering and cache clearing.
- Actionlint passed for the changed CI workflow. ShellCheck passed for the modified installer shell block. No hosted workflows ran. The original broad scanner suite was not repeated for this follow-up.

## Remaining limits

- Test complete pairing, renewal, revocation, keyboard and mouse switching, and clipboard expiration on separate physical machines. The localhost and Qt widget tests exercise separate parts of that flow.
- Windows Credential Manager and macOS Keychain code need native builds and runtime checks. In particular, verify that Windows service mode can access the intended user's credential. Run in desktop mode under the identity owner until service access is verified. The [Windows service controls](remediation.md) also need their original platform checks. Older distribution and CI toolchains may need OpenSSL upgrades.
- OS stores hold exportable secrets. No TPM integration or hardware-backed non-exportability was added. On BSD, users can still supply an owner-only combined Ed25519 PEM for headless use. Never copy a private key between machines.
- The 60-second forwarding window starts at a clipboard ownership event. The server expires its forwarding cache. The client stops delayed uploads. Selected clipboard, protocol, stream and TLS buffers are wiped on release. Other allocations, platform caches, crash dumps, prior logs and OS clipboard histories may retain data.
- Filtering recognizes selected KDE password-manager hints on the portal and X11 paths, the macOS concealed pasteboard flavor, a Windows monitor-exclusion marker and common PEM or PGP private-key headers. Test these paths with synthetic values on each platform. Unmarked passwords, tokens and other sensitive text can still be shared. Leave sharing off for sensitive work.
