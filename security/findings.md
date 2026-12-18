# Deskflow security findings

**Follow-up hardening.** See the [transport and input privacy report](transport-hardening.md) and the **Transport** sheet in the [workbook](audit-findings.xlsx) for DF-19 through DF-26, including the new pairing requirements.

**Historical evidence.** The locations, descriptions and patch recommendations below refer to the audited commit. Read the [remediation report](remediation.md) for current status, platform limitations and verification by finding ID.

Audited commit `42cb8af242ef9f0b4b64e58a9fba1fd8f07fc7be` on 2026-12-17. See the [audit scope](README.md) and the [Excel workbook](audit-findings.xlsx) for the scanner alert and dependency inventories.

## DF-01 · Clipboard format validation allows an out-of-bounds write

**High** · Verified in source

The parser converts a peer-controlled unsigned format identifier to a signed enum before checking only its upper bound. Negative enum values can pass and reach writes to the clipboard’s fixed arrays. Both clipboard receive paths call the parser.

Memory corruption and process instability from a peer that reaches clipboard handling. Runtime impact was not measured.

[`src/lib/deskflow/IClipboard.cpp:47`](../src/lib/deskflow/IClipboard.cpp#L47), [`src/lib/deskflow/IClipboard.cpp:63`](../src/lib/deskflow/IClipboard.cpp#L63), [`src/lib/deskflow/Clipboard.cpp:58`](../src/lib/deskflow/Clipboard.cpp#L58), [`src/lib/deskflow/IClipboard.h:49`](../src/lib/deskflow/IClipboard.h#L49), [`src/lib/client/ServerProxy.cpp:549`](../src/lib/client/ServerProxy.cpp#L549), [`src/lib/server/ClientProxy1_6.cpp:70`](../src/lib/server/ClientProxy1_6.cpp#L70).

**Patch pass** — Validate the unsigned format identifier before conversion and indexing. Add parser regression coverage for out-of-range identifiers on both receive paths.

## DF-02 · Windows service accepts privileged control requests without authorizing the caller

**High** · Verified in source

The daemon uses a world-accessible endpoint and dispatches control requests without checking client identity. The Windows service accepts a caller-selected settings file and uses it when configuring the privileged Core launch. Existing restrictions on what is launched narrow the scope of the historical advisory.

A local caller can cross the service authorization boundary to alter Core startup or stop the service-managed Core. The deployed Windows configuration and any further privilege impact remain unverified.

[`src/lib/deskflow/ipc/IpcServer.cpp:31`](../src/lib/deskflow/ipc/IpcServer.cpp#L31), [`src/lib/deskflow/ipc/IpcServer.cpp:119`](../src/lib/deskflow/ipc/IpcServer.cpp#L119), [`src/lib/deskflow/ipc/IpcServer.cpp:155`](../src/lib/deskflow/ipc/IpcServer.cpp#L155), [`src/lib/deskflow/ipc/DaemonIpcServer.cpp:26`](../src/lib/deskflow/ipc/DaemonIpcServer.cpp#L26), [`src/apps/deskflow-daemon/DaemonApp.cpp:57`](../src/apps/deskflow-daemon/DaemonApp.cpp#L57), [`src/lib/platform/MSWindowsWatchdog.cpp:288`](../src/lib/platform/MSWindowsWatchdog.cpp#L288), [`deploy/windows/wix-patch.xml.in:3`](../deploy/windows/wix-patch.xml.in#L3).

**Patch pass** — Authorize IPC peers and their commands at the service boundary. Enforce ownership and trust requirements for settings used by privileged processes.

[Reference 1](https://doc.qt.io/qt-6/qlocalserver.html), [Reference 2](https://github.com/deskflow/deskflow/security/advisories/GHSA-6rx5-g478-775c).

## DF-03 · Variable-length strings are allocated before the peer-supplied length is checked

**Medium** · Verified in source

The string-limit check runs before the decoder reads a variable length from the stream. The decoded length then controls allocation before the read verifies that enough packet data exists. The packet-size limit bounds received data while the string buffer allocation uses the inner length.

A peer admitted to protocol parsing can impose excessive allocation or address-space pressure. Service impact depends on allocator and operating-system behavior.

[`src/lib/deskflow/ProtocolUtil.cpp:191`](../src/lib/deskflow/ProtocolUtil.cpp#L191), [`src/lib/deskflow/ProtocolUtil.cpp:516`](../src/lib/deskflow/ProtocolUtil.cpp#L516), [`src/lib/deskflow/ProtocolUtil.cpp:534`](../src/lib/deskflow/ProtocolUtil.cpp#L534), [`src/lib/server/ClientProxyUnknown.cpp:197`](../src/lib/server/ClientProxyUnknown.cpp#L197), [`src/lib/deskflow/PacketStreamFilter.cpp:47`](../src/lib/deskflow/PacketStreamFilter.cpp#L47).

**Patch pass** — Check the decoded length against the string limit and the remaining packet bytes before allocating.

## DF-04 · The Core listener exposes shutdown and event delivery to other local clients

**Medium** · Verified in source

The listener permits world access and registers connected clients for broadcasts on acceptance. The Core routes a stop request directly to its shutdown handler. The version greeting provides compatibility information and the server applies no peer authorization.

Another reachable local client can interrupt Deskflow or observe Core IPC notifications. Local socket permissions vary by platform.

[`src/lib/deskflow/ipc/IpcServer.cpp:31`](../src/lib/deskflow/ipc/IpcServer.cpp#L31), [`src/lib/deskflow/ipc/IpcServer.cpp:45`](../src/lib/deskflow/ipc/IpcServer.cpp#L45), [`src/lib/deskflow/ipc/IpcServer.cpp:155`](../src/lib/deskflow/ipc/IpcServer.cpp#L155), [`src/lib/deskflow/ipc/IpcServer.cpp:162`](../src/lib/deskflow/ipc/IpcServer.cpp#L162), [`src/lib/deskflow/ipc/CoreIpcServer.cpp:30`](../src/lib/deskflow/ipc/CoreIpcServer.cpp#L30).

**Patch pass** — Scope the endpoint to authorized peers and gate both command dispatch and event subscriptions on peer authorization.

[Reference 1](https://doc.qt.io/qt-6/qlocalserver.html).

## DF-05 · The GUI trusts a named local endpoint for TLS fingerprint prompts

**Medium** · Verified in source

The GUI connects by endpoint name without checking the server’s identity. The handshake can mark the connection ready without verifying that the reported version matches. Core IPC fingerprint notifications reach the trust dialog and accepted fingerprints are written to the database.

An impersonated local endpoint could mislead a user into trusting an unrelated certificate. This depends on endpoint access and takeover conditions on the target platform and on user confirmation.

[`src/lib/gui/ipc/IpcClient.cpp:80`](../src/lib/gui/ipc/IpcClient.cpp#L80), [`src/lib/gui/ipc/IpcClient.cpp:157`](../src/lib/gui/ipc/IpcClient.cpp#L157), [`src/lib/gui/core/CoreProcess.cpp:661`](../src/lib/gui/core/CoreProcess.cpp#L661), [`src/lib/gui/MainWindow.cpp:866`](../src/lib/gui/MainWindow.cpp#L866), [`src/lib/gui/MainWindow.cpp:895`](../src/lib/gui/MainWindow.cpp#L895).

**Patch pass** — Authenticate the expected Core process and bind each fingerprint prompt to its active Core connection.

## DF-06 · IPC has no application-level message or client limits

**Medium** · Verified in source

The server reads available data and processes it without an application message-size limit. It retains accepted clients and can queue broadcasts without application quotas. The GUI retains incomplete input without a maximum frame size.

Reachable IPC peers can impose memory, logging, or processing load on Deskflow. No resource-exhaustion test was performed.

[`src/lib/deskflow/ipc/IpcServer.cpp:45`](../src/lib/deskflow/ipc/IpcServer.cpp#L45), [`src/lib/deskflow/ipc/IpcServer.cpp:61`](../src/lib/deskflow/ipc/IpcServer.cpp#L61), [`src/lib/deskflow/ipc/IpcServer.cpp:166`](../src/lib/deskflow/ipc/IpcServer.cpp#L166), [`src/lib/gui/ipc/IpcClient.cpp:120`](../src/lib/gui/ipc/IpcClient.cpp#L120), [`src/lib/gui/ipc/IpcClient.cpp:152`](../src/lib/gui/ipc/IpcClient.cpp#L152).

**Patch pass** — Set maximum frame size, authenticated-client quotas, bounded queues, and idle or partial-frame timeouts.

## DF-07 · The comment workflow puts PR artifact text into a GitHub output without framing it safely

**Medium** · Verified in source

A workflow with comment access downloads artifacts from the triggering PR build and copies their contents into a fixed-delimiter GitHub Actions output. Artifact text can interfere with output parsing. The resulting output is passed to the comment action.

Untrusted artifact contents can affect the generated PR comment or interrupt its publishing step. No runner code execution or credential access was established.

[`.github/workflows/ci-comment.yml:19`](../.github/workflows/ci-comment.yml#L19), [`.github/workflows/ci-comment.yml:27`](../.github/workflows/ci-comment.yml#L27), [`.github/workflows/ci-comment.yml:64`](../.github/workflows/ci-comment.yml#L64), [`.github/workflows/ci-comment.yml:79`](../.github/workflows/ci-comment.yml#L79), [`.github/workflows/ci-comment.yml:91`](../.github/workflows/ci-comment.yml#L91).

**Patch pass** — Use a structured, size-limited summary format and an output API that safely handles arbitrary text. Minimize the job token scope.

[Reference 1](https://docs.github.com/en/actions/reference/security/secure-use).

## DF-08 · CI uses mutable action references and container image tags

**Medium** · Verified configuration

zizmor identified 36 action references without commit pinning and 19 image references without digest pinning. No workflow dependency lockfile was present in this checkout. Mutable dependencies execute in jobs that build or publish release assets.

Changed upstream references can change the code executed by CI, including jobs that handle release artifacts or signing credentials.

[`.github/workflows/continuous-integration.yml:128`](../.github/workflows/continuous-integration.yml#L128), [`.github/workflows/continuous-integration.yml:250`](../.github/workflows/continuous-integration.yml#L250), [`.github/workflows/continuous-integration.yml:278`](../.github/workflows/continuous-integration.yml#L278), [`.github/workflows/continuous-integration.yml:372`](../.github/workflows/continuous-integration.yml#L372), [`.github/workflows/continuous-integration.yml:473`](../.github/workflows/continuous-integration.yml#L473).

**Patch pass** — Pin action commits or use a verified workflow dependency lockfile, and pin build images by digest.

[Reference 1](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles), [Reference 2](https://docs.github.com/en/actions/reference/security/secure-use).

## DF-09 · Build and test steps share a job that requests repository write access

**Medium** · Verified configuration

The main build job requests contents: write for the whole matrix, while only the documentation publication step shown here needs that permission. Other jobs rely on repository defaults. zizmor reported missing or broad permissions and related checkout credential handling.

Where GitHub grants the job a write-capable token, compromised build or test dependencies can have a broader repository impact. Effective token permissions on GitHub were outside the local audit.

[`.github/workflows/continuous-integration.yml:84`](../.github/workflows/continuous-integration.yml#L84), [`.github/workflows/continuous-integration.yml:250`](../.github/workflows/continuous-integration.yml#L250), [`.github/workflows/continuous-integration.yml:284`](../.github/workflows/continuous-integration.yml#L284), [`.github/workflows/continuous-integration.yml:359`](../.github/workflows/continuous-integration.yml#L359), [`.github/workflows/continuous-integration.yml:370`](../.github/workflows/continuous-integration.yml#L370).

**Patch pass** — Declare read-only defaults and grant write permissions only to the publication jobs that need them.

[Reference 1](https://docs.github.com/en/actions/reference/security/secure-use).

## DF-10 · Built executables contain an empty runtime library search path entry

**Low** · Verified in local build

Checksec and readelf reported an empty entry in the build-tree RUNPATH of deskflow and deskflow-core. A local staged CMake install removed RUNPATH from both executables.

The empty entry allows a working-directory lookup when a build-tree program resolves libraries. The observation applies to binaries run or redistributed directly from the build tree.

[`cmake/Libraries.cmake:124`](../cmake/Libraries.cmake#L124).

**Patch pass** — Remove empty runtime search entries from development artifacts and verify this property in release packaging.

## DF-11 · Local Linux executables use partial RELRO and omit Fortify

**Low** · Verified in local build

Checksec found partial RELRO and no Fortify on both built and staged executables. It detected PIE, NX, and stack canaries. readelf confirmed that immediate binding was absent.

These missing mitigations increase the impact of some memory-safety defects on builds using equivalent flags.

[`CMakeLists.txt:156`](../CMakeLists.txt#L156), [`cmake/Libraries.cmake:39`](../cmake/Libraries.cmake#L39).

**Patch pass** — Evaluate full RELRO and Fortify in supported Linux toolchains and verify hardening on actual release artifacts.

## DF-12 · POSIX thread bookkeeping and wakeup pipe allocations survive teardown

**Low** · Verified by LSan and Valgrind

LeakSanitizer reported the main-thread allocation in five tests and additional thread and wakeup-pipe allocations in ArchNetworkTests. Valgrind independently confirmed the main-thread and wakeup-pipe allocations.

The observed tests show small teardown leaks. A sustained production availability impact remains unverified.

[`src/lib/arch/unix/ArchMultithreadPosix.cpp:71`](../src/lib/arch/unix/ArchMultithreadPosix.cpp#L71), [`src/lib/arch/unix/ArchMultithreadPosix.cpp:101`](../src/lib/arch/unix/ArchMultithreadPosix.cpp#L101), [`src/lib/arch/unix/ArchMultithreadPosix.cpp:291`](../src/lib/arch/unix/ArchMultithreadPosix.cpp#L291), [`src/lib/arch/unix/ArchNetworkBSD.cpp:708`](../src/lib/arch/unix/ArchNetworkBSD.cpp#L708).

**Patch pass** — Review thread ownership, teardown reference counts, and wakeup pipe cleanup.

## DF-13 · IKeyStateTests leaves a test allocation unreleased

**Informational** · Verified by LSan and Valgrind

Both dynamic analyzers reported a 48-byte allocation retained by the existing test fixture.

This test defect adds noise to the leak gate. No production impact was established.

[`src/unittests/deskflow/IKeyStateTests.cpp:14`](../src/unittests/deskflow/IKeyStateTests.cpp#L14), [`src/lib/deskflow/IKeyState.cpp:40`](../src/lib/deskflow/IKeyState.cpp#L40).

**Patch pass** — Release the fixture’s allocation in the test.

## DF-14 · POSIX thread reference count is updated without consistent synchronization

**Medium** · Verified by TSan and Helgrind

The existing ArchNetworkTests exercised a reference increment in the waiting thread and a concurrent decrement during worker shutdown. The decrement is outside the thread-list lock. ThreadSanitizer reported the same race in the full and focused runs. Helgrind corroborated the conflicting reference-count accesses.

Lost reference updates can make thread cleanup or object lifetime unreliable. The audit observed the race during local tests. Production impact remains unverified.

[`src/lib/arch/unix/ArchMultithreadPosix.cpp:328`](../src/lib/arch/unix/ArchMultithreadPosix.cpp#L328), [`src/lib/arch/unix/ArchMultithreadPosix.cpp:407`](../src/lib/arch/unix/ArchMultithreadPosix.cpp#L407), [`src/lib/arch/unix/ArchMultithreadPosix.cpp:579`](../src/lib/arch/unix/ArchMultithreadPosix.cpp#L579), [`src/lib/arch/unix/ArchMultithreadPosix.cpp:659`](../src/lib/arch/unix/ArchMultithreadPosix.cpp#L659), [`src/unittests/arch/ArchNetworkTests.cpp:504`](../src/unittests/arch/ArchNetworkTests.cpp#L504).

**Patch pass** — Use one consistent synchronization policy across reference updates and thread-list removal. Validate the lifetime guarantees during concurrent wait and shutdown.

## DF-15 · Input-capture session restoration leaks a copy of the restore token

**Low** · Verified in source and API contract

The Clang Static Analyzer flagged a leaked allocation in the session startup path. Deskflow passes a strdup allocation to a libportal API that retains caller ownership. The application then loses that pointer.

Repeated session restoration retains an extra copy of the token and consumes memory for the lifetime of the process.

[`src/lib/platform/PortalInputCapture.cpp:611`](../src/lib/platform/PortalInputCapture.cpp#L611), [`src/lib/platform/PortalInputCapture.cpp:612`](../src/lib/platform/PortalInputCapture.cpp#L612).

**Patch pass** — Pass the token with the ownership and lifetime expected by libportal, and cover repeated session restoration in the Wayland test environment.

[Reference 1](https://libportal.org/method.InputCaptureSession.set_restore_token.html).

## DF-16 · The Filter JSON composite action interpolates inputs directly into Bash

**Low** · Verified in source, current reachability unobserved

CodeQL and Semgrep flagged input interpolation into the action’s Bash source. The local workflows contain no invocation of this composite action.

A workflow that reuses the action with untrusted inputs can allow those inputs to change how the shell interprets the script. The current checkout has no observed execution path.

[`.github/actions/filter-json/action.yml:27`](../.github/actions/filter-json/action.yml#L27), [`.github/actions/filter-json/action.yml:28`](../.github/actions/filter-json/action.yml#L28), [`.github/actions/filter-json/action.yml:29`](../.github/actions/filter-json/action.yml#L29), [`.github/actions/filter-json/action.yml:31`](../.github/actions/filter-json/action.yml#L31).

**Patch pass** — If retaining the action, bind inputs as environment data and validate the accepted input forms before use.

[Reference 1](https://docs.github.com/en/actions/reference/security/secure-use).

## DF-17 · Input-filter code frees C++ KeyInfo objects with the wrong deallocator

**Medium** · Verified in source

CodeQL traced two server paths that allocate KeyInfo with new and pass it to a condition constructor that calls free. An action destructor and replacement method use the same wrong deallocator for the owned type.

The allocation and deallocation mismatch has undefined behavior. It also skips C++ object destruction, including cleanup for any stored destination string. These paths affect hotkey and input-filter configuration.

[`src/lib/deskflow/IKeyState.cpp:26`](../src/lib/deskflow/IKeyState.cpp#L26), [`src/lib/deskflow/IKeyState.cpp:36`](../src/lib/deskflow/IKeyState.cpp#L36), [`src/lib/server/InputFilter.cpp:34`](../src/lib/server/InputFilter.cpp#L34), [`src/lib/server/InputFilter.cpp:432`](../src/lib/server/InputFilter.cpp#L432), [`src/lib/server/InputFilter.cpp:437`](../src/lib/server/InputFilter.cpp#L437), [`src/lib/server/Config.cpp:738`](../src/lib/server/Config.cpp#L738), [`src/lib/server/Server.cpp:227`](../src/lib/server/Server.cpp#L227).

**Patch pass** — Keep KeyInfo ownership consistent with its C++ allocation and event ownership model. Verify condition construction, action replacement, and teardown with existing configuration entry points.

## DF-18 · Generated TLS private keys inherit file permissions from the environment

**Medium** · Verified in source

CodeQL flagged the POSIX fopen call. Deskflow writes the private key and certificate to the same file without requesting owner-only file permissions. The mode of a newly created file depends on the process umask, and overwriting an existing file retains its permissions.

Another local account with traversal access to the containing directory can read the key if the file permits it. Exposure depends on the directory permissions, file mode, and process umask.

[`src/lib/net/SecureUtils.cpp:97`](../src/lib/net/SecureUtils.cpp#L97), [`src/lib/net/SecureUtils.cpp:103`](../src/lib/net/SecureUtils.cpp#L103), [`src/lib/net/SecureUtils.cpp:111`](../src/lib/net/SecureUtils.cpp#L111), [`src/lib/gui/TlsUtility.cpp:109`](../src/lib/gui/TlsUtility.cpp#L109), [`src/lib/common/Settings.cpp:456`](../src/lib/common/Settings.cpp#L456).

**Patch pass** — Create key material with owner-only permissions from the start and handle existing files with unsafe permissions during the patch pass.

[Reference 1](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/recommendations/input-output-fio/fio06-c/).
