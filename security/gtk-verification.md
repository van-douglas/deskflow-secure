# GTK and Qt verification

## Linux and GTK follow-up

Tested local changes based on `856b871ea` on December 18, 2026. The original verification results are preserved below. The follow-up used Arch Linux x86-64, GTK 4, libadwaita, Xvfb and headless Mutter with Xwayland disabled. The tests used disposable profiles and local connections.

### Changes and regression tests

- [Event queue startup](../src/lib/base/EventQueue.cpp) now uses one mutex for readiness, pending submissions and their transfer into the event buffer. Waiting producers are released after the transfer. The [startup test](../src/unittests/base/EventQueueTests.cpp) verifies the initial event and counts concurrent submissions.
- [TCP](../src/lib/net/TCPSocket.cpp) now sets connection flags before publishing the connection event. TCP and [TLS](../src/lib/net/SecureSocket.cpp) take the socket mutex while reading the state for a new polling job, then release it before waiting on the multiplexer. A repeated TLS run exposed this second race after a full suite had passed.
- [Clipboard decoding](../src/lib/deskflow/IClipboard.cpp) stops when ownership fails and closes the clipboard on every return after opening it. [The regression test](../src/unittests/deskflow/ClipboardTests.cpp) failed before the fix and passed afterward. The X11 backend now reports a failed ownership request. A [private X11 test](../src/unittests/platform/XWindowsClipboardTests.cpp) exercises stale and current timestamps and replacement of selected text.
- [Log level conversion](../src/lib/common/LogLevel.h) rejects the first invalid index in both integer conversions. [Tests](../src/unittests/common/LogLevelTests.cpp) cover all valid values and three out-of-range cases.
- [Unix socket acceptance](../src/lib/arch/unix/ArchNetworkBSD.cpp) uses scoped ownership while setting up a connection, with loopback tests for both forms of the peer address argument. Address conversion checks errors. [Socket polling](../src/lib/net/SocketMultiplexer.cpp) uses ordinary list iteration under the job list lock. The X11 raw motion mask now uses zero-initialized local storage.
- [GTK pairing tests](../src/unittests/gui/gtk/GtkTests.cpp) use the [test core](../src/unittests/gui/gtk/TestCore.cpp) and Deskflow IPC to exercise both pairing roles, cancellation, a restart with a pending request, persisted grants, permission edits and revocation. The test core never captures input. The [Arch workflow](../.github/workflows/continuous-integration.yml) selects GTK and runs the display tests on Xvfb. The [developer guide](../docs/dev/build.md) includes the local command.

### Follow-up results

| Check | Result |
| --- | --- |
| GCC release with warnings as errors | GTK and Qt fallback each passed 36/36 executables. The GTK run reported 351 QtTest passes including setup and teardown. The Qt fallback skipped the private X11 case in its regular run and passed it separately on Xvfb. |
| ThreadSanitizer | 36/36 passed with instrumented Qt Core, Network, DBus, Test and GLib. No race suppressions or module exclusions were used. ArchNetworkTests, EventQueueTests and SecureSocketTests each passed 100 consecutive runs. The latter includes paired and revoked-client TLS cases. GTK, libadwaita and OpenSSL were system builds. |
| Address, undefined behavior and leak checks | 36/36 passed on Xvfb using software rendering. The only added LeakSanitizer suppression was Fontconfig. The initial unfiltered results below remain relevant. |
| Valgrind Memcheck | 36/36 passed with Qt regex JIT disabled. Only GtkTests used the two additional filters for Fontconfig and the 16 KiB GLib loader allocation identified in the initial sweep. |
| Clang debug and LLVM coverage | 36/36 passed. GTK line coverage rose from 71.66% to 80.14% and branch coverage from 46.52% to 53.02%. Pairing.cpp rose from 34.12% to 82.79% line coverage. This measures GTK sources linked into GtkTests, excluding the application entry point. Ten Qt metadata profile mismatches remain. |
| Wayland | All nine GTK checks passed in each of five consecutive release runs and once under ThreadSanitizer. The extracted Arch application activated twice and quit normally. |
| Credential storage | The regular runs skipped the system identity case. It passed separately in release and ASan/UBSan with temporary GNOME keyrings on private D-Bus sessions. |
| Display requirements | Without a display, GtkTests skipped four interactive checks by default and failed during setup when the CI display requirement was enabled. The X11 selection test additionally requires explicit use of an isolated display. |
| Packaging | CPack TGZ executables matched stripped copies of the staged binaries. The staged GTK application activated twice and quit over a private session bus. An unsigned Arch package built locally with tests disabled. Both package formats passed desktop and AppStream validation. Both executables had full RELRO, PIE, NX, stack canaries, no RPATH or RUNPATH and all linked libraries resolved. |
| CI checks | The two local runs of the composite action's test command passed. Actionlint, ShellCheck on 40 snippets and offline fixtures for 35 action pins and 19 image pins passed. Hosted jobs were not run. |
| CodeQL security-extended | Zero alerts across 14/14 Actions files and 319/554 C/C++ files compiled for the Linux GTK application and core. The C++ snapshot preceded the final TCP and TLS synchronization changes. Clang-Tidy, Cppcheck and the runtime suites included those changes. |
| Source checks | Gitleaks and Trivy reported no secret matches in the follow-up source snapshot. All 29 changed C++ source and header files passed clang-format. Git whitespace checks passed. |

### Remaining diagnostics and scope

**MemorySanitizer passed 30/36.** The comparison used private instrumented builds of Qt, GLib, libstdc++ and PCRE2 with JIT disabled. Small map and list controls reproduced failures with the system C++ runtime and passed with instrumented code. These local libraries were used only for diagnostics. The remaining traces involve libxml2 (XkbLayoutParserTests), GTK type registration (GtkTests), libcrypto (SecureUtilsTests and SecureSocketTests), libxkbcommon (EiKeyStateTests) and libxcb during XOpenDisplay (XWindowsClipboardTests). These dependencies were only partially instrumented. The six failures remain unresolved.

**Static checks.** Clang-Tidy covered 22 translation units. Its analyzer still reports GTK callback allocations and virtual dispatch during socket construction or destruction. GTK registers a destroy callback for the allocations. Cppcheck no longer reports the integer log-level bounds errors. It still has Qt preprocessor and GLib parsing errors. Its lifetime reports concern a reference to a stored key map entry and a local clipboard conversion object. Its GTK allocation reports concern a boolean predicate and the application's borrowed D-Bus connection. These diagnostics do not establish a leak.

Physical input sharing, two-machine pairing, desktop portal consent and restoration, signed installs and non-Linux platforms still need separate verification. The Arch package was extracted for testing without a system installation. Local follow-up logs, test helpers, package checksums and build products are under the Git-ignored `build/linux-gtk-fixes/` directory.

## Initial verification at 856b871ea

Tested `856b871eae9a6d96e92c0c5f89b2ecc7fff3b545` on December 18, 2026, before the follow-up changes. The initial sweep identified the integer log-level bounds error, missing coverage of the GTK pairing request path and the need to repeat concurrency checks with instrumented dependencies.

### Initial runtime results

Arch Linux x86-64 with GCC 16.2.1, Clang 23.1.7, GTK 4.24.2, libadwaita 1.10.0, Qt 6.12.1 and OpenSSL 4.1.1. Tests ran serially under temporary home and runtime directories. GTK used a private Broadway socket and an authenticated Xvfb server with TCP disabled.

| Check | Observed result |
| --- | --- |
| GCC release with warnings as errors | GTK and Qt each passed 36/36 executables. QtTest reported 344 passes for GTK and 340 for Qt, including setup and teardown. |
| Clang debug with coverage | GTK passed 36/36. Five further consecutive runs each of GtkTests and IpcSecurityTests passed. |
| ASan and UBSan | GTK passed 36/36 with leak detection off. Qt passed 36/36 with leak detection on and no suppressions. |
| TLS and credentials | Paired and revoked-client loopback cases passed. The default runs each skipped one credential-store case. That case passed separately in release and ASan/UBSan using disposable GNOME keyrings on private D-Bus sessions. |
| GTK coverage | LLVM reported 71.66% line and 46.52% branch coverage in the GTK sources linked into GtkTests. Pairing.cpp reached 34.12% line coverage. The ten profile mismatches in this executable were Qt enum metadata helpers. The application entry point was tested separately. |
| Packaging | Staged GTK activation, second launch and quit passed. Desktop and AppStream validation passed. Both executables in the CPack TGZ were byte-identical to stripped copies of the staged binaries. |

### Memory and concurrency

- **LeakSanitizer.** With leak detection enabled, 35/36 GTK build suites finished cleanly. GtkTests passed all seven QtTest checks and timed out at exit on the initial run. The rerun with offline symbol handling reported 670,605 leaked bytes. A separate libadwaita window without Deskflow reproduced the Fontconfig and GTK rendering allocation stacks. Filtering those two stacks on Broadway gave 36/36. On Xvfb the control and GtkTests both showed Mesa allocations. With GL and Vulkan disabled the remaining 647,489 bytes in GtkTests were attributed to Fontconfig. Suppressing only Fontconfig then gave 36/36. The raw leak checks remain nonzero.
- **Valgrind Memcheck.** With Qt regular-expression JIT disabled, 35/36 passed without added suppressions. GtkTests reported losses at shutdown. Filtering Fontconfig, rendering and GLib initialization on Broadway still left indirect losses. A software-only Xvfb rerun passed after filtering Fontconfig and a 16 KiB GLib allocation during loader initialization. A separate LogTests run with JIT enabled reproduced five uninitialized-condition warnings.
- **ThreadSanitizer.** Five focused executables produced 43 race reports, including 39 in GtkTests. With `ignore_noninstrumented_modules=1` all 37 QtTest checks passed. Each executable still exited nonzero with a finished QtTest watchdog thread reported as leaked. Helgrind aborted on an internal assertion after ArchNetworkTests passed its 18 checks.
- **MemorySanitizer.** Five executables stopped in startup or Qt library paths with uninstrumented system dependencies. These runs provide no clean MSan result.

### Initial static checks

| Tool | Results and review |
| --- | --- |
| CodeQL security-extended | Actions covered 14/14 files with zero alerts. The GTK Linux build covered 319/554 C/C++ files. Its one alert also appeared in the prior scan. SocketMultiplexer cast its address to a job pointer as a cursor marker. The follow-up removed the marker. |
| Clang-Tidy and scan-build | Clang-Tidy processed 139 GTK production units and 45 Qt GUI units with some overlap. The GTK build produced 15 scan-build reports. Two callback leak warnings at Pairing.cpp and Shortcuts.cpp overlook the [GClosure cleanup callback](../src/apps/deskflow-gtk/Widgets.h#L13-L20). The ArchNetworkBSD warning assumes mutually inconsistent branches for the dummy address. Other reports include dead stores and allocation type warnings. |
| Cppcheck and Flawfinder | Cppcheck checked both Linux compilation databases and a separate platform pass. The GTK pass included 40 generated Qt preprocessor errors and a GLib header parse error. Its useful findings include the two bounds checks above. Flawfinder returned 197 pattern matches, including two GTK reads. These counts include unconfirmed warnings. |
| Semgrep | Registry rules produced one workflow alert at [add-mask](../.github/actions/codesign-keychain/action.yml#L32). The masked value comes from locally generated random hex. The 49 community C/C++ rules returned 632 matches across 558 targets, including 27 GTK matches. Partial parses and two syntax diagnostics limit coverage. |
| Workflow checks | Actionlint, ShellCheck on 40 snippets, PSScriptAnalyzer on the explicit PowerShell step, and offline fixtures passed. The fixtures checked 35 action pins and 19 image pins. Offline zizmor retained 19 review items, including 15 local action references, two action-use suggestions, one environment write and one workflow trigger. |
| Repository checks | Strict Git integrity and commit whitespace checks passed. All changed C++ sources and headers passed clang-format. The broader source check found 366 formatting diagnostics in 11 unchanged files. |

### Initial secrets, binaries and dependencies

Gitleaks and Trivy found no secret matches in the tracked snapshot. Gitleaks also found none in the GTK commit. The full history scan returned 129 generic matches whose fingerprints exactly matched the previous scan. Trivy recognized no supported misconfiguration files and OSV-Scanner found no supported package manifests.

Checksec and readelf showed PIE, NX, stack canaries, full RELRO and no RPATH or RUNPATH on both staged GTK binaries and the Qt fallback binaries. All linked libraries resolved. The GTK application and core together linked libraries from 111 Arch packages.

The [Arch issue feed](https://security.archlinux.org/issues/all.json) left five package groups without fixed-version data after excluding entries marked unaffected and installed versions meeting known fixes. The two OpenSSL entries concern older releases covered by the [3.0](https://openssl-library.org/news/vulnerabilities-3.0/) and [3.5](https://openssl-library.org/news/vulnerabilities-3.5/) advisories. The libxml2 issues correspond to fixes in [2.14.5](https://download.gnome.org/sources/libxml2/2.14/libxml2-2.14.5.news). Installed versions were OpenSSL 4.1.1 and libxml2 2.15.4. The two libtiff groups span 21 older entries. The [Debian TIFF tracker](https://security-tracker.debian.org/tracker/source-package/tiff) records fixes in earlier Debian packages. Applicability to Arch libtiff 4.7.2 was not independently established from those records. This comparison cannot certify the dependency set.

Native Windows, macOS and FreeBSD builds, interactive Wayland portal restoration, physical input sharing between machines, signed installers and hosted workflows were outside this local run. The local build directory `build/sweep-856b871ea/` contains the logs, analyzer output and test helpers. It is excluded from Git.
