# Deskflow security remediation

**Follow-up hardening.** See the [transport and input privacy report](transport-hardening.md) and the **Transport** sheet in the [workbook](audit-findings.xlsx) for DF-19 through DF-26, including the new pairing requirements.

**December 17, 2026** · Local changes based on commit `21f4301b4`. The [original audit](findings.md) examined `42cb8af24`. The [workbook](audit-findings.xlsx) opens on the remediation register and retains the original four audit sheets.

All 18 reviewed findings have code, test or workflow changes. **DF-02 still needs native Windows testing. I recommend verifying service controls before releasing a Windows build.** The original scanner inventory includes duplicates, coverage diagnostics and unconfirmed matches. Those rows are historical evidence and have not been marked fixed as a group.

## Deployment considerations

- **Windows service mode** now requires the installed GUI running as an elevated administrator in the active console session. The daemon accepts only the exact machine-wide `%ProgramData%\Deskflow\Deskflow.conf` path on the expected system drive. The file and its Deskflow directory must be owned by SYSTEM or the local Administrators group, with no write grants for other principals. Reparse points, multiple file links and unsupported access entries fail validation. Review any referenced server configuration, hooks, logs and TLS paths for equivalent protections. No machine settings or ACLs were changed during this patch.
- **Migration** requires an administrator to provision and review the machine-wide settings before enabling service mode. A per-user configuration takes precedence in the GUI and cannot be submitted to the service. Existing untrusted saved paths are rejected. Verify elevated and ordinary accounts, alternate sessions, protected and writable settings, startup after reboot, watchdog restart, login screen behavior and UAC on Windows. Use desktop mode for per-user operation.
- **Local connections** now require the same version and build ID. Upgrade GUI, Core and daemon together and close older processes manually. Unix socket names include the effective UID. Same-account callers are inside the Unix Core command boundary. The GUI additionally checks its child PID. Windows service mode checks the registered service and Core parent. A fingerprint decision is discarded if the IPC session or role changes while the dialog is open.
- **IPC limits** are eight clients, 16 KiB per newline-terminated frame, 256 KiB of queued writes per socket, 16 pending events and five seconds to finish the handshake or an incomplete frame. Old pending events can be discarded. Valid idle sessions stay connected.
- **TLS** files are limited to 4 MiB on load. POSIX keys must be regular files owned by the current effective user and have one link. Broad group or other permissions are tightened on load. If a previous key was accessible to another account, rotate it and verify the new fingerprint out of band. The patch does not rotate existing keys.
- **CI** uses an abbreviated status and a run link instead of PR artifact text in the privileged summary. Detailed results stay in the build. Refresh direct pins after reviewing upstream changes. Package repositories, transitive action dependencies and hosted runner images remain outside the direct pin inventory.

## Remediation register

| ID | Priority | Verification | Change | Evidence and remaining work |
| --- | --- | --- | --- | --- |
| [DF-01](../src/lib/deskflow/IClipboard.cpp) | High | Linux tested | Validate unsigned clipboard IDs before converting to an enum. Skip unknown formats while retaining known entries. | ClipboardTests covers the first unsupported ID and the maximum unsigned ID followed by valid text. Both receive paths use the same decoder. |
| [DF-02](../src/lib/common/IpcSecurity.cpp) | High | Windows pending | Require a local administrator running the installed GUI in the active console session. Check the sending pipe token and restrict service settings to a protected machine-wide file. | Source review only. Test service startup, ACLs, account changes, rejected settings and watchdog relaunch on Windows before deployment. |
| [DF-03](../src/lib/deskflow/ProtocolUtil.cpp) | Medium | Linux tested | Check fixed and variable string lengths against 1 MiB and the packet budget captured before reading the length. Use an owned string for storage. | ClientProxyTests covers truncation, empty input, the exact limit and one byte over. |
| [DF-04](../src/lib/deskflow/ipc/IpcServer.cpp) | Medium | Linux tested | Use per-user Unix endpoints and peer credentials. Restrict Windows clients by executable and session. Require a completed handshake for commands and events. | IpcSecurityTests covers pre-handshake commands, replay and version rejection. Cross-account checks and non-Linux targets need native testing. |
| [DF-05](../src/lib/gui/core/CoreProcess.cpp) | Medium | Partial verification | Check the server identity and version. Accept only 64 hexadecimal SHA-256 characters and recheck the active Core session after the dialog. | Wrong PID, wrong version and unsolicited events are covered on Linux. Modal UI lifecycle and Windows service parent checks need end-to-end testing. |
| [DF-06](../src/lib/gui/ipc/IpcClient.cpp) | Medium | Linux tested | Bound IPC frames, connections, pending replay and per-socket output. Time out incomplete handshakes and partial frames. Reject embedded delimiters. | IpcSecurityTests covers fragmentation, capacity, timeout, oversized messages in both directions and replay limits. Slow-reader saturation was not measured. |
| [DF-07](../.github/workflows/ci-comment.yml) | Medium | CI checked locally | Build the privileged summary from workflow metadata only. Keep details and formatting patches in the read-only build. Require one matching PR by repository, branch and commit. | Five offline JavaScript cases cover matching, missing, ambiguous, changed and successful runs. No GitHub comments or hosted jobs were created. |
| [DF-08](../.github/workflows/continuous-integration.yml) | Medium | CI checked locally | Pin all direct actions by commit and container images by digest. Replace the nested checkout wrapper with the pinned official checkout. | Verified 35 external action references and 19 image occurrences. Offline zizmor reports no unpinned actions or images. Registry pulls on every architecture remain untested. |
| [DF-09](../.github/workflows/continuous-integration.yml) | Medium | CI checked locally | Default build jobs to read-only. Disable checkout credential persistence. Limit contents write to trusted push publication jobs and grant narrowly scoped scanning and comment permissions. | CodeQL Actions and actionlint passed. Hosted permissions, release credentials, package signing and deployment remain untested. |
| [DF-10](../cmake/Libraries.cmake) | Low | Linux tested | Limit the extra linker search directory to FreeBSD. | No RPATH or RUNPATH in either Release executable or its staged copy. Check packaged distributions separately. |
| [DF-11](../cmake/Libraries.cmake) | Low | Linux tested | Enable full RELRO and immediate binding. Prefer Fortify level 3 when supported and use level 2 otherwise in optimized Linux configurations. | All 245 Release compilation entries use level 3. Checksec detects fortified calls in both programs and readelf confirms immediate binding. |
| [DF-12](../src/lib/arch/unix/ArchMultithreadPosix.cpp) | Low | Linux tested | Own each wakeup pipe in the target thread record. Release descriptors, main and foreign thread records, and join the signal thread on shutdown. | LeakSanitizer and Memcheck no longer report the audited allocations. ArchNetworkTests exercises wakeup and teardown. |
| [DF-13](../src/unittests/deskflow/IKeyStateTests.cpp) | Informational | Linux tested | Own the test fixture allocation with a unique pointer. | IKeyStateTests passed with leak detection and Memcheck. |
| [DF-14](../src/lib/arch/unix/ArchMultithreadPosix.cpp) | Medium | Partial verification | Serialize reference changes and removal under the thread-list mutex. Publish completion and release the worker reference under the same lock. | The focused ThreadSanitizer rerun reported no reference-count race. The QtTest watchdog diagnostic remains. Helgrind aborted internally at teardown. |
| [DF-15](../src/lib/platform/PortalInputCapture.cpp) | Low | Wayland pending | Pass the existing token buffer to libportal without allocating a duplicate. | Compiled with libportal support. Interactive repeated Wayland session restoration was not exercised. |
| [DF-16](../.github/actions/filter-json/action.yml) | Low | CI checked locally | Bind action inputs through the environment. Check the workspace path, boolean condition and single JSON result. Treat the jq program as trusted workflow code. | Passed six local jq cases, including a path with spaces, invalid conditions, multiple results, option-like input and a file outside the fixture workspace. |
| [DF-17](../src/lib/server/InputFilter.cpp) | Medium | Linux tested | Match KeyInfo allocations with delete in the condition constructor, action replacement and destructor. | ServerConfigTests exercises construction, replacement and teardown including a long destination string. Sanitizers and Memcheck passed. |
| [DF-18](../src/lib/net/SecureUtils.cpp) | Medium | Linux tested | Restrict temporary PEM files before writing keys and commit atomically. Tighten existing POSIX key permissions on the same open file used for loading. | Verified generation, replacement, key matching and tightening even under umask 000. Windows ACLs and previously exposed keys need separate review. |

## Local verification

| Check | Result |
| --- | --- |
| GCC Linux tests | All 34 test executables passed in RelWithDebInfo and Release with isolated settings and local sockets enabled. The original 33 suites now include additional test cases, and the new IPC executable contains five cases. |
| Clang sanitizers | All 34 passed with AddressSanitizer, UndefinedBehaviorSanitizer and leak detection enabled. |
| Valgrind Memcheck | All 34 passed with `QT_ENABLE_REGEXP_JIT=0` and definite and indirect leaks treated as errors. With default JIT behavior, a focused LogTests rerun reproduced five uninitialized-value diagnostics with no symbolized application frame. The JIT-disabled result does not resolve their origin. |
| Threading | In a focused ThreadSanitizer run with `ignore_noninstrumented_modules=1`, all 18 ArchNetworkTests checks passed and no Deskflow reference race was reported. The process still exited nonzero for a QtTest Watchdog thread leak. Helgrind hit an internal assertion at thread join on two runs, so its independent retest is inconclusive. |
| Linux hardening | Checksec and readelf verified full RELRO, immediate binding, PIE, NX, stack canaries and absent RPATH/RUNPATH for both Release binaries and the staged install. Checksec found two fortified calls in the GUI and four in Core. The earlier level 2 build showed no fortified calls in the GUI, which prompted a level 3 capability check. The Release TLS permission test passed with process umask 000. |
| Workflow checks | CodeQL Actions security-extended analyzed 14 of 14 files with zero results. Actionlint passed and ShellCheck reported zero alerts in 40 shell blocks. Offline zizmor still lists 19 review items covering 15 local action references, two action-use advisories, one environment-file write and the workflow_run trigger. The environment values are restricted and the privileged summary consumes run metadata only. |
| Local fixtures | Ran the JSON helper with signed temporary Arch jq packages, rendered a test result row, checked version and tag handling and exercised the summary with mocked JavaScript objects. No system packages were installed and no hosted publication, issue, PR or comment operations ran. |

Windows, macOS and FreeBSD binaries, interactive Wayland restoration, full GUI trust dialogs, signed installers and hosted workflows were not exercised. MemorySanitizer still requires instrumented dependencies. This patch pass did not repeat the full C++ CodeQL or Semgrep inventory.

## Repeating the Linux checks

Use a clean build directory and isolated settings. The network and IPC tests need loopback and Unix-domain sockets. Run the test executables serially.

```sh
cmake -S . -B build/security-release -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTS=ON -DSKIP_BUILD_TESTS=ON -DBUILD_INSTALLER=OFF -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build build/security-release --parallel 4
audit_tmp=$(mktemp -d)
export XDG_CONFIG_HOME="$audit_tmp/config" XDG_DATA_HOME="$audit_tmp/data" QT_QPA_PLATFORM=minimal
ctest --test-dir build/security-release/src/unittests -j1 --output-on-failure
cmake --install build/security-release --prefix "$audit_tmp/stage"
for file in build/security-release/bin/deskflow build/security-release/bin/deskflow-core \
  "$audit_tmp/stage/bin/deskflow" "$audit_tmp/stage/bin/deskflow-core"
do
  checksec file "$file"
  readelf -d "$file"
done

cmake -S . -B build/security-san -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DBUILD_TESTS=ON -DSKIP_BUILD_TESTS=ON -DBUILD_INSTALLER=OFF \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-O1 -gline-tables-only -DNDEBUG -fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build/security-san --parallel 4
ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
  ctest --test-dir build/security-san/src/unittests -j1 --output-on-failure
actionlint
zizmor --offline .github
```

The IPC policy uses [Qt local server controls](https://doc.qt.io/qt-6/qlocalserver.html), [Unix peer credentials](https://man7.org/linux/man-pages/man7/unix.7.html) and [Windows named pipe impersonation](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient). The workflow changes follow [GitHub’s guidance on secure use](https://docs.github.com/en/actions/reference/security/secure-use).
