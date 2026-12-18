# Deskflow security audit

**Linux network isolation.** The [network policy guide](../docs/LinuxNetwork.md) covers mandatory approval of interfaces, addresses and peers, the separate socket helper, revocation and the optional [nftables rules](../deploy/linux/deskflow.nft.example).

**Linux and GTK, December 18, 2026.** The [verification report](gtk-verification.md) covers the GTK port at `856b871ea`, the subsequent fixes for two startup races and clipboard ownership, pairing tests, Linux packages and remaining sanitizer diagnostics.

**Follow-up hardening.** See the [transport and input privacy report](transport-hardening.md) and the **Transport** sheet in the [workbook](audit-findings.xlsx) for DF-19 through DF-26, including the new pairing requirements.

**Patch update, December 17, 2026.** See the [remediation report](remediation.md) and the **Remediation** sheet in the [Excel workbook](audit-findings.xlsx) for changes to all 18 findings, test results and Windows deployment implications. The sections below describe the original audit.

## Audit baseline

Audited commit `42cb8af242ef9f0b4b64e58a9fba1fd8f07fc7be` on December 17, 2026. The working tree was clean when the audit started.

- [Excel workbook](audit-findings.xlsx) contains prioritized findings, filterable scanner alerts, tool coverage, and the 58 packages resolved by the local Linux executables.
- [Findings](findings.md) records the evidence, affected code, and patch targets for all 18 reviewed items.

The two high-priority findings are an out-of-bounds clipboard write reachable from network parsing and missing authorization on the Windows service’s local control interface. The Linux runtime checks used the repository’s existing tests. Windows service behavior and remote impact were assessed from source. Source, tests, build configuration, and CI configuration were left as found.

## Coverage and results

| Area | Local checks and results |
| --- | --- |
| C++ and platform code | Clang-Tidy and the Clang Static Analyzer covered 176 Linux production translation units. Cppcheck used the Linux compilation database and a heuristic platform pass. Flawfinder scanned the source and Windows installer code. Manual triage focused on IPC, network parsing, and clipboard code. |
| Runtime memory safety | All 33 Linux test executables passed the baseline and the serial ASan/UBSan pass with leak detection disabled. The leak-enabled pass reported leaks in six test executables. Valgrind covered all 33 test executables, corroborated the leak findings, and reported seven unattributed uninitialized-value diagnostics in two test programs. |
| Git and secrets | Git object integrity passed. Gitleaks and Trivy found no secret matches in the working tree. Gitleaks flagged 129 historical generic matches, which resolved to public cryptographic test vectors and keyboard keycode constants. The workbook retains only metadata for those matches. |
| GitHub Actions | zizmor ran offline. actionlint checked workflows, and ShellCheck scanned 44 Bash or sh snippets across workflows and composite actions. The workbook preserves tool severities and the reviewed findings give local audit priorities. |
| Binary hardening | Checksec and readelf examined both build-tree executables and the staged CMake installation. The staged binaries had PIE, NX, stack canaries, and partial RELRO. The build-tree runtime search path contained an empty entry. Staging removed it. |
| Dependencies | Compared the 58 resolved Arch runtime packages against the public Arch advisory feed. Three advisory groups matched package names. Upstream version checks ruled out all six CVEs for the installed versions. OSV-Scanner found no supported dependency source in the checkout. [Arch audit documentation](https://man.archlinux.org/man/arch-audit.1.en) |
| Other Trivy checks | The misconfiguration scan recognized zero supported target files. The GitHub Actions checks above provided CI configuration coverage. |

The local scans ran on Arch Linux x86-64, using Qt 6.12.1 and OpenSSL 4.1.1. Additional scanners were run from a temporary directory after package signature or published digest verification. Only tool downloads, public advisory data, and a matching public loader debug file were fetched.

### Coverage gaps

- Windows and macOS builds and their platform-specific tests remain unverified. That includes the Windows service’s production access controls.
- Published installers, bundled and runtime-loaded libraries, and release build configurations need their own inventory and scan. The local package results apply to this build.
- Cppcheck could not parse some Qt macros. ShellCheck coverage was limited to Bash and sh. The zizmor pass was offline.
- Source review and existing unit tests provided the runtime coverage. Network fuzzing remains open.

## Additional local analyses

| Check | Outcome |
| --- | --- |
| ThreadSanitizer | Ran all 33 existing Linux test executables. The full run emitted 68 diagnostics, 66 from the QtTest harness. A focused rerun with uninstrumented library race filtering reproduced the Deskflow reference-count race. [DF-14](findings.md#df-14--posix-thread-reference-count-is-updated-without-consistent-synchronization) |
| Valgrind Helgrind | Checked the existing `ArchNetworkTests` and independently corroborated the Deskflow race. The workbook retains other reported contexts with their attribution status. |
| MemorySanitizer | Built and ran five existing test executables. All stopped in startup code that uses uninstrumented system Qt. A full MSan run needs instrumented dependencies. [Clang MemorySanitizer documentation](https://clang.llvm.org/docs/MemorySanitizer.html) |
| scan-build | Analyzed a fresh Linux GUI and Core build. Reported four checker warnings. Source review and libportal’s API contract confirmed a Wayland restore-token leak. [DF-15](findings.md#df-15--input-capture-session-restoration-leaks-a-copy-of-the-restore-token) |
| Semgrep CE | The official C and GitHub Actions rules reported 42 alerts. The pinned community C/C++ rules reported 579 pattern matches. Both passes reported parser or engine diagnostics, which are recorded in the workbook. [Semgrep CE rule repository](https://github.com/semgrep/semgrep-rules), [Community C/C++ rules](https://github.com/0xdea/semgrep-rules/tree/aa9026a6d1bb17284c4a588dcd06d57178de4b4d) |
| CodeQL Actions | Ran the security-extended suite on 14 workflow and action files. It reported 35 alerts covering action pinning, token permissions, and input interpolation. Source review found no current calls to the flagged Filter JSON helper. [DF-16](findings.md#df-16--the-filter-json-composite-action-interpolates-inputs-directly-into-bash) |
| CodeQL C++ | Ran the security-extended suite against the Linux build. CodeQL reported 369 of 531 C/C++ files scanned and four alerts. Source review verified the KeyInfo allocation mismatch and the TLS key-file permission issue. The retry completed after increasing the query evaluator memory budget. [DF-17](findings.md#df-17--input-filter-code-frees-c-keyinfo-objects-with-the-wrong-deallocator), [DF-18](findings.md#df-18--generated-tls-private-keys-inherit-file-permissions-from-the-environment) |
| PSScriptAnalyzer | Statically checked two blocks, one with an explicit shell and one using the Windows runner default. It returned zero diagnostics. [PowerShell Script Analyzer documentation](https://learn.microsoft.com/powershell/utility-modules/psscriptanalyzer/overview) |
| SonarQube Cloud | The configured scanner submits a hosted analysis. The audit stayed local, and a licensed local CFamily server was unavailable. [SonarQube Cloud scanner documentation](https://docs.sonarsource.com/sonarqube-cloud/analyzing-source-code/scanners) |

## Tools for repeat audits

| Install or retain | Use |
| --- | --- |
| Clang, clang-tidy, Cppcheck, and ASan/UBSan/LSan | Use the CMake compilation database and run the existing tests in a separate sanitizer build. Keep the Valgrind and matching system debug-symbol packages available for leak triage. |
| Gitleaks | Run a redacted Git-history baseline once, then scan changes and the working tree on each local audit. |
| zizmor, actionlint, and ShellCheck | Recheck workflow permissions, action provenance, and embedded shell code. |
| Checksec and readelf | Compare build binaries with staged and packaged executables. |
| Syft or a build-generated CycloneDX SBOM, plus OSV-Scanner or Trivy | Scan resolved dependencies per release and platform. Include package-manager versions, bundled libraries, and plugins. Keep Arch's advisory scan for the Linux audit host. [Syft SBOM guide](https://oss.anchore.com/docs/guides/sbom/getting-started/), [OSV-Scanner source scan guide](https://google.github.io/osv-scanner/usage/scan-source) |

For source analysis, configure out of tree with `CMAKE_EXPORT_COMPILE_COMMANDS=ON`. Use a Clang-native database for clang-tidy and include generated Qt headers. Run the existing Linux tests serially with isolated settings and local loopback available. Use host-specific runners for Windows and macOS.
