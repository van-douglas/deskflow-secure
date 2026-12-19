// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Desktop.h"
#include "common/PrivateChannel.h"
#include "common/PlatformInfo.h"
#include "common/Settings.h"
#include <QDir>
#include <QFile>
#include <QScopeGuard>
#include <fcntl.h>
#include <linux/landlock.h>
#include <seccomp.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>

namespace deskflow::desktop {
namespace {
constexpr uint64_t readFile = LANDLOCK_ACCESS_FS_READ_FILE;
constexpr uint64_t readTree = readFile | LANDLOCK_ACCESS_FS_READ_DIR;
constexpr uint64_t writeFile = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
constexpr uint64_t editState = readTree | writeFile | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_REMOVE_FILE;

bool allow(int rules, const QByteArray &path, uint64_t rights)
{
  local::Fd item(open(path.constData(), O_PATH | O_CLOEXEC | O_NOFOLLOW));
  if (!item)
    return errno == ENOENT;
  struct stat st{};
  if (fstat(item.get(), &st))
    return false;
  // A file named in user configuration must never confer directory access.
  if (rights & LANDLOCK_ACCESS_FS_READ_DIR) {
    if (!S_ISDIR(st.st_mode))
      return false;
  } else if (!S_ISREG(st.st_mode)) {
    return false;
  }
  const landlock_path_beneath_attr rule{rights, item.get()};
  return syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) == 0;
}
} // namespace

bool restrictFiles(Role role)
{
  landlock_ruleset_attr policy{};
  policy.handled_access_fs = editState | LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
                             LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                             LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                             LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER;
  local::Fd rules(syscall(SYS_landlock_create_ruleset, &policy, sizeof(policy), 0));
  if (!rules || !allow(rules.get(), "/etc/deskflow", readTree))
    return false;

  if (role != Role::Clipboard) {
    if (!allow(rules.get(), QFile::encodeName(Settings::settingsFile()), readFile))
      return false;
    if (!allow(rules.get(), "/usr/lib", readTree))
      return false;
  }
  if (role == Role::Core) {
    if (!allow(rules.get(), QFile::encodeName(Settings::serverConfigFile()), readFile))
      return false;
    if (Settings::value(Settings::Log::ToFile).toBool()) {
      const auto path = QFile::encodeName(Settings::value(Settings::Log::File).toString());
      local::Fd log(open(path.constData(), O_CREAT | O_APPEND | O_CLOEXEC | O_WRONLY | O_NOFOLLOW | O_NONBLOCK, 0600));
      if (!log || !allow(rules.get(), path, LANDLOCK_ACCESS_FS_WRITE_FILE))
        return false;
    }
  }
  if (role == Role::Input) {
    if (!allow(rules.get(), "/usr/share", readTree) || !allow(rules.get(), "/etc/X11", readTree))
      return false;
    auto auth = qgetenv("XAUTHORITY");
    if (auth.isEmpty())
      auth = QFile::encodeName(QDir::home().filePath(".Xauthority"));
    if (!allow(rules.get(), auth, readFile))
      return false;
    if (platform::isWayland()) {
      const auto state = Settings::stateDirectory();
      if (!QDir().mkpath(state) || !allow(rules.get(), QFile::encodeName(state), editState))
        return false;
    }
  }

  // Synchronize the policy to any existing library threads on ABI 8+.
  unsigned flags = 0;
#ifdef LANDLOCK_RESTRICT_SELF_TSYNC
  if (syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION) >= 8)
    flags = LANDLOCK_RESTRICT_SELF_TSYNC;
#endif
  return syscall(SYS_landlock_restrict_self, rules.get(), flags) == 0;
}

bool restrictCalls(Role role)
{
  const auto deny = SCMP_ACT_ERRNO(EPERM);
  auto *filter = seccomp_init(SCMP_ACT_ALLOW);
  if (!filter)
    return false;
  const auto release = qScopeGuard([&] { seccomp_release(filter); });
  if (seccomp_attr_set(filter, SCMP_FLTATR_CTL_TSYNC, 1))
    return false;
  for (int op :
       {SCMP_SYS(execve), SCMP_SYS(execveat), SCMP_SYS(ptrace), SCMP_SYS(process_vm_readv), SCMP_SYS(process_vm_writev),
        SCMP_SYS(pidfd_getfd), SCMP_SYS(kcmp), SCMP_SYS(bpf), SCMP_SYS(perf_event_open), SCMP_SYS(userfaultfd),
        SCMP_SYS(setns), SCMP_SYS(unshare), SCMP_SYS(mount), SCMP_SYS(open_by_handle_at), SCMP_SYS(keyctl),
        SCMP_SYS(add_key), SCMP_SYS(request_key), SCMP_SYS(fork), SCMP_SYS(vfork)})
    if (seccomp_rule_add(filter, deny, op, 0))
      return false;
  if (seccomp_rule_add(filter, deny, SCMP_SYS(prctl), 1, SCMP_A0(SCMP_CMP_EQ, PR_SET_DUMPABLE)) ||
      seccomp_rule_add(filter, deny, SCMP_SYS(prctl), 1, SCMP_A0(SCMP_CMP_EQ, PR_SET_PTRACER)))
    return false;
  // libc retries clone3 with clone when the syscall is unavailable.
  if (seccomp_rule_add(filter, SCMP_ACT_ERRNO(ENOSYS), SCMP_SYS(clone3), 0) ||
      seccomp_rule_add(filter, deny, SCMP_SYS(clone), 1, SCMP_A0(SCMP_CMP_MASKED_EQ, CLONE_THREAD, 0)))
    return false;
  if (role == Role::Clipboard) {
    for (int op :
         {SCMP_SYS(socket), SCMP_SYS(socketpair), SCMP_SYS(connect), SCMP_SYS(bind), SCMP_SYS(listen), SCMP_SYS(accept),
          SCMP_SYS(accept4), SCMP_SYS(clone)})
      if (seccomp_rule_add(filter, deny, op, 0))
        return false;
  } else {
    // The core receives already-connected sockets from the LAN broker.
    // getifaddrs still needs NETLINK_ROUTE to re-check the local interface.
    const unsigned domain = role == Role::Core ? AF_NETLINK : AF_UNIX;
    if (seccomp_rule_add(filter, deny, SCMP_SYS(socket), 1, SCMP_A0(SCMP_CMP_NE, domain)))
      return false;
    if (role == Role::Core && seccomp_rule_add(filter, deny, SCMP_SYS(connect), 0))
      return false;
  }
  return seccomp_load(filter) == 0;
}
} // namespace deskflow::desktop
