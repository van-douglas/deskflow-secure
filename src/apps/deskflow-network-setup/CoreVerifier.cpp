// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "CoreVerifier.h"

#include <cerrno>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <initializer_list>
#include <seccomp.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace deskflow::lan::setup {
namespace {

bool matches(uint32_t pid)
{
  char path[32] = "/proc/";
  auto number = std::to_chars(path + 6, path + 26, pid);
  if (!pid || number.ec != std::errc())
    return false;
  memcpy(number.ptr, "/exe", 5);
  struct statx installed{}, running{};
  constexpr auto fields = STATX_INO | STATX_TYPE | STATX_MODE | STATX_UID;
  return !statx(AT_FDCWD, DESKFLOW_INSTALLED_CORE, AT_SYMLINK_NOFOLLOW, fields, &installed) &&
         (installed.stx_mask & fields) == fields && S_ISREG(installed.stx_mode) && !installed.stx_uid &&
         !(installed.stx_mode & 0022) && !statx(AT_FDCWD, path, 0, fields, &running) &&
         (running.stx_mask & STATX_INO) && installed.stx_dev_major == running.stx_dev_major &&
         installed.stx_dev_minor == running.stx_dev_minor && installed.stx_ino == running.stx_ino;
}

// Independent Landlock domains can't inspect each other's /proc/PID/exe.
// Fork before the broker enters its domain. Keep only a private channel,
// metadata lookups and exit. No file opens, ptrace, execution or networking.
[[noreturn]] void verify(int channel)
{
  if (prctl(PR_SET_DUMPABLE, 0) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || dup2(channel, 0) < 0 ||
      close_range(1, ~0u, 0))
    _exit(1);
  auto *filter = seccomp_init(SCMP_ACT_KILL_PROCESS);
  if (!filter)
    _exit(1);
  for (int op : {SCMP_SYS(read), SCMP_SYS(write), SCMP_SYS(statx), SCMP_SYS(exit), SCMP_SYS(exit_group)})
    if (seccomp_rule_add(filter, SCMP_ACT_ALLOW, op, 0))
      _exit(1);
  if (seccomp_load(filter))
    _exit(1);
  uint32_t pid;
  while (read(0, &pid, sizeof(pid)) == sizeof(pid)) {
    const uint8_t ok = matches(pid);
    if (write(0, &ok, 1) != 1)
      break;
  }
  _exit(0);
}
} // namespace

CoreVerifier::CoreVerifier()
{
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
    return;
  m_child = fork();
  if (!m_child)
    verify(pair[0]);
  close(pair[0]);
  const timeval timeout{2, 0};
  if (m_child < 0 || setsockopt(pair[1], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)))
    close(pair[1]);
  else
    m_channel = pair[1];
}

bool CoreVerifier::installed(uint32_t pid)
{
  if (m_channel < 0)
    return false;
  uint8_t ok;
  if (send(m_channel, &pid, sizeof(pid), MSG_NOSIGNAL | MSG_DONTWAIT) != sizeof(pid) ||
      recv(m_channel, &ok, 1, MSG_TRUNC) != 1) {
    close(m_channel);
    m_channel = -1;
    return false;
  }
  return ok == 1;
}

CoreVerifier::~CoreVerifier()
{
  if (m_channel >= 0)
    close(m_channel);
  if (m_child > 0)
    while (waitpid(m_child, nullptr, 0) < 0 && errno == EINTR) {
    }
}
} // namespace deskflow::lan::setup
