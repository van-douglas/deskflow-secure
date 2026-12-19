// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "LinuxNetwork.h"
#include "LinuxNetworkPrivate.h"
#include "PrivateChannel.h"

#include <QProcess>
#include <QScopeGuard>
#include <arpa/inet.h>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <linux/netlink.h>
#include <mutex>
#include <net/if.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <seccomp.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace deskflow::lan {
namespace {

std::optional<Policy> rules;
using detail::brokerVariable;
int channel = -1;
bool confined = false;

// Handle both TCP rights, allowing only the broker to use the service port.
// A client binds an ephemeral source port through the special bind(0) rule.
bool restrictTcp(const Policy *broker)
{
  constexpr auto bindTcp = LANDLOCK_ACCESS_NET_BIND_TCP;
  constexpr auto connectTcp = LANDLOCK_ACCESS_NET_CONNECT_TCP;
  landlock_ruleset_attr attr{};
  attr.handled_access_net = bindTcp | connectTcp;
  if (syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION) < 4)
    return false;
  const int fd = static_cast<int>(syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0));
  if (fd < 0)
    return false;
  const auto closeRules = qScopeGuard([fd] { close(fd); });
  if (broker) {
    const auto allow = [fd](uint64_t rights, uint16_t port) {
      const landlock_net_port_attr entry{rights, port};
      return syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_NET_PORT, &entry, 0) == 0;
    };
    if (!broker->incoming.isEmpty() && !allow(bindTcp, broker->port))
      return false;
    if (!broker->outgoing.isEmpty() && (!allow(bindTcp, 0) || !allow(connectTcp, broker->port)))
      return false;
  }
  return syscall(SYS_landlock_restrict_self, fd, 0) == 0;
}

bool inheritedSocketsSafe()
{
  auto *dir = opendir("/proc/self/fd");
  if (!dir)
    return false;
  const auto release = qScopeGuard([dir] { closedir(dir); });
  for (;;) {
    errno = 0;
    const auto *entry = readdir(dir);
    if (!entry)
      return errno == 0;
    if (entry->d_name[0] == '.')
      continue;
    int domain;
    socklen_t len = sizeof(domain);
    if (getsockopt(atoi(entry->d_name), SOL_SOCKET, SO_DOMAIN, &domain, &len) == 0) {
      if (domain != AF_UNIX)
        return false;
    } else if (errno != ENOTSOCK) {
      return false;
    }
  }
}

// The caller gets a private queue of approved connections. Only the helper
// holds the TCP listener. No handshake or user data is processed in the helper.
[[noreturn]] void serve(int control, const Policy &policy)
{
  if (dup2(control, 3) != 3 || syscall(SYS_close_range, 4U, ~0U, 0) < 0)
    _exit(1);
  for (int fd = 0; fd < 3; ++fd)
    close(fd);
  if (!detail::confine(&policy) || !detail::restrictFiles(Policy::path().toLatin1()))
    _exit(1);

  detail::Listener listener;
  for (;;) {
    pollfd events[] = {{3, POLLIN, 0}, {listener.socket, POLLIN, 0}, {listener.queue, POLLIN, 0}};
    if (poll(events, 3, -1) < 0) {
      if (errno == EINTR)
        continue;
      _exit(1);
    }
    if (events[2].revents || (events[1].revents & (POLLERR | POLLHUP | POLLNVAL)))
      listener.close();
    if (Policy::load() != policy)
      _exit(0);
    if (listener.socket >= 0 && (events[1].revents & POLLIN))
      listener.forward(policy);
    if (!events[0].revents)
      continue;

    // Only an index crosses this channel, never a hostname, key or input data.
    uint8_t index;
    const auto n = recv(3, &index, sizeof(index), MSG_TRUNC);
    if (n < 0 && errno == EINTR)
      continue;
    if (n != sizeof(index))
      _exit(0);
    int fd = -1;
    if (index == UINT8_MAX)
      errno = ENOMSG; // preflight
    else if (index == 0)
      fd = listener.start(policy);
    else
      fd = detail::openSocket(policy, index);
    const bool sent = detail::reply(3, fd);
    if (fd >= 0)
      close(fd);
    if (!sent)
      _exit(1);
  }
}

bool attach(int fd)
{
  ucred peer{};
  socklen_t size = sizeof(peer);
  int type;
  socklen_t len = sizeof(type);
  if (fd < 3 || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_SEQPACKET ||
      getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) || size != sizeof(peer) || peer.uid != geteuid() ||
      peer.pid != getppid() || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
    return false;
  channel = fd;
  return true;
}

int request(uint8_t index)
{
  static std::mutex mutex;
  std::scoped_lock lock(mutex);
  if (channel < 0 || send(channel, &index, sizeof(index), MSG_NOSIGNAL) != sizeof(index)) {
    errno = EACCES;
    return -1;
  }
  return detail::receive(channel);
}

} // namespace

namespace detail {

// Run before Qt, GTK, or any workers start. Landlock denies TCP connect and
// bind even on passed descriptors. seccomp restricts socket creation to local
// IPC and route enumeration and prevents alternate io_uring socket operations.
bool confine(const Policy *broker, const std::function<void()> &registerPortal)
{
  const bool needsPortalRegistration = !broker && bool(registerPortal);
  if (!inheritedSocketsSafe() || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
      (!needsPortalRegistration && prctl(PR_SET_DUMPABLE, 0) != 0) || !restrictTcp(broker))
    return false;

  auto *ctx = seccomp_init(SCMP_ACT_ALLOW);
  if (!ctx)
    return false;
  const auto release = qScopeGuard([ctx] { seccomp_release(ctx); });
  constexpr auto denied = SCMP_ACT_ERRNO(EPERM);
  if (seccomp_attr_set(ctx, SCMP_FLTATR_CTL_TSYNC, 1) ||
      seccomp_rule_add(ctx, denied, SCMP_SYS(socketpair), 1, SCMP_A0(SCMP_CMP_NE, AF_UNIX)) ||
      seccomp_rule_add(ctx, denied, SCMP_SYS(socket), 1, SCMP_A0(SCMP_CMP_LT, AF_UNIX)) ||
      seccomp_rule_add(ctx, denied, SCMP_SYS(socket), 1, SCMP_A0(SCMP_CMP_GT, AF_NETLINK)) ||
      seccomp_rule_add(
          ctx, denied, SCMP_SYS(socket), 2, SCMP_A0(SCMP_CMP_EQ, AF_NETLINK), SCMP_A2(SCMP_CMP_NE, NETLINK_ROUTE)
      ))
    return false;
  for (int family = broker ? AF_UNIX : AF_UNIX + 1; family < AF_NETLINK; ++family) {
    if (broker && family == broker->family()) {
      const auto domain = SCMP_A0(SCMP_CMP_EQ, static_cast<scmp_datum_t>(family));
      if (seccomp_rule_add(ctx, denied, SCMP_SYS(socket), 2, domain, SCMP_A2(SCMP_CMP_NE, IPPROTO_TCP)) ||
          seccomp_rule_add(
              ctx, denied, SCMP_SYS(socket), 2, domain, SCMP_A1(SCMP_CMP_NE, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC)
          ))
        return false;
      continue;
    }
    if (seccomp_rule_add(ctx, denied, SCMP_SYS(socket), 1, SCMP_A0(SCMP_CMP_EQ, static_cast<scmp_datum_t>(family))))
      return false;
  }
  for (int syscallNumber :
       {SCMP_SYS(io_uring_setup), SCMP_SYS(io_uring_enter), SCMP_SYS(io_uring_register), SCMP_SYS(pidfd_getfd)}) {
    if (seccomp_rule_add(ctx, denied, syscallNumber, 0))
      return false;
  }
  if (broker) {
    for (int op : {SCMP_SYS(execve), SCMP_SYS(execveat), SCMP_SYS(clone), SCMP_SYS(clone3), SCMP_SYS(ptrace)}) {
      if (seccomp_rule_add(ctx, denied, op, 0))
        return false;
    }
    return seccomp_load(ctx) == 0;
  }
  for (int level : {int(IPPROTO_IP), int(IPPROTO_IPV6)}) {
    if (seccomp_rule_add(
            ctx, denied, SCMP_SYS(setsockopt), 1,
            SCMP_A1(SCMP_CMP_MASKED_EQ, UINT32_MAX, static_cast<scmp_datum_t>(level))
        ))
      return false;
  }
  for (int option : {SO_BINDTODEVICE, SO_BINDTOIFINDEX, SO_DONTROUTE, SO_MARK}) {
    if (seccomp_rule_add(
            ctx, denied, SCMP_SYS(setsockopt), 2, SCMP_A1(SCMP_CMP_MASKED_EQ, UINT32_MAX, SOL_SOCKET),
            SCMP_A2(SCMP_CMP_MASKED_EQ, UINT32_MAX, static_cast<scmp_datum_t>(option))
        ))
      return false;
  }
  if (seccomp_load(ctx) != 0)
    return false;
  if (needsPortalRegistration) {
    // The portal needs to inspect /proc/<pid>/root on this connection's first call.
    registerPortal();
    return prctl(PR_SET_DUMPABLE, 0) == 0;
  }
  return true;
}

// The helper has no reason to open the certificate, pairing database, logs
// or any user file. Grant read access only to the original policy inode.
// A replacement file requires a restart even if its contents are identical.
bool restrictFiles(const QByteArray &path)
{
  const int policy = open(path.constData(), O_PATH | O_CLOEXEC | O_NOFOLLOW);
  if (policy < 0)
    return false;
  const auto closePolicy = qScopeGuard([policy] { close(policy); });
  landlock_ruleset_attr attr{};
  attr.handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE |
                           LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR |
                           LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
                           LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO |
                           LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER |
                           LANDLOCK_ACCESS_FS_TRUNCATE;
  const int fd = static_cast<int>(syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0));
  if (fd < 0)
    return false;
  const auto closeRules = qScopeGuard([fd] { close(fd); });
  const landlock_path_beneath_attr file{LANDLOCK_ACCESS_FS_READ_FILE, policy};
  return syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &file, 0) == 0 &&
         syscall(SYS_landlock_restrict_self, fd, 0) == 0;
}

int openSocket(const Policy &policy, unsigned index)
{
  const bool listener = index == 0;
  if ((listener && policy.incoming.isEmpty()) || index > static_cast<unsigned>(policy.outgoing.size()) ||
      !policy.onLink()) {
    errno = EACCES;
    return -1;
  }
  const int family = policy.family();
  const bool v4 = family == AF_INET;
  const socklen_t length = v4 ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
  const int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
  if (fd < 0)
    return -1;
  auto cleanup = qScopeGuard([fd] {
    const int error = errno;
    close(fd);
    errno = error;
  });
  const int one = 1;
  auto option = [&](int level, int name) { return setsockopt(fd, level, name, &one, sizeof(one)) == 0; };
  const auto local = endpoint(policy.address, listener ? policy.port : 0);
  if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, policy.device.constData(), policy.device.size() + 1) ||
      !option(SOL_SOCKET, SO_DONTROUTE) || !option(SOL_SOCKET, SO_KEEPALIVE) || !option(IPPROTO_TCP, TCP_NODELAY) ||
      !(v4 ? option(IPPROTO_IP, IP_TTL)
           : option(IPPROTO_IPV6, IPV6_V6ONLY) && option(IPPROTO_IPV6, IPV6_UNICAST_HOPS)) ||
      (listener && !option(SOL_SOCKET, SO_REUSEADDR)) ||
      bind(fd, reinterpret_cast<const sockaddr *>(&local), length) != 0)
    return -1;
  if (listener) {
    if (listen(fd, 3) != 0)
      return -1;
  } else {
    const auto remote = endpoint(policy.outgoing.at(index - 1), policy.port);
    if (connect(fd, reinterpret_cast<const sockaddr *>(&remote), length) != 0 && errno != EINPROGRESS)
      return -1;
  }
  cleanup.dismiss();
  return fd;
}

int Listener::start(const Policy &policy)
{
  if (socket >= 0) {
    errno = EADDRINUSE;
    return -1;
  }
  socket = openSocket(policy, 0);
  if (socket < 0)
    return -1;
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair)) {
    close();
    return -1;
  }
  queue = pair[0];
  return pair[1];
}

void Listener::close()
{
  if (socket >= 0)
    ::close(socket);
  if (queue >= 0)
    ::close(queue);
  socket = queue = -1;
}

void Listener::forward(const Policy &policy) const
{
  sockaddr_storage remote{};
  socklen_t size = sizeof(remote);
  auto *peer = reinterpret_cast<sockaddr *>(&remote);
  const int accepted = accept4(socket, peer, &size, SOCK_NONBLOCK | SOCK_CLOEXEC);
  if (accepted < 0)
    return;
  if (policy.incoming.contains(numericAddress(peer)) && policy.onLink())
    reply(queue, accepted);
  ::close(accepted);
}

bool reply(int control, int fd)
{
  int status = fd >= 0 ? 0 : errno;
  iovec data{&status, sizeof(status)};
  alignas(cmsghdr) char buffer[CMSG_SPACE(sizeof(int))]{};
  msghdr msg{};
  msg.msg_iov = &data;
  msg.msg_iovlen = 1;
  if (fd >= 0) {
    msg.msg_control = buffer;
    msg.msg_controllen = sizeof(buffer);
    auto *header = CMSG_FIRSTHDR(&msg);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &fd, sizeof(fd));
  }
  return sendmsg(control, &msg, MSG_NOSIGNAL) == sizeof(status);
}

int receive(int control)
{
  int status;
  iovec data{&status, sizeof(status)};
  alignas(cmsghdr) char buffer[CMSG_SPACE(sizeof(int))]{};
  msghdr msg{};
  msg.msg_iov = &data;
  msg.msg_iovlen = 1;
  msg.msg_control = buffer;
  msg.msg_controllen = sizeof(buffer);
  ssize_t n;
  do {
    n = recvmsg(control, &msg, MSG_CMSG_CLOEXEC);
  } while (n < 0 && errno == EINTR);
  if (n < 0)
    return -1;
  auto *header = CMSG_FIRSTHDR(&msg);
  if (header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS) {
    if (n == sizeof(status) && !status && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) &&
        header->cmsg_len == CMSG_LEN(sizeof(int))) {
      int fd;
      memcpy(&fd, CMSG_DATA(header), sizeof(fd));
      return fd;
    }
    for (size_t i = 0; i + sizeof(int) <= header->cmsg_len - CMSG_LEN(0); i += sizeof(int)) {
      int fd;
      memcpy(&fd, CMSG_DATA(header) + i, sizeof(fd));
      close(fd);
    }
  }
  errno = n == sizeof(status) && status > 0 ? status : EACCES;
  return -1;
}

} // namespace detail

bool metadataOnly(int argc, char **argv)
{
  return argc == 2 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "--version"));
}

bool initialize(bool core, const std::function<void()> &registerPortal)
{
  rules = Policy::load();
  const auto inherited = qgetenv(brokerVariable);
  qunsetenv(brokerVariable);
  if (core && !inherited.isEmpty()) {
    if (!attach(inherited.toInt()))
      return false;
  } else if (rules) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
      return false;
    const auto pid = fork();
    if (pid == 0)
      serve(pair[1], *rules);
    close(pair[1]);
    if (pid < 0) {
      close(pair[0]);
      return false;
    }
    channel = pair[0];
  }
  if (channel >= 0) {
    const timeval timeout{3, 0};
    if (setsockopt(channel, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(channel, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)))
      return false;
  }
  confined = detail::confine(nullptr, registerPortal);
  return confined;
}

bool active()
{
  return confined;
}

void configureCore(QProcess &process, int control)
{
  const int broker = channel;
  auto env = QProcessEnvironment::systemEnvironment();
  env.remove(brokerVariable);
  env.remove(local::controlVariable);
  if (broker >= 0)
    env.insert(brokerVariable, QString::number(broker));
  if (control >= 0)
    env.insert(local::controlVariable, QString::number(control));
  process.setProcessEnvironment(env);
  process.setChildProcessModifier([broker, control, parent = getpid()] {
    if (control >= 0 && fcntl(control, F_SETFD, 0) != 0)
      _exit(1);
    if (broker >= 0 && fcntl(broker, F_SETFD, 0) != 0)
      _exit(1);
    // the core process becomes orphaned when the gui process exits abruptly (e.g. with kill -9),
    // so ensure the os also kills the core when that happens to the gui.
    if (prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != parent)
      _exit(1);
  });
}

const std::optional<Policy> &policy()
{
  return rules;
}

QString checkAccess(bool server, const QString &hosts)
{
  if (!confined || !rules || channel < 0 || Policy::load() != rules)
    return QStringLiteral("A valid administrator policy is required at %1. Restart Deskflow after policy changes.")
        .arg(Policy::path());
  const int probe = request(UINT8_MAX);
  if (probe >= 0 || errno != ENOMSG) {
    if (probe >= 0)
      close(probe);
    return QStringLiteral("The restricted socket helper is unavailable. Restart Deskflow.");
  }
  if (!rules->onLink())
    return QStringLiteral("The approved interface and peers must be on the same active local network.");
  if (!rules->permits(server, hosts))
    return QStringLiteral("The requested role or server address is not approved in %1.").arg(Policy::path());
  return {};
}

int listenSocket(const sockaddr *local)
{
  if (!rules || numericAddress(local) != rules->address || portOf(local) != rules->port || rules->incoming.isEmpty()) {
    errno = EACCES;
    return -1;
  }
  const int fd = request(0);
  if (fd < 0)
    return -1;
  int value;
  socklen_t len = sizeof(value);
  if (!getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &value, &len) && value == AF_UNIX &&
      !getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &len) && value == SOCK_SEQPACKET)
    return fd;
  close(fd);
  errno = EACCES;
  return -1;
}

int connectSocket(const sockaddr *peer)
{
  if (!rules || portOf(peer) != rules->port) {
    errno = EACCES;
    return -1;
  }
  const auto index = rules->outgoing.indexOf(numericAddress(peer));
  if (index < 0) {
    errno = EACCES;
    return -1;
  }
  return request(static_cast<uint8_t>(index + 1));
}

// Verify descriptors received over local IPC independently, before TLS. The
// client check runs after poll completes the nonblocking TCP connect.
bool approvedConnection(int fd, const sockaddr *expected, sockaddr_storage *address)
{
  if (!rules || rules != Policy::load() || !rules->onLink())
    return false;
  const auto &policy = *rules;
  char device[IFNAMSIZ]{};
  socklen_t size = sizeof(device);
  if (getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, device, &size) || policy.device != device)
    return false;
  auto option = [fd](int level, int key, int value) {
    int result = 0;
    socklen_t len = sizeof(result);
    return !getsockopt(fd, level, key, &result, &len) && result == value;
  };
  if (!option(SOL_SOCKET, SO_PROTOCOL, IPPROTO_TCP) || !option(SOL_SOCKET, SO_TYPE, SOCK_STREAM) ||
      !option(SOL_SOCKET, SO_DONTROUTE, 1) ||
      !(policy.family() == AF_INET ? option(IPPROTO_IP, IP_TTL, 1) : option(IPPROTO_IPV6, IPV6_UNICAST_HOPS, 1)))
    return false;
  sockaddr_storage local{}, remote{};
  auto *source = reinterpret_cast<sockaddr *>(&local);
  auto *peer = reinterpret_cast<sockaddr *>(&remote);
  size = sizeof(local);
  if (getsockname(fd, source, &size) || numericAddress(source) != policy.address)
    return false;
  size = sizeof(remote);
  if (getpeername(fd, peer, &size))
    return false;
  if (address)
    *address = remote;
  const auto ip = numericAddress(peer);
  if (expected)
    return ip == numericAddress(expected) && policy.outgoing.contains(ip) && portOf(peer) == policy.port;
  return policy.incoming.contains(ip) && portOf(source) == policy.port;
}

int acceptSocket(int queue, sockaddr_storage *address)
{
  const int fd = detail::receive(queue);
  if (fd < 0)
    return -1;
  if (approvedConnection(fd, nullptr, address))
    return fd;
  close(fd);
  errno = EACCES;
  return -1;
}

} // namespace deskflow::lan
