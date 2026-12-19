// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "PrivateChannel.h"
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/pidfd.h>
#include <sys/socket.h>

namespace deskflow::local {
namespace {
struct Header
{
  uint64_t sequence;
  uint32_t type;
  uint32_t length;
};
static_assert(sizeof(Header) == 16);
} // namespace

bool Pair::create()
{
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
    return false;
  local = Fd(pair[0]);
  remote = Fd(pair[1]);
  const int on = 1;
  const timeval timeout{2, 0};
  for (int fd : pair) {
    if (fd < 3 || setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)))
      return false;
  }
  return true;
}

bool Channel::attach(Fd socket, pid_t peer)
{
  int type, domain, credentials;
  socklen_t len = sizeof(int);
  if (m_socket || socket.get() < 3 || peer < 1 || fcntl(socket.get(), F_SETFD, FD_CLOEXEC) ||
      getsockopt(socket.get(), SOL_SOCKET, SO_DOMAIN, &domain, &len) || domain != AF_UNIX ||
      getsockopt(socket.get(), SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_SEQPACKET ||
      getsockopt(socket.get(), SOL_SOCKET, SO_PASSCRED, &credentials, &len) || !credentials)
    return false;
  m_process = Fd(pidfd_open(peer, 0));
  if (!m_process)
    return false;
  m_socket = std::move(socket);
  m_peer = peer;
  return alive();
}

bool Channel::alive() const
{
  pollfd watch[]{{m_process.get(), POLLIN, 0}, {fd(), 0, 0}};
  return m_socket && poll(watch, 2, 0) == 0;
}

bool Channel::stop() const
{
  if (m_socket)
    shutdown(fd(), SHUT_RDWR);
  return false;
}

bool Channel::send(uint32_t type, const QByteArray &data, int descriptor)
{
  if (!type || data.size() > limit || !alive() || m_sent == UINT64_MAX)
    return stop();
  Header header{++m_sent, type, static_cast<uint32_t>(data.size())};
  iovec vec[]{{&header, sizeof(header)}, {const_cast<char *>(data.constData()), header.length}};
  msghdr message{};
  message.msg_iov = vec;
  message.msg_iovlen = 2;
  alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
  if (descriptor >= 0) {
    message.msg_control = control;
    message.msg_controllen = sizeof(control);
    auto *item = CMSG_FIRSTHDR(&message);
    item->cmsg_level = SOL_SOCKET;
    item->cmsg_type = SCM_RIGHTS;
    item->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(item), &descriptor, sizeof(int));
  }
  ssize_t n;
  do {
    n = sendmsg(fd(), &message, MSG_NOSIGNAL);
  } while (n < 0 && errno == EINTR);
  return n == static_cast<ssize_t>(sizeof(header) + header.length) || stop();
}

bool Channel::receive(Packet &packet, int timeoutMs, bool acceptFd)
{
  if (!m_socket)
    return false;
  pollfd watch[]{{fd(), POLLIN, 0}, {m_process.get(), POLLIN, 0}};
  int result;
  do {
    result = poll(watch, 2, timeoutMs);
  } while (result < 0 && errno == EINTR);
  if (result != 1 || watch[0].revents != POLLIN)
    return stop();
  Header header{};
  QByteArray data(limit, Qt::Uninitialized);
  iovec vec[]{{&header, sizeof(header)}, {data.data(), limit}};
  alignas(cmsghdr) char control[CMSG_SPACE(sizeof(ucred)) + CMSG_SPACE(sizeof(int))]{};
  msghdr message{};
  message.msg_iov = vec;
  message.msg_iovlen = 2;
  message.msg_control = control;
  message.msg_controllen = sizeof(control);
  const auto n = recvmsg(fd(), &message, MSG_TRUNC | MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
  if (n < 0)
    return stop();
  bool valid = !(message.msg_flags & (MSG_TRUNC | MSG_CTRUNC));
  bool identified = false;
  Fd received;
  // Inspect the whole ancillary list even when rejecting a packet. recvmsg
  // may already have installed descriptors that the receiver must close.
  for (auto *item = CMSG_FIRSTHDR(&message); item; item = CMSG_NXTHDR(&message, item)) {
    const auto size = item->cmsg_len - CMSG_LEN(0);
    if (item->cmsg_level == SOL_SOCKET && item->cmsg_type == SCM_RIGHTS) {
      for (size_t i = 0; i + sizeof(int) <= size; i += sizeof(int)) {
        int right;
        memcpy(&right, CMSG_DATA(item) + i, sizeof(right));
        if (!acceptFd || received || size != sizeof(int))
          valid = false;
        received = Fd(right);
      }
    } else if (
        !identified && item->cmsg_level == SOL_SOCKET && item->cmsg_type == SCM_CREDENTIALS && size == sizeof(ucred)
    ) {
      ucred sender{};
      memcpy(&sender, CMSG_DATA(item), sizeof(sender));
      identified = sender.pid == m_peer && sender.uid == geteuid();
      valid &= identified;
    } else {
      valid = false;
    }
  }
  if (!valid || !identified || !header.type || header.length > limit || m_received == UINT64_MAX ||
      header.sequence != ++m_received || n != static_cast<ssize_t>(sizeof(header) + header.length) || !alive())
    return stop();
  data.truncate(header.length);
  packet = {header.type, std::move(data), std::move(received)};
  return true;
}
} // namespace deskflow::local
