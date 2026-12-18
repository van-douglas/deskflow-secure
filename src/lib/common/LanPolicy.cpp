// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "LanPolicy.h"

#include <QCryptographicHash>
#include <QFile>
#include <QScopeGuard>
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/stat.h>
#include <unistd.h>

namespace deskflow::lan {
namespace {

constexpr int maxBytes = 8192;
constexpr int maxPeers = 32;

// Require canonical syntax even for entries that libc would accept as legacy
// octal, abbreviated IPv4, or a zone-qualified IPv6 address.
bool privateAddress(const QString &text)
{
  const auto addr = endpoint(text, 0);
  if (text.isEmpty() || numericAddress(reinterpret_cast<const sockaddr *>(&addr)) != text)
    return false;
  if (addr.ss_family == AF_INET) {
    const auto ip = ntohl(reinterpret_cast<const sockaddr_in *>(&addr)->sin_addr.s_addr);
    return (ip >> 24) == 10 || (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8 || ip == INADDR_LOOPBACK;
  }
  const auto &ip = reinterpret_cast<const sockaddr_in6 *>(&addr)->sin6_addr;
  return (ip.s6_addr[0] & 0xfe) == 0xfc || IN6_IS_ADDR_LOOPBACK(&ip);
}

bool trusted(int fd, bool directory)
{
  struct stat info{};
  return fd >= 0 && fstat(fd, &info) == 0 && info.st_uid == 0 && !(info.st_mode & (S_IWGRP | S_IWOTH)) &&
         (directory ? S_ISDIR(info.st_mode) : S_ISREG(info.st_mode) && !(info.st_mode & S_IROTH));
}

bool eligible(const ifaddrs &item)
{
  return item.ifa_addr && item.ifa_netmask && (item.ifa_flags & IFF_UP) && (item.ifa_flags & IFF_RUNNING) &&
         !(item.ifa_flags & IFF_POINTOPOINT) && item.ifa_addr->sa_family == item.ifa_netmask->sa_family;
}

} // namespace

bool Interface::contains(const QString &peer) const
{
  const auto remote = endpoint(peer, 0);
  const auto local = endpoint(address, 0);
  const auto netmask = endpoint(mask, 0);
  if (!remote.ss_family || netmask.ss_family != remote.ss_family || local.ss_family != remote.ss_family)
    return false;
  auto bytes = [](const sockaddr *addr) {
    if (addr->sa_family == AF_INET)
      return reinterpret_cast<const unsigned char *>(&reinterpret_cast<const sockaddr_in *>(addr)->sin_addr);
    return reinterpret_cast<const sockaddr_in6 *>(addr)->sin6_addr.s6_addr;
  };
  const auto *src = bytes(reinterpret_cast<const sockaddr *>(&local));
  const auto *dst = bytes(reinterpret_cast<const sockaddr *>(&remote));
  const auto *bits = bytes(reinterpret_cast<const sockaddr *>(&netmask));
  const int count = remote.ss_family == AF_INET ? 4 : 16;
  bool network = true, broadcast = true, hasPrefix = false;
  for (int i = 0; i < count; ++i) {
    if ((src[i] ^ dst[i]) & bits[i])
      return false;
    hasPrefix |= bits[i] != 0;
    network &= (dst[i] & ~bits[i]) == 0;
    broadcast &= (dst[i] | bits[i]) == 255;
  }
  return hasPrefix && (remote.ss_family == AF_INET6 || (!network && !broadcast));
}

QString numericAddress(const sockaddr *address)
{
  char buf[INET6_ADDRSTRLEN]{};
  if (address->sa_family == AF_INET)
    inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in *>(address)->sin_addr, buf, sizeof(buf));
  else if (address->sa_family == AF_INET6)
    inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6 *>(address)->sin6_addr, buf, sizeof(buf));
  return QString::fromLatin1(buf);
}

quint16 portOf(const sockaddr *address)
{
  if (address->sa_family == AF_INET)
    return ntohs(reinterpret_cast<const sockaddr_in *>(address)->sin_port);
  if (address->sa_family == AF_INET6)
    return ntohs(reinterpret_cast<const sockaddr_in6 *>(address)->sin6_port);
  return 0;
}

sockaddr_storage endpoint(const QString &address, quint16 port)
{
  sockaddr_storage result{};
  const auto text = address.toLatin1();
  auto *v4 = reinterpret_cast<sockaddr_in *>(&result);
  auto *v6 = reinterpret_cast<sockaddr_in6 *>(&result);
  if (inet_pton(AF_INET, text.constData(), &v4->sin_addr) == 1) {
    v4->sin_family = AF_INET;
    v4->sin_port = htons(port);
  } else if (inet_pton(AF_INET6, text.constData(), &v6->sin6_addr) == 1) {
    v6->sin6_family = AF_INET6;
    v6->sin6_port = htons(port);
  }
  return result;
}

QByteArray Policy::fileName(uid_t uid)
{
  return "network-" + QByteArray::number(uid) + ".conf";
}

QString Policy::path()
{
  return QStringLiteral("/etc/deskflow/") + QString::fromLatin1(fileName(geteuid()));
}

std::optional<Policy> Policy::load()
{
  const int dir = open("/etc/deskflow", O_PATH | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
  if (dir < 0)
    return {};
  const auto closeDir = qScopeGuard([dir] { close(dir); });
  return readAt(dir, geteuid());
}

std::optional<Policy> Policy::readAt(int dir, uid_t uid)
{
  if (!trusted(dir, true))
    return {};
  const int fd = openat(dir, fileName(uid).constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0)
    return {};
  const auto closeFile = qScopeGuard([fd] { close(fd); });
  QFile file;
  if (!trusted(fd, false) || !file.open(fd, QIODevice::ReadOnly))
    return {};
  const auto data = file.read(maxBytes + 1);
  if (file.error() != QFileDevice::NoError || !file.atEnd())
    return {};
  return parse(data);
}

std::optional<Policy> Policy::parse(const QByteArray &data)
{
  if (data.size() > maxBytes || data.contains('\0'))
    return {};
  Policy policy;
  for (const auto &line : data.split('\n')) {
    const auto clean = line.simplified();
    if (clean.isEmpty() || clean.startsWith('#'))
      continue;
    const auto parts = clean.split(' ');
    if (policy.device.isEmpty()) {
      if (parts.size() != 3 || parts[0].size() >= IFNAMSIZ || parts[0].contains('/') || parts[0].contains(':') ||
          parts[0].contains('*'))
        return {};
      policy.device = parts[0];
      policy.address = QString::fromLatin1(parts[1]);
      if ((policy.device == "lo") != (policy.address == "127.0.0.1" || policy.address == "::1"))
        return {};
      policy.port = parts[2].toUShort();
      if (!privateAddress(policy.address) || policy.port < 1024 || QByteArray::number(policy.port) != parts[2])
        return {};
      continue;
    }
    if (parts.size() != 2 || (parts[0] != "accept" && parts[0] != "connect"))
      return {};
    auto &peers = parts[0] == "connect" ? policy.outgoing : policy.incoming;
    const auto peer = QString::fromLatin1(parts[1]);
    if (!privateAddress(peer) || endpoint(peer, 0).ss_family != policy.family() || peers.contains(peer) ||
        peers.size() >= maxPeers)
      return {};
    const bool loopback = peer == "127.0.0.1" || peer == "::1";
    if (loopback != (policy.device == "lo") || loopback != (policy.address == peer))
      return {};
    peers.push_back(peer);
  }
  if (policy.incoming.isEmpty() && policy.outgoing.isEmpty())
    return {};
  return policy;
}

int Policy::family() const
{
  return endpoint(address, 0).ss_family;
}

QByteArray Policy::serialize() const
{
  QByteArray result = device + ' ' + address.toLatin1() + ' ' + QByteArray::number(port) + '\n';
  for (const auto &ip : incoming)
    result += "accept " + ip.toLatin1() + '\n';
  for (const auto &ip : outgoing)
    result += "connect " + ip.toLatin1() + '\n';
  return result;
}

QByteArray Policy::revision() const
{
  return QCryptographicHash::hash(serialize(), QCryptographicHash::Sha256).toHex();
}

QList<Interface> interfaces()
{
  ifaddrs *list = nullptr;
  if (getifaddrs(&list) != 0)
    return {};
  const auto release = qScopeGuard([list] { freeifaddrs(list); });
  QList<Interface> result;
  for (auto *it = list; it; it = it->ifa_next) {
    if (!eligible(*it))
      continue;
    const auto address = numericAddress(it->ifa_addr);
    if (privateAddress(address))
      result.append({it->ifa_name, address, numericAddress(it->ifa_netmask)});
  }
  return result;
}

bool Policy::onLink() const
{
  for (const auto &item : interfaces()) {
    if (item.device != device || item.address != address)
      continue;
    for (const auto &peer : incoming + outgoing) {
      if (!item.contains(peer))
        return false;
    }
    return true;
  }
  return false;
}

bool validHosts(const QString &hosts)
{
  const auto list = hosts.split(',');
  if (list.size() > maxPeers)
    return false;
  for (const auto &host : list) {
    if (!privateAddress(host.trimmed()))
      return false;
  }
  return true;
}

bool Policy::permits(bool server, const QString &hosts) const
{
  if (server)
    return !incoming.isEmpty();
  if (!validHosts(hosts))
    return false;
  for (const auto &host : hosts.split(',')) {
    if (!outgoing.contains(host.trimmed()))
      return false;
  }
  return true;
}

} // namespace deskflow::lan
