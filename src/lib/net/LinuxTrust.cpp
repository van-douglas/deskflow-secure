// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "PeerTrust.h"
#include "common/LanPolicy.h"

#include <QCryptographicHash>
#include <QFile>
#include <QRegularExpression>
#include <QScopeGuard>
#include <fcntl.h>
#include <unistd.h>

namespace deskflow {
namespace {
bool sameFile(const struct stat &a, const struct stat &b)
{
  return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_ctim.tv_sec == b.st_ctim.tv_sec &&
         a.st_ctim.tv_nsec == b.st_ctim.tv_nsec && a.st_nlink == 1;
}
} // namespace

bool TrustStamp::current() const
{
  struct stat now{};
  if (path.startsWith("/etc/deskflow/") &&
      (lstat("/etc/deskflow", &now) || !S_ISDIR(now.st_mode) || now.st_uid != 0 || (now.st_mode & (S_IWGRP | S_IWOTH))))
    return false;
  return !path.isEmpty() && lstat(path.constData(), &now) == 0 && sameFile(now, info);
}

QByteArray PeerTrust::fileName(bool clients, uid_t uid)
{
  return QByteArray(clients ? "clients-" : "servers-") + QByteArray::number(uid) + ".json";
}

bool PeerTrust::validIdentity(bool clients, const QString &identity)
{
  static const QRegularExpression name(R"(\A[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,253}[A-Za-z0-9])?\z)");
  if (clients)
    return name.match(identity).hasMatch();
  static const QRegularExpression endpoint(R"(\A\[([0-9a-f:.]{2,45})\]:([1-9][0-9]{3,4})\z)");
  const auto match = endpoint.match(identity);
  return match.hasMatch() && lan::validHosts(match.captured(1)) && match.captured(2).toUShort() >= 1024;
}

bool PeerTrust::readSystem(bool clients, uid_t uid)
{
  *this = {};
  const int dir = open("/etc/deskflow", O_DIRECTORY | O_NOFOLLOW | O_PATH | O_CLOEXEC);
  if (dir < 0)
    return errno == ENOENT;
  const auto closeDir = qScopeGuard([dir] { close(dir); });
  struct stat parent{};
  if (fstat(dir, &parent) || parent.st_uid != 0 || (parent.st_mode & (S_IWGRP | S_IWOTH)))
    return false;

  const auto name = fileName(clients, uid);
  const int fd = openat(dir, name.constData(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0)
    return errno == ENOENT;
  const auto closeFile = qScopeGuard([fd] { close(fd); });
  struct stat st{};
  QFile file;
  constexpr int maxBytes = 128 * 1024;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != 0 || st.st_nlink != 1 ||
      (st.st_mode & (S_IWGRP | S_IRWXO)) || st.st_size > maxBytes || !file.open(fd, QIODevice::ReadOnly))
    return false;
  const auto data = file.read(maxBytes + 1);
  PeerTrust parsed;
  parsed.m_stamp = {"/etc/deskflow/" + name, st};
  if (file.error() != QFileDevice::NoError || data.size() != st.st_size || !parsed.parse(data) ||
      parsed.peers().size() > 128 || parsed.serialize() != data || !parsed.m_stamp.current())
    return false;
  for (const auto &grant : parsed.peers()) {
    if (!validIdentity(clients, QString::fromStdString(grant.identity)))
      return false;
  }
  // Include file identity so even a revoke followed by an identical grant
  // invalidates an outstanding authorization request.
  const auto version = parsed.m_revision + ':' + QByteArray::number(st.st_ino) + ':' +
                       QByteArray::number(st.st_ctim.tv_sec) + ':' + QByteArray::number(st.st_ctim.tv_nsec);
  parsed.m_revision = QCryptographicHash::hash(version, QCryptographicHash::Sha256).toHex();
  *this = std::move(parsed);
  return true;
}

} // namespace deskflow
