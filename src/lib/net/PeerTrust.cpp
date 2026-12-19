// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "PeerTrust.h"

#ifdef Q_OS_UNIX
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSaveFile>

namespace deskflow {

bool PeerTrust::load(const QString &path)
{
  *this = {};
  QFile file(path);
  if (!file.exists()) {
    return true;
  }
  if (!file.open(QIODevice::ReadOnly) || file.size() > 1024 * 1024) {
    return false;
  }
#ifdef Q_OS_UNIX
  struct stat info{};
  if (fstat(file.handle(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() || info.st_nlink != 1 ||
      (info.st_mode & (S_IWGRP | S_IWOTH))) {
    return false;
  }
#endif
#ifdef Q_OS_LINUX
  m_stamp = {QFile::encodeName(path), info};
#endif
  return parse(file.readAll());
}

bool PeerTrust::parse(const QByteArray &data)
{
  const auto doc = QJsonDocument::fromJson(data);
  if (!doc.isArray()) {
    return false;
  }
  PeerTrust parsed;
  for (const auto &entry : doc.array()) {
    const auto obj = entry.toObject();
    if (!obj["keyboard"].isBool() || !obj["clipboard"].isBool() ||
        !parsed.pair(
            obj["sha256"].toString(),
            {obj["identity"].toString().toStdString(), obj["keyboard"].toBool(), obj["clipboard"].toBool()}
        )) {
      return false;
    }
  }
  m_revision = QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex();
  m_peers.swap(parsed.m_peers);
  return true;
}

QByteArray PeerTrust::serialize() const
{
  QJsonArray entries;
  for (auto i = m_peers.cbegin(); i != m_peers.cend(); ++i) {
    entries.append(
        QJsonObject{
            {"sha256", i.key()},
            {"identity", QString::fromStdString(i->identity)},
            {"keyboard", i->keyboard},
            {"clipboard", i->clipboard}
        }
    );
  }
  return QJsonDocument(entries).toJson();
}

bool PeerTrust::save(const QString &path) const
{
  const auto data = serialize();
  if (!QDir().mkpath(QFileInfo(path).absolutePath())) {
    return false;
  }
  QSaveFile file(path);
  return data.size() <= 1024 * 1024 && file.open(QIODevice::WriteOnly) &&
#ifdef Q_OS_UNIX
         file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner) &&
#endif
         file.write(data) == data.size() && file.commit();
}

bool PeerTrust::pair(const QString &fingerprint, const PeerPermissions &permissions)
{
  static const QRegularExpression digest(QStringLiteral("\\A[A-F0-9]{64}\\z"));
  static const QRegularExpression name(QStringLiteral("\\A[A-Za-z0-9_.:%\\[\\]-]{1,512}\\z"));
  if (!digest.match(fingerprint).hasMatch() || !name.match(QString::fromStdString(permissions.identity)).hasMatch() ||
      m_peers.contains(fingerprint)) {
    return false;
  }
  for (const auto &peer : m_peers) {
    if (permissions.identity == peer.identity) {
      return false;
    }
  }
  m_peers.insert(fingerprint, permissions);
  return true;
}

bool PeerTrust::revoke(const QString &fingerprint)
{
  return m_peers.remove(fingerprint) == 1;
}

const PeerPermissions *PeerTrust::lookup(const QString &fingerprint, const QString &endpoint) const
{
  auto it = m_peers.constFind(fingerprint);
  // Servers check the paired client name in the authenticated hello.
  if (it == m_peers.cend() || (!endpoint.isEmpty() && it->identity != endpoint.toStdString())) {
    return nullptr;
  }
  return &it.value();
}

QString PeerTrust::verificationCode(const QByteArray &digest)
{
  if (digest.size() != 32) {
    return {};
  }
  const auto code = QCryptographicHash::hash("Deskflow pairing v1" + digest, QCryptographicHash::Sha256);
  return QString::fromLatin1(code.left(10).toHex().toUpper());
}

} // namespace deskflow
