// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#pragma once

#include "io/IStream.h"
#include <QMap>
#include <QString>
#ifdef Q_OS_LINUX
#include <sys/stat.h>
#endif

namespace deskflow {

#ifdef Q_OS_LINUX
// Captured from the open file used to authenticate a TLS connection.
struct TrustStamp
{
  QByteArray path;
  struct stat info{};
  bool current() const;
};
#endif

class PeerTrust
{
public:
  bool load(const QString &path);
  bool save(const QString &path) const;
  QByteArray serialize() const;
  QByteArray revision() const
  {
    return m_revision;
  }
#ifdef Q_OS_LINUX
  static QByteArray fileName(bool clients, uid_t uid);
  bool readSystem(bool clients, uid_t uid);
  static bool validIdentity(bool clients, const QString &identity);
  const TrustStamp &stamp() const
  {
    return m_stamp;
  }
#endif
  bool pair(const QString &fingerprint, const PeerPermissions &permissions);
  bool revoke(const QString &fingerprint);
  const QMap<QString, PeerPermissions> &peers() const
  {
    return m_peers;
  }
  const PeerPermissions *lookup(const QString &fingerprint, const QString &endpoint) const;
  static QString verificationCode(const QByteArray &digest);

private:
  bool parse(const QByteArray &data);
  QByteArray m_revision;
#ifdef Q_OS_LINUX
  TrustStamp m_stamp;
#endif
  QMap<QString, PeerPermissions> m_peers;
};

// The Linux implementation always reads the system store, regardless of Settings.
bool loadPairings(bool clients, PeerTrust &db);

} // namespace deskflow
