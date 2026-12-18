// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#pragma once

#include "io/IStream.h"
#include <QMap>
#include <QString>

namespace deskflow {

class PeerTrust
{
public:
  bool load(const QString &path);
  bool save(const QString &path) const;
  bool pair(const QString &fingerprint, const PeerPermissions &permissions);
  bool revoke(const QString &fingerprint);
  const QMap<QString, PeerPermissions> &peers() const
  {
    return m_peers;
  }
  const PeerPermissions *lookup(const QString &fingerprint, const QString &endpoint) const;
  static QString verificationCode(const QByteArray &digest);

private:
  QMap<QString, PeerPermissions> m_peers;
};

} // namespace deskflow
