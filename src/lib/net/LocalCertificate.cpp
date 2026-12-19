/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Deskflow Developers
 * SPDX-FileCopyrightText: (C) 2015 - 2016 Synergy App Ltd
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "SecureUtils.h"

#include "net/SslLogger.h"
#include <QFile>
#include <openssl/ssl.h>

bool deskflow::loadLocalCertificate(SSL_CTX *context, const QString &filename)
{
  if (filename.isEmpty()) {
    SslLogger::logError("tls certificate is not specified");
    return false;
  }

  QFile file(filename);
  if (!file.open(QFile::ReadOnly)) {
    SslLogger::logError("could not open tls certificate");
    return false;
  }

  if (!deskflow::loadPemCertificate(context, file)) {
    SslLogger::logError("could not read tls certificate and private key with safe permissions");
    return false;
  }

  if (!SSL_CTX_check_private_key(context)) {
    SslLogger::logError("could not verify tls private key");
    return false;
  }

  return true;
}
