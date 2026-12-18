/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Deskflow Developers
 * SPDX-FileCopyrightText: (C) 2024 Synergy App Ltd
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "TlsUtility.h"

#include "common/Settings.h"
#include "net/SecureUtils.h"

#include <QFile>
#include <QScopeGuard>
#include <openssl/pem.h>

namespace deskflow::gui::TlsUtility {

bool isCertValid(const QString &certPath)
{
  return !certFingerprint(certPath).isEmpty();
}

QByteArray certFingerprint(const QString &certPath)
{
  QFile file(certPath);
  if (!file.open(QFile::ReadOnly) || file.size() > 64 * 1024) {
    return {};
  }
  auto bytes = file.readAll();
  const auto wipe = qScopeGuard([&] { OPENSSL_cleanse(bytes.data(), bytes.size()); });
  auto *bio = BIO_new_mem_buf(bytes.constData(), static_cast<int>(bytes.size()));
  if (!bio) {
    return {};
  }
  const auto release = qScopeGuard([&] { BIO_free(bio); });
  auto *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
  const auto certFree = qScopeGuard([&] { X509_free(cert); });
  if (!deskflow::validIdentity(cert)) {
    return {};
  }
  return deskflow::sslCertFingerprint(cert, QCryptographicHash::Sha256).data;
}

bool generateCertificate()
{
  qDebug(
      "generating tls certificate, "
      "all clients must trust the new fingerprint"
  );

  const auto certPath = Settings::value(Settings::Security::Certificate).toString();

  QFileInfo info(certPath);
  if (QDir dir(info.absolutePath()); !dir.exists() && !dir.mkpath(".")) {
    qCritical("failed to create directory for tls certificate");
    return false;
  }

  try {
    deskflow::generatePemSelfSignedCert(certPath);
  } catch (const std::exception &e) {
    qCritical() << "failed to generate self-signed pem cert:" << e.what();
    return false;
  }
  qDebug("tls certificate generated");
  return true;
}

} // namespace deskflow::gui::TlsUtility
