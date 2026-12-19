/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Deskflow Developers
 * SPDX-FileCopyrightText: (C) 2021 Barrier Contributors
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#pragma once

#include "Fingerprint.h"

#include <openssl/x509.h>

class QFile;

namespace deskflow {

/**
 * @brief formatSSLFingerprint Format an ssl Fingerprint
 * @param fingerprint input string
 * @param enableSeparators insert : seperator every byte when true
 * @return a Formated Fingerprint String
 */
QString formatSSLFingerprint(const QByteArray &fingerprint, bool enableSeparators = true);

QString formatSSLFingerprintColumns(const QByteArray &fingerprint);

Fingerprint sslCertFingerprint(const X509 *cert, QCryptographicHash::Algorithm type);

bool loadLocalCertificate(SSL_CTX *context, const QString &filename);

bool loadPemCertificate(SSL_CTX *context, QFile &file);

bool configureTls(SSL_CTX *context);
bool validIdentity(X509 *cert);

enum class KeyStorage
{
  System,
  OwnerOnlyFile
};
void generatePemSelfSignedCert(const QString &path, KeyStorage storage = KeyStorage::System);

QString generateFingerprintArt(const QByteArray &rawDigest);
} // namespace deskflow
