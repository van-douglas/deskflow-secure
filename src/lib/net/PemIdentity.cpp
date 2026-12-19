/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Deskflow Developers
 * SPDX-FileCopyrightText: (C) 2021 Barrier Contributors
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "IdentityStore.h"
#include "SecureUtils.h"
#include <openssl/rand.h>

#include "base/FinalAction.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <QFile>
#include <QSaveFile>
#include <QScopeGuard>
#ifdef Q_OS_UNIX
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <algorithm>
#include <ctime>
#include <stdexcept>

namespace deskflow {

static bool restrictPrivateKey(QFile &file)
{
#ifdef Q_OS_UNIX
  struct stat info{};
  if (fstat(file.handle(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() || info.st_nlink != 1) {
    return false;
  }
  if (info.st_mode & (S_IRWXG | S_IRWXO)) {
    return fchmod(file.handle(), S_IRUSR | S_IWUSR) == 0;
  }
#else
  Q_UNUSED(file)
#endif
  return true;
}

bool loadPemCertificate(SSL_CTX *context, QFile &file)
{
  constexpr int maxPemSize = 64 * 1024;
  if (!context || !restrictPrivateKey(file)) {
    return false;
  }
  auto data = file.read(maxPemSize + 1);
  const auto wipe = qScopeGuard([&] { OPENSSL_cleanse(data.data(), data.size()); });
  if (data.isEmpty() || data.size() > maxPemSize || !file.atEnd()) {
    return false;
  }
  auto *pem = BIO_new_mem_buf(data.constData(), static_cast<int>(data.size()));
  if (!pem) {
    return false;
  }
  const auto release = qScopeGuard([pem] { BIO_free(pem); });
  auto *cert = PEM_read_bio_X509(pem, nullptr, nullptr, nullptr);
  const auto certFree = qScopeGuard([cert] { X509_free(cert); });
  if (!validIdentity(cert) || SSL_CTX_use_certificate(context, cert) != 1) {
    return false;
  }

  QByteArray secret;
  const auto wipeSecret = qScopeGuard([&] { OPENSSL_cleanse(secret.data(), secret.size()); });
  if (data.contains("PRIVATE KEY-----")) {
#ifdef Q_OS_UNIX
    secret = std::move(data);
#else
    return false;
#endif
  } else {
#ifdef Q_OS_LINUX
    return false;
#else
    secret = identityStore::read(sslCertFingerprint(cert, QCryptographicHash::Sha256).data.toHex());
#endif
  }
  if (secret.isEmpty()) {
    return false;
  }
  auto *keyBio = BIO_new_mem_buf(secret.constData(), static_cast<int>(secret.size()));
  if (!keyBio) {
    return false;
  }
  const auto keyBioFree = qScopeGuard([&] { BIO_free(keyBio); });
  auto *key = PEM_read_bio_PrivateKey(keyBio, nullptr, [](char *, int, int, void *) { return 0; }, nullptr);
  const auto keyFree = qScopeGuard([key] { EVP_PKEY_free(key); });
  return key && SSL_CTX_use_PrivateKey(context, key) == 1 && SSL_CTX_check_private_key(context) == 1;
}

void generatePemSelfSignedCert(const QString &path, KeyStorage storage)
{
  auto *privateKey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
  auto privateKeyFree = finally([privateKey]() { EVP_PKEY_free(privateKey); });
  auto *cert = X509_new();
  auto certFree = finally([cert]() { X509_free(cert); });
  uint64_t serial = 0;
  if (!privateKey || !cert || RAND_bytes(reinterpret_cast<unsigned char *>(&serial), sizeof(serial)) != 1 ||
      !ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert), serial | 1) ||
      !X509_gmtime_adj(X509_get_notBefore(cert), -300) || !X509_gmtime_adj(X509_get_notAfter(cert), 365 * 24 * 3600) ||
      !X509_set_pubkey(cert, privateKey)) {
    throw std::runtime_error("could not initialize Ed25519 identity");
  }
  auto *name = X509_NAME_new();
  const auto nameFree = qScopeGuard([&] { X509_NAME_free(name); });
  if (!name ||
      !X509_NAME_add_entry_by_txt(
          name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("Deskflow"), -1, -1, 0
      ) ||
      !X509_set_subject_name(cert, name) || !X509_set_issuer_name(cert, name) ||
      X509_sign(cert, privateKey, nullptr) <= 0 || !validIdentity(cert)) {
    throw std::runtime_error("could not sign Ed25519 identity");
  }

  QSaveFile file(path);
  if (!file.open(QIODevice::WriteOnly)) {
    throw std::runtime_error("could not open certificate output path");
  }
#ifdef Q_OS_UNIX
  if (!file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)) {
    throw std::runtime_error("could not restrict certificate permissions");
  }
#else
  if (storage != KeyStorage::System) {
    throw std::runtime_error("system credential storage required");
  }
#endif
  auto *pem = BIO_new(BIO_s_mem());
  if (!pem) {
    throw std::runtime_error("could not allocate PEM buffer");
  }
  const auto pemFree = qScopeGuard([pem]() {
    char *data = nullptr;
    const auto size = BIO_get_mem_data(pem, &data);
    if (size > 0) {
      OPENSSL_cleanse(data, size);
    }
    BIO_free(pem);
  });
  if (PEM_write_bio_PrivateKey(pem, privateKey, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
    throw std::runtime_error("could not encode private key");
  }
  if (storage == KeyStorage::System) {
#ifdef Q_OS_LINUX
    throw std::runtime_error("Linux identities require the identity service");
#else
    char *key = nullptr;
    const auto size = BIO_get_mem_data(pem, &key);
    const auto account = sslCertFingerprint(cert, QCryptographicHash::Sha256).data.toHex();
    QByteArray secret(key, size);
    const auto wipeSecret = qScopeGuard([&] { OPENSSL_cleanse(secret.data(), secret.size()); });
    if (size <= 0 || !identityStore::save(account, secret)) {
      throw std::runtime_error("could not save private key in system credential store");
    }
    OPENSSL_cleanse(key, size);
    if (BIO_reset(pem) != 1) {
      throw std::runtime_error("could not clear private key buffer");
    }
#endif
  }
  if (PEM_write_bio_X509(pem, cert) != 1) {
    throw std::runtime_error("could not encode certificate");
  }
  char *data = nullptr;
  const auto size = BIO_get_mem_data(pem, &data);
  if (size <= 0 || file.write(data, size) != size || !file.commit()) {
    throw std::runtime_error("could not save certificate");
  }
}

} // namespace deskflow
