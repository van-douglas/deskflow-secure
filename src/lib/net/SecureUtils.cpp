/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Deskflow Developers
 * SPDX-FileCopyrightText: (C) 2021 Barrier Contributors
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "SecureUtils.h"
#include "IdentityStore.h"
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

namespace {

const EVP_MD *digestForType(QCryptographicHash::Algorithm type)
{
  switch (type) {
  case QCryptographicHash::Sha1:
    return EVP_sha1();
  case QCryptographicHash::Sha256:
    return EVP_sha256();
  default:
    break;
  }
  throw std::runtime_error("Unknown fingerprint type " + std::to_string(static_cast<int>(type)));
}

} // namespace

QString formatSSLFingerprint(const QByteArray &fingerprint, bool enableSeparators)
{
  if (enableSeparators)
    return fingerprint.toHex(':').toUpper();
  else
    return fingerprint.toHex().toUpper();
}

Fingerprint sslCertFingerprint(const X509 *cert, QCryptographicHash::Algorithm type)
{
  if (!cert) {
    throw std::runtime_error("certificate is null");
  }

  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int digestLength = 0;

  if (int result = X509_digest(cert, digestForType(type), digest, &digestLength); result <= 0) {
    throw std::runtime_error("failed to calculate fingerprint, digest result: " + std::to_string(result));
  }

  QByteArray digestArray(reinterpret_cast<const char *>(digest), digestLength);
  return {type, digestArray};
}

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

bool validIdentity(X509 *cert)
{
  const auto now = std::time(nullptr);
  if (!cert || !X509_get0_notBefore(cert) || !X509_get0_notAfter(cert) ||
      ASN1_TIME_cmp_time_t(X509_get0_notBefore(cert), now) != -1 ||
      ASN1_TIME_cmp_time_t(X509_get0_notAfter(cert), now) != 1) {
    return false;
  }
  auto *key = X509_get0_pubkey(cert);
  return key && EVP_PKEY_is_a(key, "ED25519") && X509_self_signed(cert, 1) == 1;
}

bool configureTls(SSL_CTX *context)
{
  if (!context || !SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION) ||
      !SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION) || !SSL_CTX_set1_groups_list(context, "X25519MLKEM768") ||
      !SSL_CTX_set1_sigalgs_list(context, "ed25519") ||
      !SSL_CTX_set_ciphersuites(context, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256") ||
      !SSL_CTX_set_num_tickets(context, 0) || !SSL_CTX_set_max_early_data(context, 0)) {
    return false;
  }
  SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_OFF);
  SSL_CTX_set_verify(context, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
  // Deskflow uses self-signed identities. Verify the signature and validity
  // here, then require the exact peer pin before releasing application data.
  SSL_CTX_set_cert_verify_callback(
      context,
      [](X509_STORE_CTX *store, void *) -> int {
        if (validIdentity(X509_STORE_CTX_get0_cert(store))) {
          return 1;
        }
        X509_STORE_CTX_set_error(store, X509_V_ERR_CERT_REJECTED);
        return 0;
      },
      nullptr
  );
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
    secret = identityStore::read(sslCertFingerprint(cert, QCryptographicHash::Sha256).data.toHex());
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

QString formatSSLFingerprintColumns(const QByteArray &fingerprint)
{
  auto kMaxColumns = 24;

  QString hex = fingerprint.toHex(':').toUpper();
  if (hex.isEmpty()) {
    return hex;
  }

  QString formattedString;
  while (!hex.isEmpty()) {
    const auto take = std::min<size_t>(kMaxColumns, hex.size());
    formattedString.append(hex.first(take));
    hex.remove(0, take);
    if (formattedString.endsWith(QLatin1Char(':')))
      formattedString.removeLast();
    formattedString.append(QLatin1Char('\n'));
  }
  formattedString.removeLast();
  return formattedString;
}

/*
    Draw an ASCII-Art representing the fingerprint so human brain can
    profit from its built-in pattern recognition ability.
    This technique is called "random art" and can be found in some
    scientific publications like this original paper:
    "Hash Visualization: a New Technique to improve Real-World Security",
    Perrig A. and Song D., 1999, International Workshop on Cryptographic
    Techniques and E-Commerce (CrypTEC '99)
    sparrow.ece.cmu.edu/~adrian/projects/validation/validation.pdf
    The subject came up in a talk by Dan Kaminsky, too.
    If you see the picture is different, the key is different.
    If the picture looks the same, you still know nothing.
    The algorithm used here is a worm crawling over a discrete plane,
    leaving a trace (augmenting the field) everywhere it goes.
    Movement is taken from rawDigest 2bit-wise.  Bumping into walls
    makes the respective movement vector be ignored for this turn.
    Graphs are not unambiguous, because circles in graphs can be
walked in either direction.
 */

/*
    Field sizes for the random art.  Have to be odd, so the starting point
    can be in the exact middle of the picture, and `baseSize` should be >=8 .
    Else pictures would be too dense, and drawing the frame would
    fail, too, because the key type would not fit in anymore.
*/

QString generateFingerprintArt(const QByteArray &rawDigest)
{
  const auto baseSize = 8;
  const auto rows = (baseSize + 1);
  const auto columns = (baseSize * 2 + 1);
  const auto characterPool = QStringLiteral(" .o+=*BOX@%&#/^SE");
  const std::size_t len = characterPool.length() - 1;

  std::uint8_t field[columns][rows];
  memset(field, 0, columns * rows * sizeof(char));
  int x = columns / 2;
  int y = rows / 2;

  /* process raw key */
  for (int byte : rawDigest) {
    /* each byte conveys four 2-bit move commands */
    for (uint32_t b = 0; b < 4; b++) {
      /* evaluate 2 bit, rest is shifted later */
      x += (byte & 0x1) ? 1 : -1;
      y += (byte & 0x2) ? 1 : -1;

      /* assure we are still in bounds */
      x = std::clamp(x, 0, columns - 1);
      y = std::clamp(y, 0, rows - 1);

      /* augment the field */
      if (field[x][y] < len - 2)
        field[x][y]++;
      byte = byte >> 2;
    }
  }

  /* mark starting point and end point*/
  field[columns / 2][rows / 2] = len - 1;
  field[x][y] = len;

  QString result;
  result.reserve((columns + 3) * (rows + 2));
  result.append(QStringLiteral("╔═════════════════╗\n"));

  /* output content */
  for (y = 0; y < rows; y++) {
    result.append(QStringLiteral("║"));
    for (x = 0; x < columns; x++)
      result.append(characterPool.at(std::min<int>(field[x][y], len)));
    result.append(QStringLiteral("║\n"));
  }

  result.append(QStringLiteral("╚═════════════════╝"));
  return result;
}

} // namespace deskflow
