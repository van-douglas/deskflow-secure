/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Deskflow Developers
 * SPDX-FileCopyrightText: (C) 2021 Barrier Contributors
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "SecureUtilsTests.h"

#include "net/PeerTrust.h"
#include "net/SecureUtils.h"
#include <openssl/err.h>

#include <memory>
#include <openssl/ssl.h>

using namespace deskflow;

void SecureUtilsTests::checkHex()
{
  const QByteArray fingerprint(
      "\x28\xFD\x0A\x98\x8A\x0E\xA1\x6C\xD7\xE8\x6C\xA7\xEE\x58\x41\x71\xCA\xB2\x8E\x49\x25\x94\x90\x25\x26\x05\x8D\xAF"
      "\x63\xED\x2E\x30",
      32
  );
  QCOMPARE(
      deskflow::formatSSLFingerprint(fingerprint, true),
      "28:FD:0A:98:8A:0E:A1:6C:D7:E8:6C:A7:EE:58:41:71:CA:B2:8E:49:25:94:90:25:26:05:8D:AF:63:ED:2E:30"
  );
}

void SecureUtilsTests::checkArt()
{
  const QByteArray fingerprint(
      "\x28\xFD\x0A\x98\x8A\x0E\xA1\x6C\xD7\xE8\x6C\xA7\xEE\x58\x41\x71\xCA\xB2\x8E\x49\x25\x94\x90\x25\x26\x05\x8D\xAF"
      "\x63\xED\x2E\x30",
      32
  );
  QCOMPARE(
      deskflow::generateFingerprintArt(fingerprint), "╔═════════════════╗\n"
                                                     "║*X+. .           ║\n"
                                                     "║*oo +            ║\n"
                                                     "║ + =             ║\n"
                                                     "║  B  . .         ║\n"
                                                     "║.+... o S        ║\n"
                                                     "║E+ ++. .         ║\n"
                                                     "║B*++..  .        ║\n"
                                                     "║+o*o o .         ║\n"
                                                     "║+o*Bo .          ║\n"
                                                     "╚═════════════════╝"
  );
}

void SecureUtilsTests::privateKeyPermissions()
{
#ifdef Q_OS_UNIX
  QTemporaryDir dir;
  QVERIFY(dir.isValid());
  const QString path = dir.filePath("deskflow.pem");
  for (int i = 0; i < 2; ++i) {
    generatePemSelfSignedCert(path, KeyStorage::OwnerOnlyFile);
    QFile file(path);
    QVERIFY(file.open(QIODevice::ReadOnly));
    const auto pem = file.readAll();
    QVERIFY(pem.contains("PRIVATE KEY"));
    QVERIFY(pem.contains("CERTIFICATE"));
    QCOMPARE(
        file.permissions() & (QFile::ReadGroup | QFile::WriteGroup | QFile::ReadOther | QFile::WriteOther),
        QFile::Permissions()
    );
    if (i == 0) {
      QVERIFY(file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ReadOther));
      std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_method()), SSL_CTX_free);
      QVERIFY(ctx);
      QVERIFY(file.seek(0));
      QVERIFY(loadPemCertificate(ctx.get(), file));
      QCOMPARE(SSL_CTX_check_private_key(ctx.get()), 1);
      QVERIFY(!(file.permissions() & QFile::ReadOther));
      QVERIFY(file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ReadOther));
    }
  }
#endif
}

void SecureUtilsTests::handshake_data()
{
  QTest::addColumn<QString>("scenario");
  for (auto scenario : {"hybrid", "no-client-cert", "classical", "tls12", "expired", "future"}) {
    QTest::newRow(scenario) << QString::fromLatin1(scenario);
  }
}

void SecureUtilsTests::handshake()
{
#ifdef Q_OS_UNIX
  QFETCH(QString, scenario);
  QTemporaryDir dir;
  QVERIFY(dir.isValid());
  using Context = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
  Context client(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
  Context server(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
  for (auto *ctx : {client.get(), server.get()}) {
    QVERIFY(configureTls(ctx));
    if (scenario == "no-client-cert" && ctx == client.get()) {
      continue;
    }
    QFile file(dir.filePath(ctx == client.get() ? "client.pem" : "server.pem"));
    generatePemSelfSignedCert(file.fileName(), KeyStorage::OwnerOnlyFile);
    QVERIFY(file.open(QFile::ReadOnly));
    QVERIFY(loadPemCertificate(ctx, file));
    QVERIFY(EVP_PKEY_is_a(SSL_CTX_get0_privatekey(ctx), "ED25519"));
  }
  if (scenario == "classical") {
    QVERIFY(SSL_CTX_set1_groups_list(client.get(), "X25519"));
  } else if (scenario == "tls12") {
    QVERIFY(SSL_CTX_set_min_proto_version(client.get(), TLS1_2_VERSION));
    QVERIFY(SSL_CTX_set_max_proto_version(client.get(), TLS1_2_VERSION));
  } else if (scenario == "expired" || scenario == "future") {
    auto *cert = SSL_CTX_get0_certificate(server.get());
    if (scenario == "expired") {
      QVERIFY(X509_gmtime_adj(X509_getm_notAfter(cert), -60));
    } else {
      QVERIFY(X509_gmtime_adj(X509_getm_notBefore(cert), 60));
    }
    QVERIFY(X509_sign(cert, SSL_CTX_get0_privatekey(server.get()), nullptr) > 0);
    QVERIFY(!validIdentity(cert));
  }

  using Connection = std::unique_ptr<SSL, decltype(&SSL_free)>;
  Connection c(SSL_new(client.get()), SSL_free);
  Connection s(SSL_new(server.get()), SSL_free);
  QVERIFY(c && s);
  BIO *left = nullptr;
  BIO *right = nullptr;
  QVERIFY(BIO_new_bio_pair(&left, 0, &right, 0));
  SSL_set_bio(c.get(), left, left);
  SSL_set_bio(s.get(), right, right);
  SSL_set_connect_state(c.get());
  SSL_set_accept_state(s.get());
  bool failed = false;
  for (int round = 0; round < 10 && !failed; ++round) {
    for (auto *connection : {c.get(), s.get()}) {
      ERR_clear_error();
      const int r = SSL_do_handshake(connection);
      const int error = SSL_get_error(connection, r);
      if (r != 1 && error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
        failed = true;
        break;
      }
    }
    if (SSL_is_init_finished(c.get()) && SSL_is_init_finished(s.get())) {
      break;
    }
  }
  if (scenario != "hybrid") {
    QVERIFY(failed);
    return;
  }
  QVERIFY(!failed);
  for (auto *connection : {c.get(), s.get()}) {
    QVERIFY(SSL_is_init_finished(connection));
    QCOMPARE(SSL_version(connection), TLS1_3_VERSION);
    QCOMPARE(QByteArray(SSL_get0_group_name(connection)), "X25519MLKEM768");
    const QByteArray cipher(SSL_get_cipher_name(connection));
    QVERIFY(cipher == "TLS_AES_256_GCM_SHA384" || cipher == "TLS_CHACHA20_POLY1305_SHA256");
    QVERIFY(SSL_get0_peer_certificate(connection));
    QCOMPARE(SSL_get_verify_result(connection), X509_V_OK);
  }
  const QByteArray payload("synthetic clipboard");
  QCOMPARE(SSL_write(c.get(), payload.constData(), payload.size()), payload.size());
  char buffer[64];
  QCOMPARE(SSL_read(s.get(), buffer, sizeof(buffer)), payload.size());
  QCOMPARE(QByteArray(buffer, payload.size()), payload);
#endif
}

void SecureUtilsTests::pairAndRevoke()
{
  QTemporaryDir dir;
  const auto path = dir.filePath("peers.json");
  const QString a(64, 'A');
  const QString b(64, 'B');
  const QString endpoint = "[host]:24800";
  PeerTrust db;
  QVERIFY(!db.pair("bad", {"host", true, false}));
  QVERIFY(db.pair(a, {endpoint.toStdString(), true, false}));
  QVERIFY(!db.pair(a, {"other", true, true}));
  QVERIFY(!db.pair(b, {endpoint.toStdString(), false, false}));
  QVERIFY(db.save(path));
  QVERIFY(db.load(path));
  const auto *permissions = db.lookup(a, endpoint);
  QVERIFY(permissions && permissions->keyboard && !permissions->clipboard);
  QVERIFY(!db.lookup(a, "[host]:24801"));
  QVERIFY(!db.lookup(a, "[other]:24800"));
  QVERIFY(!db.lookup(b, endpoint));
  QVERIFY(db.revoke(a));
  QVERIFY(db.save(path));
  QVERIFY(db.load(path));
  QVERIFY(!db.lookup(a, endpoint));
  QVERIFY(PeerTrust::verificationCode({}).isEmpty());
  QCOMPARE(PeerTrust::verificationCode(QByteArray(32, 'a')).size(), 20);
  QVERIFY(PeerTrust::verificationCode(QByteArray(32, 'a')) != PeerTrust::verificationCode(QByteArray(32, 'b')));
  QFile file(path);
  QVERIFY(file.open(QFile::WriteOnly));
  file.write("v2:sha256:" + a.toLatin1());
  file.close();
  QVERIFY(!db.load(path));
  QVERIFY(db.peers().isEmpty());
}

void SecureUtilsTests::systemIdentity()
{
  if (!qEnvironmentVariableIsSet("DESKFLOW_TEST_ISOLATED_KEYRING")) {
    QSKIP("Requires an isolated temporary OS credential store");
  }
  QTemporaryDir dir;
  QFile file(dir.filePath("identity.pem"));
  generatePemSelfSignedCert(file.fileName());
  QVERIFY(file.open(QFile::ReadOnly));
  const auto pem = file.readAll();
  QVERIFY(pem.contains("CERTIFICATE"));
  QVERIFY(!pem.contains("PRIVATE KEY"));
  QVERIFY(file.seek(0));
  std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_method()), SSL_CTX_free);
  QVERIFY(loadPemCertificate(ctx.get(), file));
}

QTEST_MAIN(SecureUtilsTests)
