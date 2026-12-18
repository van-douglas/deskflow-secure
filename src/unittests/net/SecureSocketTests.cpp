// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "SecureSocketTests.h"

#include "base/EventQueue.h"
#include "common/Settings.h"
#include "net/NetworkAddress.h"
#include "net/PeerTrust.h"
#include "net/SecureListenSocket.h"
#include "net/SecureSocket.h"
#include "net/SecureUtils.h"
#include "net/SocketMultiplexer.h"

#include <QTcpServer>
#include <openssl/ssl.h>

void SecureSocketTests::loopback_data()
{
  QTest::addColumn<bool>("trusted");
  QTest::newRow("paired") << true;
  QTest::newRow("revoked-client") << false;
}

void SecureSocketTests::loopback()
{
  QFETCH(bool, trusted);
  QTemporaryDir dir;
  QVERIFY(dir.isValid());
  qputenv("XDG_CONFIG_HOME", dir.path().toUtf8());
  Settings::setSettingsFile(dir.filePath("test.conf"));
  const auto serverPath = dir.filePath("server.pem");
  const auto clientPath = dir.filePath("client.pem");
  Settings::setValue(Settings::Security::Certificate, serverPath);
  QTcpServer probe;
  QVERIFY(probe.listen(QHostAddress::LocalHost, 0));
  const auto port = probe.serverPort();
  const auto endpoint = QStringLiteral("[127.0.0.1]:%1").arg(port);
  NetworkAddress address("127.0.0.1", port);
  address.resolve();
  for (const auto &path : {clientPath, serverPath}) {
    deskflow::generatePemSelfSignedCert(path, deskflow::KeyStorage::OwnerOnlyFile);
    QFile file(path);
    QVERIFY(file.open(QFile::ReadOnly));
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_method()), SSL_CTX_free);
    QVERIFY(deskflow::loadPemCertificate(ctx.get(), file));
    auto digest = deskflow::sslCertFingerprint(SSL_CTX_get0_certificate(ctx.get()), QCryptographicHash::Sha256);
    const auto pin = deskflow::formatSSLFingerprint(digest.data, false);
    deskflow::PeerTrust db;
    if (path == clientPath) {
      QVERIFY(db.pair(pin, {"laptop", true, false}));
      if (!trusted) {
        QVERIFY(db.revoke(pin));
      }
      QVERIFY(db.save(Settings::tlsTrustedClientsDb() + ".paired.json"));
    } else {
      QVERIFY(db.pair(pin, {endpoint.toStdString(), false, true}));
      QVERIFY(db.save(Settings::tlsTrustedServersDb() + ".paired.json"));
    }
  }

  EventQueue events;
  SocketMultiplexer multiplexer;
  const auto family = IArchNetwork::AddressFamily::INet;
  SecureListenSocket listener(&events, &multiplexer, family);
  SecureSocket client(&events, &multiplexer, family);
  client.initSsl(false);
  QVERIFY(client.loadCertificate(clientPath));
  std::unique_ptr<IDataSocket> incoming;
  bool accepted = false;
  bool rejected = false;
  bool connected = false;
  QByteArray received;
  auto quit = [&] { events.addEvent(Event(EventTypes::Quit)); };
  auto *timeout = events.newOneShotTimer(5.0, nullptr);
  events.addHandler(EventTypes::Timer, timeout, [&](const Event &) { quit(); });
  events.addHandler(EventTypes::ListenSocketConnecting, listener.getEventTarget(), [&](const Event &) {
    incoming = listener.accept();
    if (!incoming) {
      quit();
      return;
    }
    auto *target = incoming->getEventTarget();
    events.addHandler(EventTypes::ClientListenerDisconnectedOnAccept, target, [&](const Event &) {
      rejected = true;
      quit();
    });
    events.addHandler(EventTypes::ClientListenerAccepted, target, [&](const Event &) { accepted = true; });
    events.addHandler(EventTypes::StreamInputReady, target, [&](const Event &) {
      char bytes[16];
      const auto count = incoming->read(bytes, sizeof(bytes));
      received.append(bytes, count);
      if (received.size() >= 5) {
        quit();
      }
    });
  });
  events.addHandler(EventTypes::DataSocketSecureConnected, client.getEventTarget(), [&](const Event &) {
    connected = true;
    if (trusted) {
      client.write("hello", 5);
    }
  });
  probe.close();
  listener.bind(address);
  client.connect(address);
  events.loop();
  events.deleteTimer(timeout);
  QVERIFY(incoming);
  QCOMPARE(accepted, trusted);
  QCOMPARE(rejected, !trusted);
  if (trusted) {
    QVERIFY(connected);
    QCOMPARE(received, "hello");
    QCOMPARE(incoming->peerPermissions().identity, "laptop");
    QVERIFY(incoming->peerPermissions().keyboard && !incoming->peerPermissions().clipboard);
    QVERIFY(!client.peerPermissions().keyboard && client.peerPermissions().clipboard);
  } else {
    QVERIFY(incoming->peerPermissions().identity.empty());
    QVERIFY(received.isEmpty());
  }
}

QTEST_MAIN(SecureSocketTests)
