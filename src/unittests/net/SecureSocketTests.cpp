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

#ifdef Q_OS_LINUX
#include "common/LinuxNetwork.h"
#include <QProcess>
#include <linux/magic.h>
#include <sys/vfs.h>
#endif
#include <QTcpServer>
#include <openssl/ssl.h>

void SecureSocketTests::loopback_data()
{
  QTest::addColumn<bool>("trustClient");
  QTest::addColumn<bool>("trustServer");
  QTest::addColumn<bool>("wrongEndpoint");
  QTest::newRow("paired") << true << true << false;
  QTest::newRow("revoked-client") << false << true << false;
  QTest::newRow("revoked-server") << true << false << false;
  QTest::newRow("wrong-server-endpoint") << true << true << true;
  QTest::newRow("unpaired") << false << false << false;
}

void SecureSocketTests::loopback()
{
  QFETCH(bool, trustClient);
  QFETCH(bool, trustServer);
  QFETCH(bool, wrongEndpoint);
  const bool serverMatches = trustServer && !wrongEndpoint;
  QTemporaryDir dir;
  QVERIFY(dir.isValid());
  qputenv("XDG_CONFIG_HOME", dir.path().toUtf8());
  Settings::setSettingsFile(dir.filePath("test.conf"));
  const auto serverPath = dir.filePath("server.pem");
  const auto clientPath = dir.filePath("client.pem");
  Settings::setValue(Settings::Security::Certificate, serverPath);
  QTcpServer probe;
  auto ip = QStringLiteral("127.0.0.1");
  quint16 port;
#ifdef Q_OS_LINUX
  if (deskflow::lan::active()) {
    ip = deskflow::lan::policy()->address;
    port = deskflow::lan::policy()->port;
  } else
#endif
  {
    QVERIFY(probe.listen(QHostAddress::LocalHost, 0));
    port = probe.serverPort();
  }
  const auto endpoint = QStringLiteral("[%1]:%2").arg(ip).arg(port);
  NetworkAddress address(ip.toStdString(), port);
  address.resolve();
  auto clientDb = Settings::tlsTrustedClientsDb() + ".paired.json";
  auto serverDb = Settings::tlsTrustedServersDb() + ".paired.json";
#ifdef Q_OS_LINUX
  if (deskflow::lan::active()) {
    struct statfs fs{};
    QVERIFY(statfs("/etc/deskflow", &fs) == 0 && fs.f_type == TMPFS_MAGIC);
    clientDb = "/etc/deskflow/clients-0.json";
    serverDb = "/etc/deskflow/servers-0.json";
  }
#endif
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
      if (!trustClient) {
        QVERIFY(db.revoke(pin));
      }
      QVERIFY(db.save(clientDb));
    } else {
      const auto pinned = wrongEndpoint ? QStringLiteral("[192.168.5.8]:24800") : endpoint;
      QVERIFY(db.pair(pin, {pinned.toStdString(), false, true}));
      if (!trustServer)
        QVERIFY(db.revoke(pin));
      QVERIFY(db.save(serverDb));
    }
#ifdef Q_OS_LINUX
    // An attacker can replace the old user-owned records. They must never
    // override a revocation, alter a grant or redirect a pinned endpoint.
    if (deskflow::lan::active()) {
      deskflow::PeerTrust forged;
      const bool clients = path == clientPath;
      QVERIFY(forged.pair(pin, {clients ? std::string("laptop") : endpoint.toStdString(), true, true}));
      QVERIFY(
          forged.save((clients ? Settings::tlsTrustedClientsDb() : Settings::tlsTrustedServersDb()) + ".paired.json")
      );
    }
#endif
  }

  EventQueue events;
  SocketMultiplexer multiplexer;
  const auto family = ARCH->getAddrFamily(address.getAddress());
  SecureListenSocket listener(&events, &multiplexer, family);
  SecureSocket client(&events, &multiplexer, family);
  client.initSsl(false);
  QVERIFY(client.loadCertificate(clientPath));
  std::unique_ptr<IDataSocket> incoming;
  bool accepted = false;
  bool rejected = false;
  bool connected = false;
  bool clientRejected = false;
  bool earlyWriteRejected = false;
  QByteArray received;
  QByteArray response;
  auto quit = [&] { events.addEvent(Event(EventTypes::Quit)); };
#ifdef Q_OS_LINUX
  bool revoked = false;
  bool disconnected = false;
#endif
  auto finished = [&] {
#ifdef Q_OS_LINUX
    if (trustClient && serverMatches && received.size() >= 5 && response.size() >= 5) {
      if (!revoked) {
        revoked = true;
        QVERIFY(deskflow::PeerTrust{}.save(clientDb));
      }
      return;
    }
#endif
    if ((accepted || rejected) && (connected || clientRejected) &&
        (rejected || clientRejected || (received.size() >= 5 && response.size() >= 5)))
      quit();
  };
  auto *timeout = events.newOneShotTimer(5.0, nullptr);
  events.addHandler(EventTypes::Timer, timeout, [&](const Event &) { quit(); });
  events.addHandler(EventTypes::ListenSocketConnecting, listener.getEventTarget(), [&](const Event &) {
    incoming = listener.accept();
    if (!incoming) {
      quit();
      return;
    }
    auto *target = incoming->getEventTarget();
#ifdef Q_OS_LINUX
    events.addHandler(EventTypes::SocketDisconnected, target, [&](const Event &) {
      if (revoked) {
        disconnected = true;
        quit();
      }
    });
#endif
    events.addHandler(EventTypes::ClientListenerDisconnectedOnAccept, target, [&](const Event &) {
      rejected = true;
      finished();
    });
    events.addHandler(EventTypes::ClientListenerAccepted, target, [&](const Event &) {
      accepted = true;
      incoming->write("world", 5);
      finished();
    });
    events.addHandler(EventTypes::StreamInputReady, target, [&](const Event &) {
      char bytes[16];
      const auto count = incoming->read(bytes, sizeof(bytes));
      received.append(bytes, count);
      finished();
    });
  });
  events.addHandler(EventTypes::StreamOutputError, client.getEventTarget(), [&](const Event &) {
    earlyWriteRejected = true;
  });
  events.addHandler(EventTypes::SocketDisconnected, client.getEventTarget(), [&](const Event &) {
#ifdef Q_OS_LINUX
    if (revoked)
      return;
#endif
    clientRejected = true;
    finished();
  });
  events.addHandler(EventTypes::StreamInputReady, client.getEventTarget(), [&](const Event &) {
    char bytes[16];
    response.append(bytes, client.read(bytes, sizeof(bytes)));
    finished();
  });
  events.addHandler(EventTypes::DataSocketSecureConnected, client.getEventTarget(), [&](const Event &) {
    connected = true;
    client.write("hello", 5);
    finished();
  });
  probe.close();
  listener.bind(address);
  client.connect(address);
  // Even a successful later handshake must not release a pre-verification write.
  client.write("early", 5);
  events.loop();
  events.deleteTimer(timeout);
  QVERIFY(incoming);
  QVERIFY(earlyWriteRejected);
  QCOMPARE(accepted, trustClient);
  QCOMPARE(rejected, !trustClient);
  QCOMPARE(connected, serverMatches);
  QCOMPARE(clientRejected, !serverMatches);
  if (trustClient && serverMatches) {
#ifdef Q_OS_LINUX
    QVERIFY(revoked && disconnected);
    QVERIFY(incoming->isFatal());
#endif
    QCOMPARE(received, "hello");
    QCOMPARE(response, "world");
    QCOMPARE(incoming->peerPermissions().identity, "laptop");
    QVERIFY(incoming->peerPermissions().keyboard && !incoming->peerPermissions().clipboard);
    QVERIFY(!client.peerPermissions().keyboard && client.peerPermissions().clipboard);
  } else {
    if (!trustClient)
      QVERIFY(incoming->peerPermissions().identity.empty());
    if (!serverMatches)
      QVERIFY(client.peerPermissions().identity.empty());
    QVERIFY(received.isEmpty());
    QVERIFY(response.isEmpty());
  }
}

#ifdef Q_OS_LINUX
// The optional namespace test uses the production policy loader, broker and
// GUI-to-core exec path. Only run this variant with a loopback-only policy.
int main(int argc, char **argv)
{
  using namespace deskflow::lan;
  if (argc == 2 && !strcmp(argv[1], "--expect-blocked"))
    return initialize(true) && !policy() && !checkAccess(true, {}).isEmpty() ? 0 : 1;
  const bool supervisor = argc == 2 && !strcmp(argv[1], "--confined");
  const bool child = argc == 2 && !strcmp(argv[1], "--confined-core");
  if (supervisor || child) {
    if (!initialize(child) || !policy() || policy()->device != "lo" || !checkAccess(true, {}).isEmpty() ||
        !checkAccess(false, policy()->address).isEmpty() || checkAccess(false, "server.local").isEmpty() ||
        checkAccess(false, "10.0.0.2").isEmpty())
      return 1;
    const auto wrong = deskflow::lan::endpoint(policy()->address, 443);
    if (listenSocket(reinterpret_cast<const sockaddr *>(&wrong)) >= 0 ||
        connectSocket(reinterpret_cast<const sockaddr *>(&wrong)) >= 0)
      return 2;
    argv[--argc] = nullptr;
  }
  QCoreApplication app(argc, argv);
  if (supervisor) {
    QProcess process;
    process.setProcessChannelMode(QProcess::ForwardedChannels);
    configureCore(process);
    process.start(app.applicationFilePath(), {"--confined-core"});
    if (!process.waitForFinished(30000) || process.exitStatus() != QProcess::NormalExit)
      return 3;
    return process.exitCode();
  }
  SecureSocketTests tests;
  return QTest::qExec(&tests, argc, argv);
}
#else
QTEST_MAIN(SecureSocketTests)
#endif
