// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "base/Log.h"
#include "common/Settings.h"
#include "deskflow/ipc/CoreIpcServer.h"
#include "net/PeerTrust.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTimer>

int main(int argc, char **argv)
{
  QCoreApplication app(argc, argv);
  Log log;
  deskflow::core::ipc::CoreIpcServer server(nullptr);
  QObject::connect(&server, &deskflow::core::ipc::IpcServer::stopProcessRequested, &app, &QCoreApplication::quit);
  if (!server.listen())
    return 1;
  const bool sharing = app.arguments().value(1) == "server";
  if (!sharing && QFile::exists(QDir::temp().filePath("client-retry"))) {
    server.broadcastCommand("connectionState", "Connecting");
    if (QFile::exists(QDir::temp().filePath("unknown-client")))
      server.broadcastCommand("connectionRefused", "UnknownClient");
    server.broadcastCommand("retryIn", "1");
    return app.exec();
  }
  QFile peer(QDir::temp().filePath("pairing-request"));
  if (peer.open(QIODevice::ReadOnly)) {
    const auto request = peer.readAll();
    const auto digest = QString::fromLatin1(request.left(64));
    const auto endpoint = QString::fromUtf8(QByteArray::fromHex(request.mid(65)));
    const auto path = sharing ? Settings::tlsTrustedClientsDb() : Settings::tlsTrustedServersDb();
    deskflow::PeerTrust trust;
    if (!trust.load(path + ".paired.json") || !trust.lookup(digest, endpoint)) {
      server.broadcastCommand("connectionState", sharing ? "Listening" : "Connecting");
      server.broadcastCommand("peerFingerprint", QString::fromLatin1(request));
      // The Linux client retries within the authorized core after pairing.
#ifdef Q_OS_LINUX
      QTimer retry;
      if (!sharing) {
        QObject::connect(&retry, &QTimer::timeout, &app, [&] {
          if (trust.load(path + ".paired.json") && trust.lookup(digest, endpoint)) {
            retry.stop();
            server.broadcastCommand("connectionState", "Connected");
          }
        });
        retry.start(100);
      }
#endif
      return app.exec();
    }
  }
  server.broadcastCommand("connectionState", sharing ? "Listening" : "Connected");
  return app.exec();
}
