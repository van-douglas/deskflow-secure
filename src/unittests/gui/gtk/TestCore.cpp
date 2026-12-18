// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "base/Log.h"
#include "deskflow/ipc/CoreIpcServer.h"
#include <QCoreApplication>

int main(int argc, char **argv)
{
  QCoreApplication app(argc, argv);
  Log log;
  deskflow::core::ipc::CoreIpcServer server(nullptr);
  QObject::connect(&server, &deskflow::core::ipc::IpcServer::stopProcessRequested, &app, &QCoreApplication::quit);
  server.listen();
  server.broadcastCommand("connectionState", app.arguments().value(1) == "server" ? "Listening" : "Connected");
  return app.exec();
}
