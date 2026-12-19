/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025-2026 Synergy App Ltd
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#pragma once

#include <QHash>
#include <QObject>
#include <QSet>
#ifdef Q_OS_LINUX
#include "common/PrivateChannel.h"
#include <QSocketNotifier>
#endif

class QLocalServer;
class QLocalSocket;
class QTimer;

namespace deskflow::core::ipc {

class IpcServer : public QObject
{
  Q_OBJECT

public:
  explicit IpcServer(QObject *parent, const QString &serverName, const QString &typeName);
  ~IpcServer() override;

  bool listen();
  void broadcastCommand(const QString &command, const QString &args = "");

Q_SIGNALS:
  void logLevelChanged(const QString &logLevel);
  void configFileChanged(const QString &configFile);
  void startProcessRequested();
  void stopProcessRequested();
  void clearSettingsRequested();

protected:
  /**!
   * Write a message to the client socket and append a newline character.
   *
   * \param clientSocket The client socket to write to.
   * \param message The message to write (without trailing newline).
   */
  void writeToClientSocket(QLocalSocket *&clientSocket, const QString &message) const;

private:
  void processMessage(QLocalSocket *clientSocket, const QString &message);
  virtual void processCommand(QLocalSocket *clientSocket, const QString &command, const QStringList &parts) = 0;
  void handleNewConnection();
  void handleReadyRead();
  void dropClient(QLocalSocket *client);

#ifdef Q_OS_WIN
  bool m_privileged = false;
#endif
#ifdef Q_OS_LINUX
  local::Channel m_channel;
  QSocketNotifier *m_notifier = nullptr;
#endif
  QLocalServer *m_server;
  QHash<QLocalSocket *, QTimer *> m_clients;
  QSet<QLocalSocket *> m_ready;
  QString m_serverName;
  QStringList m_pendingMessages;
  QByteArray m_typeName;
};

} // namespace deskflow::core::ipc
