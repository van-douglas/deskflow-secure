/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025-2026 Synergy App Ltd
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#pragma once

#include <QObject>
#include <QTimer>
#ifdef Q_OS_LINUX
#include "common/PrivateChannel.h"
#include <QSocketNotifier>
#endif

class QLocalSocket;

namespace deskflow::gui::ipc {

class IpcClient : public QObject
{
  Q_OBJECT

  // Represents underlying socket state and whether the server responded to the hello message.
  enum class State
  {
    Unconnected,
    Connecting,
    Handshaking,
    Connected,
    Disconnecting,
  };

public:
  explicit IpcClient(QObject *parent, const QString &socketName, const QString &typeName);
#ifdef Q_OS_LINUX
  bool connectPrivate(local::Fd socket, pid_t pid);
#endif
  void connectToServer(qint64 expectedPid = 0);
  void disconnectFromServer();

  bool isConnected() const
  {
    return m_state == State::Connected;
  }

Q_SIGNALS:
  void connected();
  void connectionFailed();
  void serverShutdown();
  void versionMismatch();

private Q_SLOTS:
  void handleDisconnected();
  void handleReadyRead();

protected:
  virtual void processCommand(const QString &command, const QStringList &parts)
  {
    Q_UNUSED(command)
    Q_UNUSED(parts)
  }

  void sendMessage(const QString &message);

private:
  void attemptConnection();
  void handleHandshakeMessage(const QStringList &parts);
  void handleConnectionSuccess();
  void failConnection();

#ifdef Q_OS_LINUX
  local::Channel m_channel;
  QSocketNotifier *m_notifier = nullptr;
#endif
  QLocalSocket *m_socket;
  State m_state{State::Unconnected};
  QString m_socketName;
  qint64 m_expectedPid = 0;
  QTimer m_frameTimer;
  QTimer m_retryTimer;
  int m_retryCount{0};
  QString m_typeName;
};

} // namespace deskflow::gui::ipc
