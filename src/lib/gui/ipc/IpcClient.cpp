/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025-2026 Synergy App Ltd
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "IpcClient.h"

#include "common/Constants.h"
#include "common/IpcSecurity.h"
#include "common/VersionInfo.h"

#include <QDebug>
#include <QLocalSocket>
#include <QTimer>

namespace deskflow::gui::ipc {

IpcClient::IpcClient(QObject *parent, const QString &socketName, const QString &typeName)
    : QObject(parent),
      m_socket{new QLocalSocket(this)},
      m_socketName(ipcSecurity::endpoint(socketName)),
      m_typeName(typeName)
{
  m_socket->setReadBufferSize(ipcSecurity::kMaxFrameBytes);
  m_frameTimer.setSingleShot(true);
  m_frameTimer.setInterval(ipcSecurity::kFrameTimeoutMs);
  m_retryTimer.setSingleShot(true);
  connect(&m_frameTimer, &QTimer::timeout, this, &IpcClient::failConnection);
  connect(&m_retryTimer, &QTimer::timeout, this, &IpcClient::attemptConnection);
  connect(m_socket, &QLocalSocket::connected, this, &IpcClient::handleConnectionSuccess);
  connect(m_socket, &QLocalSocket::disconnected, this, &IpcClient::handleDisconnected);
  connect(m_socket, &QLocalSocket::errorOccurred, this, &IpcClient::handleDisconnected);
  connect(m_socket, &QLocalSocket::readyRead, this, &IpcClient::handleReadyRead);
}

#ifdef Q_OS_LINUX
bool IpcClient::connectPrivate(local::Fd socket, pid_t pid)
{
  if (m_notifier || !m_channel.attach(std::move(socket), pid))
    return false;
  m_notifier = new QSocketNotifier(m_channel.fd(), QSocketNotifier::Read, this);
  connect(m_notifier, &QSocketNotifier::activated, this, [this] {
    local::Packet frame;
    if (!m_channel.receive(frame, 0) || frame.type != 1 || !ipcSecurity::validFrame(frame.data))
      return failConnection();
    const auto parts = QString::fromUtf8(frame.data).split('=');
    if (m_state == State::Handshaking) {
      m_frameTimer.stop();
      handleHandshakeMessage(parts);
      return;
    }
    if (!isConnected())
      return failConnection();
    if (frame.data == "bye") {
      disconnectFromServer();
      Q_EMIT serverShutdown();
      return;
    }
    static const QStringList allowed{"connectionState", "connectionRefused",     "connectedClients",
                                     "secureSocket",    "unrecognisedClient",    "retryIn",
                                     "peerFingerprint", "missingKeyboardLayouts"};
    if (!allowed.contains(parts.first()))
      return failConnection();
    processCommand(parts.first(), parts);
  });
  m_state = State::Handshaking;
  m_frameTimer.start(135000);
  return m_channel.send(1, QStringLiteral("hello=%1+%2").arg(kVersion, kVersionGitSha).toUtf8());
}
#endif

void IpcClient::connectToServer(qint64 expectedPid)
{
  if (m_state == State::Connecting || m_state == State::Handshaking) {
    return;
  }
  m_expectedPid = expectedPid;
  m_retryCount = 0;
  attemptConnection();
}

void IpcClient::attemptConnection()
{
  disconnectFromServer();
  m_state = State::Connecting;
  ++m_retryCount;
  m_frameTimer.start();
  m_socket->connectToServer(m_socketName);
}

void IpcClient::disconnectFromServer()
{
  m_frameTimer.stop();
  m_retryTimer.stop();
#ifdef Q_OS_LINUX
  if (m_notifier) {
    m_notifier->setEnabled(false);
    m_channel.stop();
  }
#endif
  m_state = State::Disconnecting;
  m_socket->abort();
  m_state = State::Unconnected;
}

void IpcClient::failConnection()
{
  disconnectFromServer();
  qWarning() << m_typeName << "IPC connection failed";
  Q_EMIT connectionFailed();
}

void IpcClient::handleDisconnected()
{
  if (m_state == State::Connecting && m_retryCount < 10) {
    m_frameTimer.stop();
    m_retryTimer.start(500);
  } else if (m_state != State::Unconnected && m_state != State::Disconnecting) {
    failConnection();
  }
}

void IpcClient::handleConnectionSuccess()
{
  if (m_state != State::Connecting ||
      !ipcSecurity::authorizedServer(m_socket->socketDescriptor(), m_socketName == kDaemonIpcName, m_expectedPid)) {
    failConnection();
    return;
  }
  m_state = State::Handshaking;
  const auto hello = QStringLiteral("hello=%1+%2\n").arg(kVersion, kVersionGitSha).toUtf8();
  if (m_socket->write(hello) != hello.size()) {
    failConnection();
  }
}

void IpcClient::handleReadyRead()
{
  while (m_socket->canReadLine()) {
    auto frame = m_socket->readLine(ipcSecurity::kMaxFrameBytes + 1);
    if (!frame.endsWith('\n')) {
      failConnection();
      return;
    }
    frame.chop(1);
    if (!ipcSecurity::validFrame(frame)) {
      failConnection();
      return;
    }
    m_frameTimer.stop();
    const auto parts = QString::fromUtf8(frame).split('=');
    if (m_state == State::Handshaking) {
      handleHandshakeMessage(parts);
    } else if (m_state == State::Connected) {
      if (parts.first() == "bye") {
        disconnectFromServer();
        Q_EMIT serverShutdown();
        return;
      }
      processCommand(parts.first(), parts);
    }
    if (!isConnected()) {
      return;
    }
  }
  if (m_socket->bytesAvailable() >= ipcSecurity::kMaxFrameBytes) {
    failConnection();
  } else if (m_socket->bytesAvailable() && !m_frameTimer.isActive()) {
    m_frameTimer.start();
  }
}

void IpcClient::handleHandshakeMessage(const QStringList &parts)
{
  const auto version = QStringLiteral("%1+%2").arg(kVersion, kVersionGitSha);
  if (parts.first() == "versionMismatch" || (parts.first() == "hello" && parts.value(1) != version)) {
    disconnectFromServer();
    Q_EMIT versionMismatch();
    Q_EMIT connectionFailed();
    return;
  }
  if (parts.size() != 2 || parts.first() != "hello") {
    failConnection();
    return;
  }
  m_state = State::Connected;
  Q_EMIT connected();
}

void IpcClient::sendMessage(const QString &message)
{
  if (!isConnected()) {
    return;
  }
  const auto frame = message.toUtf8();
#ifdef Q_OS_LINUX
  if (m_notifier) {
    if (frame != "stop" || !m_channel.send(1, frame))
      failConnection();
    return;
  }
#endif
  if (!ipcSecurity::validFrame(frame) || m_socket->bytesToWrite() + frame.size() + 1 > ipcSecurity::kMaxQueuedBytes ||
      m_socket->write(frame + '\n') != frame.size() + 1) {
    failConnection();
  }
}

} // namespace deskflow::gui::ipc
