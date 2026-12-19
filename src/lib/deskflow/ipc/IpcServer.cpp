/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025-2026 Synergy App Ltd
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "IpcServer.h"

#include "base/Log.h"
#include "common/Constants.h"
#include "common/IpcSecurity.h"
#include "common/VersionInfo.h"

#include <QLocalServer>
#include <QLocalSocket>
#include <QTimer>

namespace deskflow::core::ipc {

IpcServer::IpcServer(QObject *parent, const QString &serverName, const QString &typeName)
    : QObject(parent),
      m_server{new QLocalServer(this)}, // NOSONAR - Qt memory
      m_serverName(ipcSecurity::endpoint(serverName)),
      m_typeName(typeName.toUtf8())
{
  // do nothing
}

IpcServer::~IpcServer()
{
  m_server->close();
  for (auto *client : m_clients.keys()) {
    dropClient(client);
  }
}

bool IpcServer::listen()
{
#ifdef Q_OS_LINUX
  if (m_serverName == ipcSecurity::endpoint(kCoreIpcName)) {
    // A standalone core has no GUI and never opens a named control socket.
    if (!qEnvironmentVariableIsSet(local::controlVariable))
      return true;
    bool ok;
    const int fd = qEnvironmentVariableIntValue(local::controlVariable, &ok);
    qunsetenv(local::controlVariable);
    local::Packet hello;
    if (!ok || fd < 3 || !m_channel.attach(local::Fd(fd), getppid()) || !m_channel.receive(hello, 5000) ||
        hello.type != 1 || hello.data != QStringLiteral("hello=%1+%2").arg(kVersion, kVersionGitSha).toUtf8() ||
        !m_channel.send(1, hello.data))
      return false;
    m_notifier = new QSocketNotifier(fd, QSocketNotifier::Read, this);
    connect(m_notifier, &QSocketNotifier::activated, this, [this] {
      m_notifier->setEnabled(false);
      local::Packet command;
      if (m_channel.receive(command, 0) && command.type == 1 && command.data == "stop")
        m_channel.send(1, "bye");
      else
        m_channel.stop();
      Q_EMIT stopProcessRequested();
    });
    return true;
  }
#endif
  auto options = QLocalServer::UserAccessOption;
#ifdef Q_OS_WIN
  m_privileged = m_serverName == kDaemonIpcName || ipcSecurity::privilegedProcess();
  if (m_privileged) {
    // Use the Windows token's default DACL. Only elevated clients may complete hello.
    options = QLocalServer::NoOptions;
  }
#endif
  m_server->setSocketOptions(options);
  m_server->setMaxPendingConnections(ipcSecurity::kMaxClients);
  connect(m_server, &QLocalServer::newConnection, this, &IpcServer::handleNewConnection);
  if (!m_server->listen(m_serverName)) {
    LOG_ERR("%s ipc server failed to listen: %s", m_typeName.constData(), qPrintable(m_server->errorString()));
    return false;
  }
  return true;
}

void IpcServer::handleNewConnection()
{
  while (auto *client = m_server->nextPendingConnection()) {
    if (m_clients.size() >= ipcSecurity::kMaxClients ||
        !ipcSecurity::authorizedClient(client->socketDescriptor(), m_serverName == kDaemonIpcName)) {
      dropClient(client);
      continue;
    }
    client->setReadBufferSize(ipcSecurity::kMaxFrameBytes);
    auto *timer = new QTimer(client);
    timer->setSingleShot(true);
    timer->setInterval(ipcSecurity::kFrameTimeoutMs);
    m_clients.insert(client, timer);
    connect(timer, &QTimer::timeout, this, [this, client] { dropClient(client); });
    connect(client, &QLocalSocket::readyRead, this, &IpcServer::handleReadyRead);
    connect(client, &QLocalSocket::disconnected, this, [this, client] { dropClient(client); });
    connect(client, &QLocalSocket::errorOccurred, this, [this, client] { dropClient(client); });
    timer->start();
  }
}

void IpcServer::dropClient(QLocalSocket *client)
{
  if (auto *timer = m_clients.take(client)) {
    timer->stop();
  }
  m_ready.remove(client);
  client->disconnect(this);
  client->abort();
  client->deleteLater();
}

void IpcServer::handleReadyRead()
{
  auto *client = qobject_cast<QLocalSocket *>(sender());
  auto *timer = m_clients.value(client);
  if (!timer) {
    return;
  }
  while (client->canReadLine()) {
    auto frame = client->readLine(ipcSecurity::kMaxFrameBytes + 1);
    if (!frame.endsWith('\n')) {
      dropClient(client);
      return;
    }
    frame.chop(1);
#ifdef Q_OS_WIN
    if (m_privileged && !ipcSecurity::privilegedClient(client->socketDescriptor())) {
      dropClient(client);
      return;
    }
#endif
    if (!ipcSecurity::validFrame(frame) ||
        !ipcSecurity::authorizedClient(client->socketDescriptor(), m_serverName == kDaemonIpcName)) {
      dropClient(client);
      return;
    }
    timer->stop();
    processMessage(client, QString::fromUtf8(frame));
    if (!m_clients.contains(client)) {
      return;
    }
  }
  if (client->bytesAvailable() >= ipcSecurity::kMaxFrameBytes) {
    dropClient(client);
  } else if (client->bytesAvailable() && !timer->isActive()) {
    timer->start();
  }
}

void IpcServer::processMessage(QLocalSocket *client, const QString &message)
{
  const auto parts = message.split('=');
  const auto &command = parts.first();
  if (client->state() != QLocalSocket::ConnectedState) {
    return;
  }
  if (!m_ready.contains(client)) {
    if (command != "hello" || parts.size() != 2) {
      dropClient(client);
      return;
    }
    const auto version = QStringLiteral("%1+%2").arg(kVersion, kVersionGitSha);
    if (parts.at(1) != version) {
      writeToClientSocket(client, QStringLiteral("versionMismatch=%1").arg(version));
      if (auto *timer = m_clients.value(client)) {
        timer->start();
      }
      client->disconnectFromServer();
      return;
    }
    m_ready.insert(client);
    writeToClientSocket(client, message);
    for (const auto &pending : std::as_const(m_pendingMessages)) {
      writeToClientSocket(client, pending);
    }
    m_pendingMessages.clear();
  } else if (message == "noop") {
    writeToClientSocket(client, "ok");
  } else {
    processCommand(client, command, parts);
  }
  client->flush();
}

void IpcServer::broadcastCommand(const QString &command, const QString &args)
{
  const auto message = args.isEmpty() ? command : QStringLiteral("%1=%2").arg(command, args);
  if (!ipcSecurity::validFrame(message.toUtf8())) {
    return;
  }
#ifdef Q_OS_LINUX
  if (m_serverName == ipcSecurity::endpoint(kCoreIpcName)) {
    if (m_notifier && m_notifier->isEnabled() && !m_channel.send(1, message.toUtf8())) {
      m_notifier->setEnabled(false);
      Q_EMIT stopProcessRequested();
    }
    return;
  }
#endif
  if (m_ready.isEmpty()) {
    if (m_pendingMessages.size() >= ipcSecurity::kMaxQueuedBytes / ipcSecurity::kMaxFrameBytes) {
      m_pendingMessages.removeFirst();
    }
    m_pendingMessages.append(message);
    return;
  }
  // A write can synchronously disconnect a slow client.
  const auto clients = m_ready;
  for (auto *client : clients) {
    writeToClientSocket(client, message);
    client->flush();
  }
}

void IpcServer::writeToClientSocket(QLocalSocket *&client, const QString &message) const
{
  const auto frame = message.toUtf8();
  if (!ipcSecurity::validFrame(frame) || client->bytesToWrite() + frame.size() + 1 > ipcSecurity::kMaxQueuedBytes ||
      client->write(frame + '\n') != frame.size() + 1) {
    client->abort();
  }
}

} // namespace deskflow::core::ipc
