/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "base/Log.h"
#include "common/IpcSecurity.h"
#include "common/VersionInfo.h"
#include "deskflow/ipc/IpcServer.h"
#include "gui/ipc/IpcClient.h"

#include <QLocalServer>
#include <QLocalSocket>
#include <QSignalSpy>
#include <QTest>
#include <QUuid>

#include <array>

using namespace deskflow;

namespace {

class TestServer : public core::ipc::IpcServer
{
public:
  explicit TestServer(const QString &name) : IpcServer(nullptr, name, "test")
  {
    listen();
  }
  int commands = 0;

private:
  void processCommand(QLocalSocket *, const QString &, const QStringList &) override
  {
    ++commands;
  }
};

class TestClient : public gui::ipc::IpcClient
{
public:
  explicit TestClient(const QString &name) : IpcClient(nullptr, name, "test")
  {
  }
  QStringList commands;

private:
  void processCommand(const QString &command, const QStringList &) override
  {
    commands.append(command);
  }
};

} // namespace

class IpcSecurityTests : public QObject
{
  Q_OBJECT
private Q_SLOTS:
  void init()
  {
    m_name = QUuid::createUuid().toString(QUuid::Id128);
  }

  void fragmentedHello()
  {
    TestServer server(m_name);
    QLocalSocket socket;
    socket.connectToServer(ipcSecurity::endpoint(m_name));
    QTRY_COMPARE(socket.state(), QLocalSocket::ConnectedState);
    socket.write("hel");
    QTest::qWait(20);
    server.broadcastCommand("status");
    QTest::qWait(20);
    QCOMPARE(socket.bytesAvailable(), 0);
    socket.write(m_hello.mid(3) + "test\n");
    QTRY_COMPARE(server.commands, 1);
    QTRY_VERIFY(socket.canReadLine());
    QCOMPARE(socket.readLine(), m_hello);
    QTRY_VERIFY(socket.canReadLine());
    QCOMPARE(socket.readLine(), "status\n");
  }

  void rejectsInvalidInput()
  {
    TestServer server(m_name);
    for (const auto &data :
         {QByteArray("test\n"), QByteArray("hello=wrong\ntest\n"), QByteArray(ipcSecurity::kMaxFrameBytes, 'a')}) {
      QLocalSocket socket;
      socket.connectToServer(ipcSecurity::endpoint(m_name));
      QTRY_COMPARE(socket.state(), QLocalSocket::ConnectedState);
      socket.write(data);
      QTRY_COMPARE(socket.state(), QLocalSocket::UnconnectedState);
      QCOMPARE(server.commands, 0);
    }
  }

  void capsClientsAndExpiresPartialFrames()
  {
    TestServer server(m_name);
    std::array<QLocalSocket, ipcSecurity::kMaxClients> clients;
    for (auto &client : clients) {
      client.connectToServer(ipcSecurity::endpoint(m_name));
      QTRY_COMPARE(client.state(), QLocalSocket::ConnectedState);
      client.write(m_hello);
      QTRY_VERIFY(client.canReadLine());
      QCOMPARE(client.readLine(), m_hello);
    }
    QLocalSocket overflow;
    overflow.connectToServer(ipcSecurity::endpoint(m_name));
    QTRY_COMPARE(overflow.state(), QLocalSocket::UnconnectedState);
    clients.front().write("partial");
    QTRY_COMPARE_WITH_TIMEOUT(
        clients.front().state(), QLocalSocket::UnconnectedState, ipcSecurity::kFrameTimeoutMs + 2000
    );
    QCOMPARE(server.commands, 0);
    QCOMPARE(clients.back().state(), QLocalSocket::ConnectedState);
  }

  void verifiesProcessAndLimitsReplay()
  {
    TestServer server(m_name);
    TestClient client(m_name);
    QSignalSpy failed(&client, &TestClient::connectionFailed);
    client.connectToServer(QCoreApplication::applicationPid() + 1);
    QTRY_COMPARE(failed.count(), 1);
    QVERIFY(!client.isConnected());
    constexpr int limit = ipcSecurity::kMaxQueuedBytes / ipcSecurity::kMaxFrameBytes;
    for (int i = 0; i < limit + 1; ++i) {
      server.broadcastCommand(QString::number(i));
    }
    server.broadcastCommand("invalid\nframe");
    client.connectToServer(QCoreApplication::applicationPid());
    QTRY_VERIFY(client.isConnected());
    QTRY_COMPARE(client.commands.size(), limit);
    QCOMPARE(client.commands.first(), "1");
  }

  void rejectsUntrustedServerMessages()
  {
    QLocalServer server;
    QVERIFY(server.listen(ipcSecurity::endpoint(m_name)));
    for (const auto &frame :
         {QByteArray("hello=wrong\npeerFingerprint=ignored\n"), QByteArray(ipcSecurity::kMaxFrameBytes, 'a')}) {
      TestClient client(m_name);
      QSignalSpy failed(&client, &TestClient::connectionFailed);
      client.connectToServer(QCoreApplication::applicationPid());
      QTRY_VERIFY(server.hasPendingConnections());
      auto *socket = server.nextPendingConnection();
      QTRY_VERIFY(socket->canReadLine());
      QCOMPARE(socket->readLine(), m_hello);
      socket->write(frame);
      QTRY_COMPARE(failed.count(), 1);
      QVERIFY(!client.isConnected());
      QVERIFY(client.commands.isEmpty());
    }
  }

private:
  Log m_log;
  QString m_name;
  const QByteArray m_hello = QStringLiteral("hello=%1+%2\n").arg(kVersion, kVersionGitSha).toUtf8();
};

QTEST_GUILESS_MAIN(IpcSecurityTests)
#include "IpcSecurityTests.moc"
