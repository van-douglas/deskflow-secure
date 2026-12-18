// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "common/LinuxNetwork.h"
#include "common/LinuxNetworkPrivate.h"

#include <QProcess>
#include <QScopeGuard>
#include <QTcpServer>
#include <QTest>

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/prctl.h>
#include <unistd.h>

using namespace deskflow::lan;

namespace {

bool readable(int fd, int timeout)
{
  pollfd event{fd, POLLIN, 0};
  return poll(&event, 1, timeout) == 1 && (event.revents & POLLIN);
}

// Run irreversible restrictions in a dedicated child without the test harness.
int restrictedProcess(bool registerPortal = false)
{
  bool registrationAllowed = false;
  std::function<void()> registration;
  if (registerPortal) {
    registration = [&] {
      const int fd = socket(AF_INET, SOCK_STREAM, 0);
      registrationAllowed = fd < 0 && errno == EPERM && prctl(PR_GET_DUMPABLE) == 1;
      if (fd >= 0)
        close(fd);
    };
  }
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0 || !detail::confine(nullptr, registration))
    return 1;
  if (registerPortal && !registrationAllowed)
    return 6;
  if (prctl(PR_GET_DUMPABLE) != 0 || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
    return 5;
  for (int family : {AF_INET, AF_INET6, AF_PACKET}) {
    for (int type : {int(SOCK_STREAM), int(SOCK_DGRAM), int(SOCK_RAW)}) {
      if (socket(family, type, 0) != -1 || errno != EPERM)
        return 2;
    }
  }
  int local = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (local < 0 || !detail::reply(pair[0], local))
    return 3;
  int copy = detail::receive(pair[1]);
  if (copy < 0 || !(fcntl(copy, F_GETFD) & FD_CLOEXEC))
    return 4;
  close(copy);
  close(local);
  close(pair[0]);
  close(pair[1]);
  return 0;
}

int restrictedBroker()
{
  const auto policy = Policy::parse("lo 127.0.0.1 24800\naccept 127.0.0.1\nconnect 127.0.0.1");
  if (!policy || !detail::confine(&*policy))
    return 1;
  if (socket(AF_INET, SOCK_DGRAM, 0) != -1 || errno != EPERM ||
      socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_TCP) != -1 || errno != EPERM)
    return 2;
  const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_TCP);
  if (fd < 0)
    return 3;
  const auto other = endpoint("127.0.0.1", 24801);
  const auto *addr = reinterpret_cast<const sockaddr *>(&other);
  if (bind(fd, addr, sizeof(sockaddr_in)) != -1 || errno != EACCES || connect(fd, addr, sizeof(sockaddr_in)) != -1 ||
      errno != EACCES)
    return 4;
  close(fd);
  if (!detail::restrictFiles("/dev/null"))
    return 5;
  const int allowed = open("/dev/null", O_RDONLY);
  if (allowed < 0 || open("/dev/null", O_WRONLY) != -1 || errno != EACCES || open("/dev/zero", O_RDONLY) != -1 ||
      errno != EACCES)
    return 6;
  close(allowed);
  return 0;
}

} // namespace

class LinuxNetworkTests : public QObject
{
  Q_OBJECT
private Q_SLOTS:
  void rules()
  {
    const auto policy = Policy::parse("# office\nenp1s0 192.168.5.2 24800\naccept 192.168.5.3\nconnect 192.168.5.4\n");
    QVERIFY(policy);
    QVERIFY(policy->permits(true, {}));
    QVERIFY(policy->permits(false, "192.168.5.4"));
    QVERIFY(!policy->permits(false, "192.168.5.3"));
    QVERIFY(!policy->permits(false, "192.168.5.4, 192.168.5.8"));
    QVERIFY(!policy->permits(false, "192.168.5.4:24800"));
    QVERIFY(!policy->permits(false, "server.local"));
    const auto outbound = Policy::parse("lan0 fd42::2 24800\nconnect fd42::3");
    QVERIFY(outbound);
    QVERIFY(!outbound->permits(true, {}));
    QVERIFY(outbound->permits(false, "fd42::3"));
    for (const auto &invalid :
         {"", "# no policy", "eth0 10.0.0.2 24800", "eth0 0.0.0.0 24800\naccept 10.0.0.3",
          "eth0 8.8.8.8 24800\naccept 10.0.0.3", "eth0 10.0.0.2 0\naccept 10.0.0.3",
          "eth0 10.0.0.2 65536\naccept 10.0.0.3", "eth0 127.0.0.1 24800\naccept 10.0.0.2",
          "* 10.0.0.2 24800\naccept 10.0.0.3", "lo 10.0.0.2 24800\naccept 10.0.0.3",
          "eth0 10.0.0.2 24800\nconnect 10.0.0.3\nconnect 10.0.0.3", "eth0 10.0.0.2 24800\naccept fd00::1",
          "eth0 10.0.0.2 24800\nallow 10.0.0.3", "eth0 10.0.0.2 24800\naccept 10.0.0.3\ninvalid"})
      QVERIFY2(!Policy::parse(invalid), invalid);
    for (const auto &bad :
         {"*", "0.0.0.0", "example.org", "localhost", "10.0.0.1/8", "10.1", "010.0.0.1", "10.0.0.1:80", "172.32.0.1",
          "169.254.1.1", "192.0.2.1", "::", "::ffff:10.1.2.3", "2001:db8::1", "fe80::1%eth0", "ff02::1", "fd00::1%lo",
          "10.1.1.1,"})
      QVERIFY2(!validHosts(bad), bad);
    auto missing = Policy::parse("missing0 10.0.0.1 24800\naccept 10.0.0.2");
    QVERIFY(missing);
    QVERIFY(!missing->onLink());
    QVERIFY(!Policy::parse(QByteArray(8193, '#')));
    QVERIFY(!Policy::parse(QByteArray("lo ::1 24800\naccept ::1") + '\0'));
  }

  void sandbox_data()
  {
    QTest::addColumn<QString>("arg");
    QTest::newRow("application") << QString("--restricted-child");
    QTest::newRow("portal-registration") << QString("--restricted-portal");
    QTest::newRow("helper") << QString("--restricted-helper");
    QTest::newRow("inherited-IP-socket") << QString("--inherited");
  }

  void sandbox()
  {
    QFETCH(QString, arg);
    QProcess child;
    child.setProcessChannelMode(QProcess::ForwardedErrorChannel);
    child.start(QCoreApplication::applicationFilePath(), {arg});
    QVERIFY(child.waitForFinished(10000));
    QCOMPARE(child.exitStatus(), QProcess::NormalExit);
    QCOMPARE(child.exitCode(), 0);
  }

  void loopback_data()
  {
    QTest::addColumn<QString>("ip");
    QTest::newRow("ipv4") << QString("127.0.0.1");
    QTest::newRow("ipv6") << QString("::1");
  }

  void loopback()
  {
    QFETCH(QString, ip);
    QTcpServer probe;
    QVERIFY2(probe.listen(QHostAddress(ip)), qPrintable(probe.errorString()));
    const auto port = probe.serverPort();
    probe.close();
    const auto policy = Policy::parse(QString("lo %1 %2\naccept %1\nconnect %1").arg(ip).arg(port).toLatin1());
    QVERIFY(policy);
    QVERIFY(policy->onLink());
    QCOMPARE(detail::openSocket(*policy, 2), -1);
    detail::Listener listener;
    const int queue = listener.start(*policy);
    QVERIFY2(queue >= 0, strerror(errno));
    const auto closeQueue = qScopeGuard([queue] { close(queue); });
    if (policy->family() == AF_INET) {
      // A different source must never get past the broker to the TLS endpoint.
      const int unlisted = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
      QVERIFY(unlisted >= 0);
      const auto closeUnlisted = qScopeGuard([unlisted] { close(unlisted); });
      const auto source = endpoint("127.0.0.2", 0);
      const auto target = endpoint(ip, port);
      QCOMPARE(bind(unlisted, reinterpret_cast<const sockaddr *>(&source), sizeof(sockaddr_in)), 0);
      QCOMPARE(::connect(unlisted, reinterpret_cast<const sockaddr *>(&target), sizeof(sockaddr_in)), -1);
      QCOMPARE(errno, EINPROGRESS);
      QVERIFY(readable(listener.socket, 2000));
      listener.forward(*policy);
      QVERIFY(!readable(queue, 150));
    }
    const int client = detail::openSocket(*policy, 1);
    QVERIFY2(client >= 0, strerror(errno));
    const auto closeClient = qScopeGuard([client] { close(client); });
    QVERIFY(readable(listener.socket, 2000));
    listener.forward(*policy);
    QVERIFY(readable(queue, 2000));
    const int accepted = detail::receive(queue);
    QVERIFY(accepted >= 0);
    const auto closePeer = qScopeGuard([accepted] { close(accepted); });
    QCOMPARE(send(client, "ok", 2, MSG_NOSIGNAL), 2);
    QVERIFY(readable(accepted, 2000));
    char data[2]{};
    QCOMPARE(recv(accepted, data, sizeof(data), 0), 2);
    QCOMPARE(QByteArray(data, 2), "ok");
  }
};

int main(int argc, char **argv)
{
  if (argc == 2 && !strcmp(argv[1], "--restricted-child"))
    return restrictedProcess();
  if (argc == 2 && !strcmp(argv[1], "--restricted-portal"))
    return restrictedProcess(true);
  if (argc == 2 && !strcmp(argv[1], "--restricted-helper"))
    _exit(restrictedBroker()); // Like the helper, exit without spawning any cleanup processes.
  if (argc == 2 && !strcmp(argv[1], "--inherited")) {
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    return fd < 0 || detail::confine() ? 1 : 0;
  }
  QCoreApplication app(argc, argv);
  LinuxNetworkTests tests;
  return QTest::qExec(&tests, argc, argv);
}

#include "LinuxNetworkTests.moc"
