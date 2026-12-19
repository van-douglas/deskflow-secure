// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "arch/Arch.h"
#include "base/DirectionTypes.h"
#include "base/EventTypes.h"
#include "base/Log.h"
#include "common/LinuxNetworkPrivate.h"
#include "deskflow/linux/Desktop.h"
#include "deskflow/linux/Protocol.h"
#include <QScopeGuard>
#include <QStandardPaths>
#include <QTemporaryFile>
#include <QTest>
#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>

using namespace deskflow;
namespace {
struct Channels
{
  local::Channel sender, receiver;
  bool create()
  {
    local::Pair pair;
    return pair.create() && sender.attach(std::move(pair.local), getpid()) &&
           receiver.attach(std::move(pair.remote), getpid());
  }
};

bool confined(desktop::Role role, const char *unrelated)
{
  using namespace desktop;
  if (!lan::detail::confine() || !restrictFiles(role) || !restrictCalls(role))
    return false;
  if (open(unrelated, O_RDONLY) >= 0 || errno != EACCES || open(unrelated, O_WRONLY) >= 0 || errno != EACCES)
    return false;
  if (socket(AF_INET, SOCK_STREAM, 0) >= 0 || errno != EPERM)
    return false;
  local::Fd localSocket(socket(AF_UNIX, SOCK_STREAM, 0));
  if (bool(localSocket) != (role == Role::Input))
    return false;
  if (role != Role::Input && errno != EPERM)
    return false;
  if (role == Role::Clipboard && !seal("bounded buffer"))
    return false;
  char name[] = "/bin/true";
  char *argv[] = {name, nullptr};
  execve(name, argv, nullptr);
  return errno == EPERM;
}
} // namespace

class PrivateChannelTests : public QObject
{
  Q_OBJECT
private Q_SLOTS:
  void privateMessages()
  {
    Channels pair;
    QVERIFY(pair.create());
    local::Packet packet;
    QVERIFY(pair.sender.send(4, "hello"));
    QVERIFY(pair.receiver.receive(packet, 500));
    QCOMPARE(packet.type, 4u);
    QCOMPARE(packet.data, "hello");
    QVERIFY(pair.receiver.send(5, "ack"));
    QVERIFY(pair.sender.receive(packet, 500));
    QCOMPARE(packet.data, "ack");
    QVERIFY(!pair.sender.send(1, QByteArray(local::Channel::limit + 1, 'x')));
    QVERIFY(!pair.receiver.alive());
  }
  void rejectsOtherProcessWithSameUidAndEndpoint()
  {
    Channels pair;
    QVERIFY(pair.create());
    auto child = fork();
    QVERIFY(child >= 0);
    if (!child)
      _exit(pair.sender.send(1, "stop") ? 0 : 1);
    int status = 0;
    QCOMPARE(waitpid(child, &status, 0), child);
    QCOMPARE(status, 0);
    local::Packet packet;
    QVERIFY(!pair.receiver.receive(packet, 500));
    QVERIFY(!pair.receiver.alive());
  }
  void rejectsPeerExitEvenWithCopiedEndpoint()
  {
    local::Pair pair;
    QVERIFY(pair.create());
    auto child = fork();
    QVERIFY(child >= 0);
    if (!child)
      _exit(0);
    local::Channel server;
    // Keep the child's socket open in the parent. The pidfd must still
    // invalidate the channel after the child exits.
    const auto attached = server.attach(std::move(pair.local), child);
    int status;
    QCOMPARE(waitpid(child, &status, 0), child);
    QVERIFY(!attached || !server.alive());
    QVERIFY(!server.send(1));
  }
  void rejectsMalformedAndReplay()
  {
    struct Header
    {
      uint64_t sequence;
      uint32_t type, length;
    };
    for (const auto header :
         {Header{1, 1, 0}, Header{3, 1, 0}, Header{2, 0, 0}, Header{2, 1, 1}, Header{2, 1, UINT32_MAX}}) {
      Channels pair;
      QVERIFY(pair.create());
      local::Packet packet;
      QVERIFY(pair.sender.send(1));
      QVERIFY(pair.receiver.receive(packet, 500));
      QCOMPARE(send(pair.sender.fd(), &header, sizeof(header), MSG_NOSIGNAL), ssize_t(sizeof(header)));
      QVERIFY(!pair.receiver.receive(packet, 500));
      QVERIFY(!pair.sender.alive());
    }
  }
  void refusesUnsolicitedFile()
  {
    Channels pair;
    QVERIFY(pair.create());
    auto fd = desktop::seal("sensitive");
    QVERIFY(fd);
    QVERIFY(pair.sender.send(1, {}, fd.get()));
    local::Packet packet;
    QVERIFY(!pair.receiver.receive(packet, 500));
    QVERIFY(!pair.sender.alive());
  }
  void immutableBoundedTransfer()
  {
    using namespace desktop;
    Channels pair;
    QVERIFY(pair.create());
    auto fd = seal("example");
    QVERIFY(fd);
    QCOMPARE(write(fd.get(), "x", 1), -1);
    QVERIFY(Message(Op::SetSelection, {0}, {}, std::move(fd)).send(pair.sender));
    Message reply;
    QVERIFY(reply.read(pair.receiver, 500, true));
    QVERIFY(reply.op == Op::SetSelection);
    QVERIFY(fcntl(reply.right.get(), F_GETFD) & FD_CLOEXEC);
    std::string contents;
    QVERIFY(!unseal(reply.right.get(), 6, contents));
    QVERIFY(unseal(reply.right.get(), 7, contents));
    QCOMPARE(contents, std::string("example"));
    local::Fd unsealed(memfd_create("test", MFD_ALLOW_SEALING | MFD_CLOEXEC));
    QVERIFY(unsealed);
    QCOMPARE(write(unsealed.get(), "abcd", 4), 4);
    QVERIFY(!unseal(unsealed.get(), 10, contents));
  }
  void defaultDeny()
  {
    using namespace desktop;
    Access access;
    QVERIFY(!access.pointer());
    QVERIFY(!access.keyboard());
    QCOMPARE(access.clipboard(), 0);
    QVERIFY(access.update(Message(Op::Peers), true));
    QVERIFY(!access.update(Message(Op::Peers, {maxSelection + 1}), true));
    QVERIFY(!access.update(Message(Op::Peers, {}, QByteArray(63, 'A')), true));
    QVERIFY(!access.update(Message(Op::Peers, {}, QByteArray(128, 'A')), false));
    QVERIFY(!access.pointer());
  }
  void clipboardWorker()
  {
    using namespace desktop;
    if (!qEnvironmentVariableIsSet("DESKFLOW_TEST_ISOLATED_DESKTOP") || geteuid() != 0)
      QSKIP("Run isolated-desktop.sh with its disposable system grant");
    local::Pair rpc, events, bridge;
    QVERIFY(rpc.create() && events.create() && bridge.create());
    auto parent = getpid();
    auto child = fork();
    QVERIFY(child >= 0);
    if (!child) {
      Log log;
      rpc.local = local::Fd();
      events.local = local::Fd();
      bridge.local = local::Fd();
      auto &worker = selection();
      if (!worker.requests.attach(std::move(rpc.remote), parent) ||
          !worker.events.attach(std::move(events.remote), parent) ||
          !portal().requests.attach(std::move(bridge.remote), parent) || !lan::detail::confine())
        _exit(1);
      _exit(desktop::clipboardWorker(true, worker) ? 0 : 2);
    }
    const auto reap = qScopeGuard([&] {
      kill(child, SIGKILL);
      waitpid(child, nullptr, 0);
    });
    rpc.remote = local::Fd();
    events.remote = local::Fd();
    bridge.remote = local::Fd();
    Link core, session;
    QVERIFY(core.requests.attach(std::move(rpc.local), child));
    QVERIFY(core.events.attach(std::move(events.local), child));
    QVERIFY(session.requests.attach(std::move(bridge.local), child));
    Message ready;
    QVERIFY(ready.read(core.requests, 2000));
    QVERIFY(ready.op == Op::Ready);
    auto grant = [&](char digit) { return core.call(Message(Op::Peers, {128}, QByteArray(64, digit))).args[0]; };
    QCOMPARE(grant('A'), 0);
    QVERIFY(!core.call(Message(Op::GetSelection), true).right);
    QCOMPARE(grant('0'), 128);
    auto action = [&](Op type) { return session.call(Message(type)).args[0]; };
    auto importText = [&](const QByteArray &text) {
      int fds[2];
      if (pipe2(fds, O_CLOEXEC))
        return -1;
      const auto n = write(fds[1], text.constData(), text.size());
      close(fds[1]);
      local::Fd readEnd(fds[0]);
      return n == text.size() ? session.call(Message(Op::Import, {0}, {}, std::move(readEnd))).args[0] : -1;
    };
    QCOMPARE(action(Op::ClearSelection), 1);
    QCOMPARE(importText(QByteArray(129, 'a')), 0);
    QCOMPARE(action(Op::Commit), 0);
    QCOMPARE(action(Op::ClearSelection), 1);
    QCOMPARE(importText("-----BEGIN PRIVATE KEY-----"), 1);
    QCOMPARE(action(Op::Commit), 0);
    QCOMPARE(action(Op::ClearSelection), 1);
    QCOMPARE(importText("temporary"), 1);
    QVERIFY(!core.call(Message(Op::GetSelection), true).right);
    QCOMPARE(action(Op::Commit), 1);
    local::Packet event;
    QVERIFY(core.events.receive(event, 500));
    QCOMPARE(event.type, static_cast<uint32_t>(EventTypes::ClipboardGrabbed));
    auto reply = core.call(Message(Op::GetSelection), true);
    std::string data;
    QVERIFY(unseal(reply.right.get(), 128, data));
    QVERIFY(data.ends_with("temporary"));
    // A second fetch cannot see this item, nor may a local application
    // retrieve an outgoing transfer through the receiving clipboard.
    QVERIFY(!core.call(Message(Op::GetSelection), true).right);
    QCOMPARE(action(Op::Formats), 0);
    QVERIFY(core.call(Message(Op::SetSelection, {0}, {}, seal(data))).args[0]);
    QVERIFY(!core.call(Message(Op::GetSelection), true).right);
    QCOMPARE(action(Op::Formats), 1);
    int pipes[2];
    QVERIFY(!pipe2(pipes, O_CLOEXEC | O_NONBLOCK));
    local::Fd source(pipes[0]);
    QCOMPARE(session.call(Message(Op::Export, {0}, {}, local::Fd(pipes[1]))).args[0], 1);
    char text[16]{};
    QCOMPARE(read(source.get(), text, sizeof(text)), 9);
    QCOMPARE(QByteArray(text), "temporary");
    QCOMPARE(session.call(Message(Op::Export, {0}, {}, seal("wrong descriptor type"))).args[0], 0);
    QCOMPARE(action(Op::ClearSelection), 1);
    QCOMPARE(importText("uncommitted"), 1);
    QVERIFY(core.call(Message(Op::Peers)).op == Op::Peers);
    QCOMPARE(action(Op::Commit), 0);
    QCOMPARE(action(Op::Formats), 0);
    QVERIFY(!core.call(Message(Op::GetSelection), true).right);
    QCOMPARE(grant('0'), 128);
    QCOMPARE(action(Op::Formats), 0);
    // The clipboard role has no input operations.
    QVERIFY(Message(Op::KeyDown).send(core.requests));
    QVERIFY(!reply.read(core.requests, 500));
  }
  void waylandClipboard()
  {
#if defined(HAVE_LIBPORTAL_CLIPBOARD) && defined(HAVE_LIBPORTAL_INPUTCAPTURE_RESTORE) &&                               \
    defined(HAVE_LIBPORTAL_SHORTCUTS)
    using namespace desktop;
    if (!isolated())
      QSKIP("Run with isolated-wayland.sh");
    const auto grant = [] { return Message(Op::Peers, {128}, QByteArray(64, '0')); };
    QVERIFY(input().call(Message(Op::Enable)).op == Op::Enable);
    QCOMPARE(selection().call(grant()).args[0], 128);
    QVERIFY(input().call(grant()).op == Op::Peers);
    QVERIFY(input().call(Message(Op::Reconfigure, {int(DirectionMask::RightMask)})).op == Op::Reconfigure);
    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/tmp/selection") && QFile::exists("/tmp/bound"), 3000);
    local::Packet event;
    pollfd notification{selection().events.fd(), POLLIN, 0};
    QCOMPARE(poll(&notification, 1, 100), 0);
    QVERIFY(!QFile::exists("/tmp/reads"));
    QVERIFY(!selection().call(Message(Op::GetSelection), true).right);
    QFile send("/tmp/send");
    QVERIFY(send.open(QIODevice::WriteOnly));
    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/tmp/sent"), 2000);
    QCOMPARE(poll(&notification, 1, 100), 0);
    QVERIFY(!QFile::exists("/tmp/reads"));
    QFile cross("/tmp/cross");
    QVERIFY(cross.open(QIODevice::WriteOnly));
    QVERIFY(input().events.receive(event, 2000));
    QCOMPARE(event.type, static_cast<uint32_t>(EventTypes::PrimaryComputerMotionOnPrimary));
    // The barrier alone isn't a switch. Only leaving with an authorization
    // may make the first clipboard read.
    QVERIFY(!QFile::exists("/tmp/reads"));
    QVERIFY(input().call(Message(Op::Leave)).op == Op::Leave);
    QVERIFY(selection().events.receive(event, 2000));
    QCOMPARE(event.type, static_cast<uint32_t>(EventTypes::ClipboardGrabbed));
    auto result = selection().call(Message(Op::GetSelection), true);
    std::string item;
    QVERIFY(result.right && unseal(result.right.get(), 128, item));
    QVERIFY(item.ends_with("one item"));
    QVERIFY(!selection().call(Message(Op::GetSelection), true).right);
    QCOMPARE(poll(&notification, 1, 100), 0);
    QFile reads("/tmp/reads");
    QVERIFY(reads.open(QIODevice::ReadOnly));
    QCOMPARE(reads.readAll(), QByteArray("1"));
    // A fresh gesture during capture still sends immediately, once.
    QVERIFY(QFile::remove("/tmp/sent"));
    QVERIFY(selection().events.receive(event, 2000));
    QCOMPARE(event.type, static_cast<uint32_t>(EventTypes::ClipboardGrabbed));
    QVERIFY(selection().call(Message(Op::GetSelection), true).right);
    QCOMPARE(poll(&notification, 1, 100), 0);
    QCOMPARE(reads.readAll(), QByteArray("1"));
    QFile stop("/tmp/stop");
    QVERIFY(stop.open(QIODevice::WriteOnly));
    QTRY_VERIFY_WITH_TIMEOUT(!healthy(), 2000);
#else
    QSKIP("Needs InputCapture v2, Clipboard and GlobalShortcuts");
#endif
  }

  void lockWorker()
  {
    using namespace desktop;
    if (!isolated())
      QSKIP("Run with isolated-wayland.sh");
    QVERIFY(healthy());
    const QByteArray interruption = qgetenv("DESKFLOW_TEST_INTERRUPT");
    QFile request("/tmp/interrupt");
    QVERIFY(request.open(QIODevice::WriteOnly));
    QCOMPARE(request.write(interruption), interruption.size());
    request.close();
    QTRY_VERIFY_WITH_TIMEOUT(!healthy(), 2000);
    QVERIFY(!input().requests.alive());
  }

  void waylandWorker()
  {
    using namespace desktop;
    using enum DirectionMask;
    if (!isolated())
      QSKIP("Run with isolated-wayland.sh and a Wayland build");
    auto &worker = input();
    const auto configure = [&](DirectionMask side) {
      return worker.call(Message(Op::Reconfigure, {int(side)})).op == Op::Reconfigure;
    };
    QVERIFY(worker.call(Message(Op::Enable)).op == Op::Enable);
    QVERIFY(worker.call(Message(Op::Peers)).op == Op::Peers);
    QVERIFY(!QFile::exists("/tmp/connected"));
    QVERIFY(worker.call(Message(Op::Peers, {}, QByteArray(64, '0'))).op == Op::Peers);
    // Let the portal finish reporting zones before sending any layout.
    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/tmp/connected"), 3000);
    QVERIFY(configure(RightMask));
    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/tmp/right"), 3000);
    local::Packet activation;
    QVERIFY(worker.events.receive(activation, 2000));
    QCOMPARE(activation.type, static_cast<uint32_t>(EventTypes::PrimaryComputerMotionOnPrimary));
    QVERIFY(configure(NoDirMask));
    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/tmp/disabled"), 3000);
    QVERIFY(configure(BottomMask));
    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/tmp/bottom"), 3000);
    QVERIFY(healthy());
    // Bit zero is not a direction. The worker must close the channel.
    QVERIFY(Message(Op::Reconfigure, {1}).send(worker.requests));
    QTRY_VERIFY_WITH_TIMEOUT(!healthy(), 2000);
    int status = 0;
    QCOMPARE(waitpid(worker.pid, &status, 0), worker.pid);
    worker.pid = -1;
    QVERIFY(WIFEXITED(status));
    QCOMPARE(WEXITSTATUS(status), 0);
  }
  void sandbox()
  {
    using desktop::Role;
    QStandardPaths::setTestModeEnabled(true);
    QTemporaryFile unrelated;
    QVERIFY(unrelated.open());
    const auto path = QFile::encodeName(unrelated.fileName());
    for (auto role : {Role::Core, Role::Input, Role::Clipboard}) {
      auto child = fork();
      QVERIFY(child >= 0);
      if (!child)
        _exit(confined(role, path.constData()) ? 42 : 1);
      int status = 0;
      QCOMPARE(waitpid(child, &status, 0), child);
      QVERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 42, qPrintable(QString::number(int(role))));
    }
  }
};
int main(int argc, char **argv)
{
  using namespace desktop;
  // Match the core's startup order. Fork before Qt creates a dispatcher.
  const bool wayland = qEnvironmentVariableIsSet("DESKFLOW_TEST_ISOLATED_WAYLAND");
  const auto role = wayland ? prepare() : Role::Core;
  if (role == Role::Failure || (role != Role::Core && !lan::detail::confine()))
    return 1;
  QCoreApplication app(argc, argv);
  if (role != Role::Core) {
    Arch arch;
    arch.init();
    Log log;
    return runWorker(role, true);
  }
  const auto cleanup = qScopeGuard([&] {
    if (wayland)
      finish();
  });
  if (wayland && !start(true))
    return 1;
  PrivateChannelTests tests;
  return QTest::qExec(&tests, argc, argv);
}
#include "PrivateChannelTests.moc"
