// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Desktop.h"
#include "Protocol.h"
#include "SessionGuard.h"
#include "common/LinuxNetworkPrivate.h"
#include <QCoreApplication>
#include <QDebug>
#include <QThread>
#include <algorithm>
#include <exception>
#include <fcntl.h>
#include <memory>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <signal.h>

namespace deskflow::desktop {
namespace {
Link inputLink, clipboardLink, portalLink;
bool running = false;
struct Pairs
{
  local::Pair rpc, events;
  bool create()
  {
    return rpc.create() && events.create();
  }
};

bool inherit(int rpc, int events, int bridge, pid_t parent, Link &link)
{
  // These are the only three inherited capabilities. In particular no
  // network broker, GUI channel, or credentials are inherited by workers.
  if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
    return false;
  int copy[] = {fcntl(rpc, F_DUPFD_CLOEXEC, 6), fcntl(events, F_DUPFD_CLOEXEC, 6), fcntl(bridge, F_DUPFD_CLOEXEC, 6)};
  for (int i = 0; i < 3; ++i)
    if (copy[i] < 0 || dup3(copy[i], i + 3, O_CLOEXEC) < 0)
      return false;
  if (close_range(6, ~0u, 0))
    return false;
  qunsetenv(local::controlVariable);
  qunsetenv(lan::detail::brokerVariable);
  return link.requests.attach(local::Fd(3), parent) && link.events.attach(local::Fd(4), parent);
}

bool attach(Link &link, Pairs &pairs, pid_t pid)
{
  link.pid = pid;
  return pid > 0 && link.requests.attach(std::move(pairs.rpc.local), pid) &&
         link.events.attach(std::move(pairs.events.local), pid);
}
} // namespace
Link &input()
{
  return inputLink;
}
Link &selection()
{
  return clipboardLink;
}
Link &portal()
{
  return portalLink;
}
bool isolated()
{
  return running;
}

// The GUI passes only its control endpoint and the LAN broker across
// exec. A standalone core starts without either. Discard any other
// inherited resources before creating the children or acquiring secrets.
static bool closeInherited()
{
  unsigned first = 3;
  int keep[2]{-1, -1};
  unsigned count = 0;
  for (const auto *name : {local::controlVariable, lan::detail::brokerVariable}) {
    if (!qEnvironmentVariableIsSet(name))
      continue;
    bool ok;
    const int fd = qEnvironmentVariableIntValue(name, &ok);
    if (!ok || fd < 3 || fcntl(fd, F_GETFD) < 0)
      return false;
    keep[count++] = fd;
  }
  if (count == 2 && keep[0] > keep[1])
    std::swap(keep[0], keep[1]);
  for (unsigned i = 0; i < count; ++i) {
    unsigned fd = keep[i];
    if (fd < first || (fd > first && close_range(first, fd - 1, 0)))
      return false;
    first = fd + 1;
  }
  if (close_range(first, ~0u, 0))
    return false;
  local::Fd null(open("/dev/null", O_RDONLY | O_CLOEXEC));
  if (null.get() == STDIN_FILENO) {
    null.release();
    return true;
  }
  return null && dup2(null.get(), STDIN_FILENO) == STDIN_FILENO;
}

Role prepare()
{
  if (!closeInherited())
    return Role::Failure;
  // Before Qt, D-Bus, settings, or any worker threads exist.
  Pairs keys, clip;
  local::Pair bridge;
  if (!keys.create() || !clip.create() || !bridge.create())
    return Role::Failure;
  const auto parent = getpid();
  const auto keyPid = fork();
  if (!keyPid) {
    if (!inherit(keys.rpc.remote.get(), keys.events.remote.get(), bridge.local.get(), parent, inputLink))
      _exit(1);
    // Release wrappers without closing the remapped descriptors.
    for (auto *pair : {&keys.rpc, &keys.events, &clip.rpc, &clip.events, &bridge}) {
      pair->local.release();
      pair->remote.release();
    }
    return Role::Input;
  }
  if (keyPid < 0)
    return Role::Failure;
  const auto clipPid = fork();
  if (!clipPid) {
    if (!inherit(clip.rpc.remote.get(), clip.events.remote.get(), bridge.remote.get(), parent, clipboardLink))
      _exit(1);
    for (auto *pair : {&keys.rpc, &keys.events, &clip.rpc, &clip.events, &bridge}) {
      pair->local.release();
      pair->remote.release();
    }
    return Role::Clipboard;
  }
  return attach(inputLink, keys, keyPid) && attach(clipboardLink, clip, clipPid) ? Role::Core : Role::Failure;
}

bool start(bool primary)
{
  // The parent only sends Start after network and Polkit approval.
  if (!Message(Op::Start, {int(primary), inputLink.pid}).send(clipboardLink.requests) ||
      !Message(Op::Start, {int(primary), clipboardLink.pid}).send(inputLink.requests))
    return false;
  for (auto *link : {&clipboardLink, &inputLink}) {
    Message msg;
    if (!msg.read(link->requests, 15000) || msg.op != Op::Ready || !msg.extra.isEmpty() || msg.args != Message{}.args)
      return false;
  }
  running = true;
  return true;
}

bool healthy()
{
  return running && inputLink.requests.alive() && inputLink.events.alive() && clipboardLink.requests.alive() &&
         clipboardLink.events.alive();
}

int runWorker(Role role, bool primary)
{
  Link &link = role == Role::Input ? inputLink : clipboardLink;
  Message start;
  if (!start.read(link.requests, 150000) || start.op != Op::Start || !start.extra.isEmpty() ||
      start.args[0] != int(primary) || start.args[2] || start.args[3] || start.args[1] == getpid() ||
      start.args[1] == getppid() || !portalLink.requests.attach(local::Fd(5), start.args[1]))
    return 1;
  const bool input = role == Role::Input;
  if (input && (!restrictFiles(role) || !restrictCalls(role)))
    return 1;
  prctl(PR_SET_NAME, input ? "deskflow-input" : "deskflow-clip");
  if (!input)
    return clipboardWorker(primary, link) ? 0 : 1;
  SessionGuard guard;
  if (!guard.start()) {
    qWarning("Sharing requires an unlocked, active desktop session and access to logind and the session bus.");
    return 1;
  }

  // Qt can own the default GLib context. Keep it dispatching libportal
  // callbacks while Deskflow waits on the separate libei event queue.
  bool ok = false;
  std::exception_ptr failure;
  std::unique_ptr<QThread> events(QThread::create([&] {
    try {
      ok = inputWorker(primary, link);
    } catch (...) {
      failure = std::current_exception();
    }
  }));
  QObject::connect(
      events.get(), &QThread::finished, QCoreApplication::instance(), &QCoreApplication::quit, Qt::QueuedConnection
  );
  events->start();
  QCoreApplication::exec();
  link.requests.stop();
  events->wait();
  if (failure)
    std::rethrow_exception(failure);
  return ok ? 0 : 1;
}

void finish()
{
  running = false;
  for (auto *link : {&inputLink, &clipboardLink}) {
    if (link->pid <= 0)
      continue;
    Message(Op::Finish).send(link->requests);
    for (int i = 0; i < 50; ++i) {
      const auto result = waitpid(link->pid, nullptr, WNOHANG);
      if (result == link->pid || (result < 0 && errno == ECHILD)) {
        link->pid = -1;
        break;
      }
      usleep(10000);
    }
    if (link->pid > 0) {
      kill(link->pid, SIGKILL);
      waitpid(link->pid, nullptr, 0);
      link->pid = -1;
    }
  }
}
} // namespace deskflow::desktop
