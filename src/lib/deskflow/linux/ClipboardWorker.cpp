// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Desktop.h"
#include "Protocol.h"
#include "base/EventTypes.h"
#include "base/Log.h"
#include "base/SensitiveData.h"
#include "common/PlatformInfo.h"
#include "common/Settings.h"
#include "deskflow/Clipboard.h"
#include "deskflow/ClipboardTypes.h"
#include <QDeadlineTimer>
#include <QScopeGuard>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <utility>
#ifdef HAVE_LIBPORTAL_CLIPBOARD
#include "platform/PortalClipboard.h"
#include <QImageReader>
#endif
#if WINAPI_XWINDOWS
#include "platform/XWindowsClipboard.h"
#include "platform/XWindowsUtil.h"
#endif

namespace deskflow::desktop {
namespace {
using Format = IClipboard::Format;
struct Selections
{
  Link &link;
  Access access{};
  uint32_t sequence = 0;
  // Only the input worker can capture a selection. The network core may
  // take the sealed snapshot once, never open the live desktop clipboard.
  Clipboard received;
  Clipboard pending;
  local::Fd snapshot;
  bool importing = false;
  bool active = false;
  bool offering = false;
  bool supplied = false;
  QDeadlineTimer valid;
  QDeadlineTimer transferTimeout;

  void cancelSend()
  {
    importing = false;
    pending.clear();
    snapshot = local::Fd();
  }

  void expire()
  {
    if ((importing || snapshot) && transferTimeout.hasExpired())
      cancelSend();
    if (!offering || !valid.hasExpired())
      return;
    offering = false;
    received.clear();
#if WINAPI_XWINDOWS
    if (selection && XGetSelectionOwner(display, selection->getSelection()) == window) {
      XSetSelectionOwner(display, selection->getSelection(), None, CurrentTime);
      selection->lost(CurrentTime);
      XFlush(display);
    }
#endif
  }

  bool commit()
  {
    importing = false;
    const auto clear = qScopeGuard([&] { pending.clear(); });
    if (transferTimeout.hasExpired() || !pending.safeToShare())
      return false;
    auto contents = pending.marshall();
    const auto wipe = qScopeGuard([&] { wipeString(contents); });
    if (contents.size() > size_t(access.clipboard()) || !(snapshot = seal(contents)))
      return false;
    std::array<int32_t, 4> args{kClipboardClipboard, int(sequence)};
    return link.events.send(
        static_cast<uint32_t>(EventTypes::ClipboardGrabbed),
        QByteArray(reinterpret_cast<const char *>(args.data()), sizeof(args))
    );
  }

  int displayFd = -1;
#if WINAPI_XWINDOWS
  Display *display = nullptr;
  Window window = 0;
  std::unique_ptr<XWindowsClipboard> selection;

  bool capture()
  {
    if (!selection || !access.clipboard() || snapshot)
      return false;
    const auto atom = selection->getSelection();
    const auto owner = XGetSelectionOwner(display, atom);
    if (!owner || owner == window)
      return false;
    transferTimeout.setRemainingTime(3000);
    // Destroy the X11 conversion cache as soon as this read completes.
    XWindowsClipboard source(display, window, kClipboardClipboard, true);
    const auto now = XWindowsUtil::getCurrentTime(display, window);
    if (!IClipboard::copy(&pending, &source, now) || XGetSelectionOwner(display, atom) != owner) {
      cancelSend();
      return false;
    }
    return commit();
  }

  bool openDisplay()
  {
    auto name = Settings::value(Settings::Core::Display).toString().toLocal8Bit();
    display = XOpenDisplay(name.isEmpty() ? nullptr : name.constData());
    if (!display)
      return false;
    displayFd = ConnectionNumber(display);
    window = XCreateSimpleWindow(display, DefaultRootWindow(display), 0, 0, 1, 1, 0, 0, 0);
    return window != 0;
  }

  bool drain()
  {
    if (!display)
      return true;
    for (int i = 0; i < 64 && XPending(display); ++i) {
      XEvent event;
      XNextEvent(display, &event);
      if (!selection || !access.clipboard())
        continue;
      const auto &request = event.xselectionrequest;
      if (event.type == SelectionRequest && !valid.hasExpired() && request.selection == selection->getSelection())
        selection->addRequest(request.owner, request.requestor, request.target, request.time, request.property);
      if (event.type == SelectionClear && event.xselectionclear.selection == selection->getSelection())
        selection->lost(event.xselectionclear.time);
      if (event.type == PropertyNotify && !valid.hasExpired() && event.xproperty.state == PropertyDelete)
        selection->processRequest(event.xproperty.window, event.xproperty.time, event.xproperty.atom);
      if (event.type == DestroyNotify)
        selection->destroyRequest(event.xdestroywindow.window);
    }
    return true;
  }
#endif
  void reset()
  {
    active = false;
    valid = QDeadlineTimer();
    cancelSend();
    offering = false;
    received.clear();
#if WINAPI_XWINDOWS
    if (selection) {
      const auto atom = selection->getSelection();
      if (XGetSelectionOwner(display, atom) == window)
        XSetSelectionOwner(display, atom, None, CurrentTime);
      selection.reset();
    }
    if (display)
      XFlush(display);
#endif
  }

  ~Selections()
  {
    reset();
#if WINAPI_XWINDOWS
    if (display)
      XCloseDisplay(display);
#endif
  }

  bool control(const Message &msg, Message &reply)
  {
    if ((msg.op == Op::SetSelection) != bool(msg.right) || (msg.op != Op::Peers && !msg.extra.isEmpty()))
      return false;
    const auto id = msg.args[0];
    if (msg.op == Op::Sequence) {
      sequence = id;
      return true;
    }
    if (msg.op != Op::GetSelection && msg.op != Op::SetSelection && msg.op != Op::Grab)
      return false;
    if (id < 0 || id >= kClipboardEnd)
      return false;
    const auto limit = access.clipboard();
    if (!limit || id != kClipboardClipboard || msg.op == Op::Grab)
      return true;
    if (msg.op == Op::GetSelection) {
      if (snapshot && !transferTimeout.hasExpired()) {
        reply.args[0] = sequence;
        reply.right = std::move(snapshot);
      }
      return true;
    }

    IClipboard *target = &received;
    IClipboard::Time now = sequence;
#if WINAPI_XWINDOWS
    if (display) {
      target = selection.get();
      now = XWindowsUtil::getCurrentTime(display, window);
    }
#endif
    Clipboard temp;
    std::string data;
    const auto wipe = qScopeGuard([&] { wipeString(data); });
    if (!unseal(msg.right.get(), limit, data))
      return false;
    temp.unmarshall(data, now);
    auto canonical = temp.marshall();
    const auto scrub = qScopeGuard([&] { wipeString(canonical); });
    if (canonical != data || !temp.safeToShare() || !access.clipboard())
      return true;
    valid.setRemainingTime(60000);
    offering = IClipboard::copy(target, &temp, now);
    supplied = false;
    reply.args[0] = offering;
    reply.args[1] = reply.args[0] && displayFd < 0;
    return true;
  }

#ifdef HAVE_LIBPORTAL_CLIPBOARD
  bool pipeTransfer(int fd, Format format, bool receive, int limit)
  {
    struct stat info{};
    if (fstat(fd, &info) || !S_ISFIFO(info.st_mode) ||
        (fcntl(fd, F_GETFL) & O_ACCMODE) != (receive ? O_RDONLY : O_WRONLY) || fcntl(fd, F_SETFL, O_NONBLOCK))
      return false;
    QByteArray bytes;
    std::string data;
    const auto wipe = qScopeGuard([&] {
      wipeString(data);
      wipeBytes(bytes.data(), bytes.size());
    });
    if (!receive) {
      received.open(0);
      if (received.has(format))
        data = received.get(format);
      received.close();
      bytes = PortalClipboard::encodeFormat(format, QByteArray::fromRawData(data.data(), data.size()));
      if (bytes.isEmpty() || bytes.size() > limit)
        return false;
    }
    QDeadlineTimer timeout(receive ? PortalClipboard::kReadTimeoutMs : PortalClipboard::kWriteTimeoutMs);
    int offset = 0;
    while (!timeout.hasExpired() && access.clipboard()) {
      pollfd channel{fd, static_cast<short>(receive ? POLLIN : POLLOUT), 0};
      if (poll(&channel, 1, timeout.remainingTime()) <= 0)
        return false;
      if (!receive) {
        const auto count = write(fd, bytes.constData() + offset, bytes.size() - offset);
        if (count < 0 && (errno == EINTR || errno == EAGAIN))
          continue;
        if (count <= 0)
          return false;
        offset += count;
        if (offset == bytes.size())
          return true;
        continue;
      }
      const int room = std::min<int>(65536, limit + 1 - offset);
      bytes.resize(offset + room);
      const auto count = read(fd, bytes.data() + offset, room);
      if (count < 0 && (errno == EINTR || errno == EAGAIN))
        continue;
      if (count < 0 || offset + count > limit)
        return false;
      offset += count;
      bytes.resize(offset);
      if (count)
        continue;
      if (format == Format::Text) {
        while (bytes.endsWith('\0'))
          bytes.chop(1);
        bytes.replace("\r\n", "\n");
      }
      auto decoded = PortalClipboard::decodeFormat(format, bytes);
      const auto erase = qScopeGuard([&] { wipeBytes(decoded.data(), decoded.size()); });
      if (decoded.isEmpty() || decoded.size() > limit || !access.clipboard())
        return false;
      data = decoded.toStdString();
      pending.open(sequence);
      pending.add(format, data);
      pending.close();
      return true;
    }
    return false;
  }

  bool bridge(const Message &msg, Message &reply)
  {
    if (displayFd >= 0 || !msg.extra.isEmpty())
      return false;
    const bool pipe = msg.op == Op::Import || msg.op == Op::Export;
    if (pipe != bool(msg.right))
      return false;
    const auto format = static_cast<Format>(msg.args[0]);
    if (pipe && format != Format::Text && format != Format::Bitmap)
      return false;
    const auto limit = access.clipboard();
    auto &result = reply.args[0];
    switch (msg.op) {
    case Op::ClearSelection:
      if (!snapshot) {
        pending.clear();
        transferTimeout.setRemainingTime(3000);
        result = importing = limit > 0;
      }
      break;
    case Op::Import:
      if (limit && importing && !transferTimeout.hasExpired() && !pending.safeToShare()) {
        result = pipeTransfer(msg.right.get(), format, true, limit);
        if (!result || !pending.safeToShare())
          cancelSend();
      }
      break;
    case Op::Export:
      if (limit && !valid.hasExpired())
        result = pipeTransfer(msg.right.get(), format, false, limit);
      // Clipboard managers can request an item before a user pastes it.
      // Report the first completed write only, never individual pastes.
      if (result && !std::exchange(supplied, true))
        LOG_INFO("Supplied the clipboard item to the desktop portal");
      break;
    case Op::Commit:
      if (importing)
        result = commit();
      break;
    case Op::Formats:
      if (limit && !valid.hasExpired() && received.safeToShare()) {
        received.open(0);
        for (auto type : {Format::Text, Format::Bitmap})
          if (received.has(type))
            result |= 1 << static_cast<int>(type);
        received.close();
      }
      break;
    default:
      return false;
    }
    return true;
  }
#endif
  explicit Selections(Link &link) : link(link)
  {
  }
};
} // namespace

bool clipboardWorker(bool primary, Link &link)
{
  signal(SIGPIPE, SIG_IGN);
  Selections state(link);
  const int localLimit = clipboardLimit();
#if WINAPI_XWINDOWS
  if (localLimit && !platform::isWayland() && !state.openDisplay())
    return false;
#endif
#ifdef HAVE_LIBPORTAL_CLIPBOARD
  QImageReader::setAllocationLimit(maxSelection / (1024 * 1024));
#endif
  if (!restrictFiles(Role::Clipboard) || !restrictCalls(Role::Clipboard))
    return false;
  if (!Message(Op::Ready).send(link.requests))
    return false;
  for (;;) {
    if (state.active && !state.access.clipboard())
      state.reset();
    if (state.active)
      state.expire();
#if WINAPI_XWINDOWS
    if (!state.drain())
      return false;
#endif
    pollfd sources[]{
        {link.requests.fd(), POLLIN, 0}, {portal().requests.fd(), POLLIN, 0}, {state.displayFd, POLLIN, 0}
    };
    int count = poll(sources, 3, 200);
    if (count < 0 && errno == EINTR)
      continue;
    if (count < 0 || (sources[2].revents & (POLLERR | POLLHUP | POLLNVAL)))
      return false;
    for (int i = 0; i < 2; ++i) {
      if (!sources[i].revents)
        continue;
      auto &channel = i ? portal().requests : link.requests;
      Message msg;
      if (!msg.read(channel, 0, true))
        return false;
      Message reply(msg.op);
#if WINAPI_XWINDOWS
      if (i && msg.op == Op::Capture && state.display && !msg.right && msg.extra.isEmpty()) {
        reply.args[0] = state.capture();
      } else
#endif
          if (i) {
#ifdef HAVE_LIBPORTAL_CLIPBOARD
        if (!state.bridge(msg, reply))
          return false;
#else
        return false;
#endif
      } else if (msg.op == Op::Finish) {
        return !msg.right;
      } else if (msg.op == Op::Peers) {
        state.reset();
        if (msg.right || !state.access.update(msg, primary))
          return false;
        reply.args[0] = std::min(localLimit, state.access.clipboard());
        state.active = reply.args[0] > 0;
#if WINAPI_XWINDOWS
        if (state.active && state.display)
          state.selection = std::make_unique<XWindowsClipboard>(state.display, state.window, kClipboardClipboard);
#endif
      } else if (!state.control(msg, reply))
        return false;
      if (!reply.send(channel))
        return false;
    }
  }
}
} // namespace deskflow::desktop
