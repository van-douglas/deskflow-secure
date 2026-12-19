// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Desktop.h"
#include "Protocol.h"
#include "base/EventTypes.h"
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
#ifdef HAVE_LIBPORTAL_CLIPBOARD
#include "platform/PortalClipboard.h"
#include <QImageReader>
#endif
#if WINAPI_XWINDOWS
#include "platform/XWindowsClipboard.h"
#include "platform/XWindowsUtil.h"
#include <X11/extensions/Xfixes.h>
#endif

namespace deskflow::desktop {
namespace {
using Format = IClipboard::Format;
struct Selections
{
  Link &link;
  Access access{};
  uint32_t sequence = 0;
  Clipboard cache;
  bool importing = false;
  bool active = false;
  QDeadlineTimer valid[kClipboardEnd];
  QDeadlineTimer transferTimeout;
  std::array<bool, kClipboardEnd> timed{};
  void expire()
  {
    if (importing && transferTimeout.hasExpired()) {
      importing = false;
      cache.clear();
    }
    for (ClipboardID id = 0; id < kClipboardEnd; ++id) {
      if (!timed[id] || !valid[id].hasExpired())
        continue;
      timed[id] = false;
      if (id == kClipboardClipboard && displayFd < 0 && !importing)
        cache.clear();
#if WINAPI_XWINDOWS
      if (display && selections[id]) {
        auto atom = selections[id]->getSelection();
        if (XGetSelectionOwner(display, atom) == window) {
          XSetSelectionOwner(display, atom, None, CurrentTime);
          selections[id]->lost(CurrentTime);
        }
      }
#endif
    }
  }
  bool notify(ClipboardID id)
  {
    timed[id] = true;
    valid[id].setRemainingTime(60000);
    std::array<int32_t, 4> args{id, int(sequence)};
    return link.events.send(
        static_cast<uint32_t>(EventTypes::ClipboardGrabbed),
        QByteArray(reinterpret_cast<const char *>(args.data()), sizeof(args))
    );
  }

  int displayFd = -1;
#if WINAPI_XWINDOWS
  Display *display = nullptr;
  Window window = 0;
  int fixes = -1;
  std::unique_ptr<XWindowsClipboard> selections[kClipboardEnd];
  bool openDisplay()
  {
    auto name = Settings::value(Settings::Core::Display).toString().toLocal8Bit();
    display = XOpenDisplay(name.isEmpty() ? nullptr : name.constData());
    if (!display)
      return false;
    int error;
    if (!XFixesQueryExtension(display, &fixes, &error))
      fixes = -1;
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
      if (!access.clipboard())
        continue;
      for (ClipboardID id = 0; id < kClipboardEnd; ++id) {
        auto &selection = selections[id];
        if (!selection)
          continue;
        const auto &request = event.xselectionrequest;
        if (event.type == SelectionRequest && !valid[id].hasExpired() && request.selection == selection->getSelection())
          selection->addRequest(request.owner, request.requestor, request.target, request.time, request.property);
        if (event.type == SelectionClear && event.xselectionclear.selection == selection->getSelection()) {
          selection->lost(event.xselectionclear.time);
          if (fixes < 0 && !notify(id))
            return false;
        }
        if (fixes >= 0 && event.type == fixes + XFixesSelectionNotify) {
          const auto *change = reinterpret_cast<XFixesSelectionNotifyEvent *>(&event);
          if (change->selection == selection->getSelection() && change->owner && change->owner != window &&
              XGetSelectionOwner(display, change->selection) == change->owner && !notify(id))
            return false;
        }
        if (event.type == PropertyNotify && !valid[id].hasExpired() && event.xproperty.state == PropertyDelete)
          selection->processRequest(event.xproperty.window, event.xproperty.time, event.xproperty.atom);
        if (event.type == DestroyNotify)
          selection->destroyRequest(event.xdestroywindow.window);
      }
    }
    return true;
  }
#endif
  void reset()
  {
    active = false;
    timed.fill(false);
    for (auto &deadline : valid)
      deadline = QDeadlineTimer();
    importing = false;
    cache.clear();
#if WINAPI_XWINDOWS
    for (auto &selection : selections) {
      if (!selection)
        continue;
      const auto atom = selection->getSelection();
      if (fixes >= 0)
        XFixesSelectSelectionInput(display, window, atom, 0);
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
    if (!limit || (displayFd < 0 && id != kClipboardClipboard))
      return true;

    IClipboard *target = &cache;
    IClipboard::Time now = sequence;
#if WINAPI_XWINDOWS
    if (display) {
      target = selections[id].get();
      now = XWindowsUtil::getCurrentTime(display, window);
    }
#endif
    if (msg.op == Op::Grab) {
      importing = false;
      cache.clear();
      timed[id] = true;
      valid[id].setRemainingTime(60000);
      if (displayFd >= 0 && target->open(now)) {
        reply.args[0] = target->empty();
        target->close();
      }
      return true;
    }
    Clipboard temp;
    std::string data;
    const auto wipe = qScopeGuard([&] { wipeString(data); });
    if (msg.op == Op::GetSelection) {
      if (valid[id].hasExpired() || importing || !IClipboard::copy(&temp, target, now) || !temp.safeToShare())
        return true;
      data = temp.marshall();
      if (data.size() <= size_t(limit) && access.clipboard()) {
        reply.args[0] = temp.getTime();
        reply.right = seal(data);
      }
      return true;
    }

    if (!unseal(msg.right.get(), limit, data))
      return false;
    temp.unmarshall(data, now);
    auto canonical = temp.marshall();
    const auto scrub = qScopeGuard([&] { wipeString(canonical); });
    if (canonical != data || !temp.safeToShare() || !access.clipboard())
      return true;
    importing = false;
    timed[id] = true;
    valid[id].setRemainingTime(60000);
    reply.args[0] = IClipboard::copy(target, &temp, now);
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
      cache.open(0);
      if (cache.has(format))
        data = cache.get(format);
      cache.close();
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
      cache.open(sequence);
      cache.add(format, data);
      cache.close();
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
      cache.clear();
      transferTimeout.setRemainingTime(2000);
      result = importing = limit > 0;
      break;
    case Op::Import:
    case Op::Export:
      if (limit && importing == (msg.op == Op::Import) &&
          (importing ? !transferTimeout.hasExpired() : !valid[0].hasExpired()))
        result = pipeTransfer(msg.right.get(), format, importing, limit);
      break;
    case Op::Commit: {
      if (!importing)
        break;
      importing = false;
      auto contents = cache.marshall();
      const auto wipe = qScopeGuard([&] { wipeString(contents); });
      if (transferTimeout.hasExpired() || contents.size() > size_t(limit) || !cache.safeToShare())
        cache.clear();
      else
        result = notify(kClipboardClipboard);
      break;
    }
    case Op::Formats:
      if (!importing && limit && !valid[0].hasExpired() && cache.safeToShare()) {
        cache.open(0);
        for (auto type : {Format::Text, Format::Bitmap})
          if (cache.has(type))
            result |= 1 << static_cast<int>(type);
        cache.close();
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
#if WINAPI_XWINDOWS
  if (!platform::isWayland() && !state.openDisplay())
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
        reply.args[0] = state.access.clipboard();
        state.active = reply.args[0] > 0;
#if WINAPI_XWINDOWS
        if (state.active && state.display)
          for (ClipboardID id = 0; id < kClipboardEnd; ++id) {
            state.selections[id] = std::make_unique<XWindowsClipboard>(state.display, state.window, id);
            // Observe new local copies only after a grant. Do not export an
            // existing selection just because a peer connected.
            if (state.fixes >= 0)
              XFixesSelectSelectionInput(
                  state.display, state.window, state.selections[id]->getSelection(), XFixesSetSelectionOwnerNotifyMask
              );
          }
#endif
      } else if (!state.control(msg, reply))
        return false;
      if (!reply.send(channel))
        return false;
    }
  }
}
} // namespace deskflow::desktop
