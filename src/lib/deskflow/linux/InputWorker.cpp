// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Desktop.h"
#include "Protocol.h"
#include "base/DirectionTypes.h"
#include "base/EventQueue.h"
#include "base/Log.h"
#include "common/ClipboardShortcut.h"
#include "common/PlatformInfo.h"
#include "common/Settings.h"
#include "deskflow/IPlatformComputer.h"
#include "deskflow/unix/AppUtilUnix.h"
#include <QDeadlineTimer>
#include <QScopeGuard>
#include <bitset>
#include <cstring>
#include <thread>
#ifdef HAVE_LIBPORTAL_CLIPBOARD
#include "platform/PortalClipboard.h"
#endif
#if WINAPI_LIBEI
#include "platform/EiComputer.h"
#endif
#if WINAPI_XWINDOWS
#include "platform/XWindowsComputer.h"
#endif

namespace deskflow::desktop {
namespace {
struct Task final : EventData
{
  Message request;
};

bool forward(const Event &event, const Access &access, bool primary, local::Channel &events)
{
  using enum EventTypes;
  std::array<int32_t, 4> args{};
  const auto type = event.getType();
  const auto *data = event.getData();
  switch (type) {
  case ComputerError:
  case ComputerShapeChanged:
  case ComputerResume:
  case ComputerSuspend:
    break;
  case PrimaryScreenSaverActivated:
  case PrimaryScreenSaverDeactivated:
    if (!primary || !access.pointer())
      return true;
    break;
  case KeyStateKeyDown:
  case KeyStateKeyUp:
  case KeyStateKeyRepeat: {
    if (!primary || !access.keyboard())
      return true;
    const auto &key = *static_cast<const IKeyState::KeyInfo *>(data);
    args = {int(key.m_key), int(key.m_mask), key.m_button, key.m_count};
    break;
  }
  case PrimaryComputerHotkeyDown:
  case PrimaryComputerHotkeyUp:
    if (!primary || !access.keyboard())
      return true;
    args[0] = static_cast<const IPrimaryComputer::HotKeyInfo *>(data)->m_id;
    break;
  case PrimaryComputerButtonDown:
  case PrimaryComputerButtonUp: {
    if (!primary || !access.pointer())
      return true;
    const auto &button = *static_cast<const IPrimaryComputer::ButtonInfo *>(data);
    // A mouse-only session must not reveal the local modifier state.
    args = {button.m_button, access.keyboard() ? int(button.m_mask) : 0};
    break;
  }
  case PrimaryComputerMotionOnPrimary:
  case PrimaryComputerMotionOnSecondary: {
    if (!primary || !access.pointer())
      return true;
    const auto &motion = *static_cast<const IPrimaryComputer::MotionInfo *>(data);
    args = {motion.m_x, motion.m_y};
    break;
  }
  case PrimaryComputerWheel: {
    if (!primary || !access.pointer())
      return true;
    const auto &wheel = *static_cast<const IPrimaryComputer::WheelInfo *>(data);
    args = {wheel.m_xDelta, wheel.m_yDelta};
    break;
  }
  default:
    return true;
  }
  return events.send(
      static_cast<uint32_t>(type), QByteArray(reinterpret_cast<const char *>(args.data()), sizeof(args))
  );
}

struct Controller
{
  IPlatformComputer &device;
  AppUtilUnix &util;
  const bool primary;
  Access access{};
  bool enabled = false;
  std::bitset<256> buttons{};

  uint32_t stopKey = 0;
  uint32_t sendKey = 0;
  bool sendHeld = false;
  bool connected = false;
  bool started = false;
  std::bitset<IKeyState::s_numButtons> remoteKeys{};
  QDeadlineTimer injected{};

  bool configure(const Message &request)
  {
#if WINAPI_LIBEI
    // A pending local gesture cannot follow a change in the verified peers.
    if (auto *ei = dynamic_cast<EiComputer *>(&device))
      ei->cancelPendingClipboard();
#endif
    const bool hadKeyboard = access.keyboard();
    const bool hadClipboard = access.clipboard();
    if (!access.update(request, primary))
      return false;
    if (!access.pointer()) {
      release();
      // A portal grant lasts for the whole session. Close the workers
      // when the last verified peer leaves, including on revoked trust.
      return !connected;
    }
    if (connected) {
      if (hadKeyboard != access.keyboard() || hadClipboard != bool(access.clipboard())) {
        LOG_WARN("Desktop permissions changed. Restart sharing to use the new permissions.");
        return false;
      }
      return true;
    }
    connected = true;
    if (enabled)
      startSession();
    return true;
  }

  void startSession()
  {
    if (std::exchange(started, true))
      return;
    // The client receives its peer grant before Enable initializes the
    // native key map. XGrabKey needs that map to resolve the shortcut.
    stopKey = device.registerHotKey(kKeyEscape, KeyModifierControl | KeyModifierAlt | KeyModifierShift);
    if (!stopKey)
      LOG_WARN("Emergency stop shortcut unavailable. Use Stop in the Deskflow window.");
    if (access.clipboard()) {
      const auto chord = Settings::value(Settings::Core::ClipboardShortcut).toString();
      if (clipboardShortcuts().contains(chord)) {
        const auto mask = KeyModifierControl | (chord.startsWith("Ctrl+Alt+") ? KeyModifierAlt : KeyModifierSuper);
        sendKey = device.registerHotKey(chord.back().toLower().unicode(), mask);
      }
      if (!sendKey)
        LOG_WARN("Clipboard shortcut unavailable. Choose another shortcut in Preferences.");
    }
#if WINAPI_LIBEI
    if (auto *ei = dynamic_cast<EiComputer *>(&device))
      ei->startPortal(access.keyboard(), access.clipboard(), sendKey);
#endif
  }

  bool localShortcut(const Event &event, EventQueue &queue)
  {
    const bool down = event.getType() == EventTypes::PrimaryComputerHotkeyDown;
    if (!down && event.getType() != EventTypes::PrimaryComputerHotkeyUp)
      return false;
    const auto id = static_cast<const IPrimaryComputer::HotKeyInfo *>(event.getData())->m_id;
    if (id && id == stopKey) {
      if (down) {
        input().requests.stop();
        input().events.stop();
        portal().requests.stop();
        LOG_INFO("Emergency stop requested");
        queue.addEvent(Event(EventTypes::Quit));
      }
      return true;
    }
    if (!id || id != sendKey)
      return false;
    // Reject repeats and shortcuts produced by this client's own input
    // injection. The core has no operation for requesting a local copy.
    if (std::exchange(sendHeld, down) || !down || !enabled || !access.clipboard() ||
        (!primary && (remoteKeys.any() || !injected.hasExpired())))
      return true;
    bool sent = false;
#if WINAPI_LIBEI
    if (auto *ei = dynamic_cast<EiComputer *>(&device))
      sent = ei->sendPortalClipboard();
    else
#endif
      sent = portal().call(Message(Op::Capture)).args[0];
    if (!sent)
      LOG_WARN("Clipboard item unavailable. Check permissions, copy again and press the full shortcut.");
    return true;
  }

  void release()
  {
    if (primary || !enabled)
      return;
    device.fakeAllKeysUp();
    for (size_t i = 1; i < buttons.size(); ++i)
      if (buttons.test(i))
        device.fakeMouseButton(i, false);
    buttons.reset();
  }

  bool dispatch(const Message &request, Message &reply)
  {
    using enum Op;
    const auto [a, b, c, d] = request.args;
    auto &out = reply.args;
    const auto &bytes = request.extra;
    if (!bytes.isEmpty() && request.op != Peers && request.op != KeyDown && request.op != Repeat &&
        request.op != Options)
      return false;

    switch (request.op) {
    case Peers:
      return configure(request);
    case Enable:
      if (!primary && !access.pointer())
        break;
      if (!enabled) {
        if (connected)
          startSession();
        device.enable();
        enabled = true;
      }
      break;
    case Disable:
      release();
      if (enabled)
        device.disable();
      enabled = false;
      break;
    case Enter:
      if (enabled && (primary || access.pointer()))
        device.enter();
      break;
    case CanLeave:
      out[0] = access.pointer() && device.canLeave();
      break;
    case Leave:
      if (enabled && (!primary || access.pointer()))
        device.leave();
      break;
    case Shape:
      device.getShape(out[0], out[1], out[2], out[3]);
      break;
    case Position:
      if (access.pointer())
        device.getCursorPos(out[0], out[1]);
      break;
    case Center:
      device.getCursorCenter(out[0], out[1]);
      break;
    case Sides:
      out[0] = device.activeSides();
      break;
    case Reconfigure: {
      using enum DirectionMask;
      constexpr int sides = int(LeftMask) | int(RightMask) | int(TopMask) | int(BottomMask);
      if (a & ~sides)
        return false;
      device.reconfigure(a);
      break;
    }
    case Warp:
      if (primary && access.pointer())
        device.warpCursor(a, b);
      break;
    case Hotkey:
      if (primary)
        out[0] = device.registerHotKey(a, b);
      break;
    case Unregister:
      if (primary && uint32_t(a) != stopKey && uint32_t(a) != sendKey)
        device.unregisterHotKey(a);
      break;
    case Begin:
      if (access.pointer())
        device.fakeInputBegin();
      break;
    case End:
      if (access.pointer())
        device.fakeInputEnd();
      break;
    case JumpSize:
      out[0] = device.getJumpZoneSize();
      break;
    case Buttons: {
      uint32_t button = 0;
      out[0] = access.pointer() && device.isAnyMouseButtonDown(button);
      out[1] = button;
      break;
    }
    case Move:
    case Relative:
    case Button:
    case Wheel:
      if (primary)
        return false;
      if (!enabled || !access.pointer())
        break;
      if (request.op == Move)
        device.fakeMouseMove(a, b);
      if (request.op == Relative)
        device.fakeMouseRelativeMove(a, b);
      if (request.op == Wheel) {
        if (a < -32768 || a > 32767 || b < -32768 || b > 32767)
          return false;
        device.fakeMouseWheel({static_cast<int16_t>(a), static_cast<int16_t>(b)});
      }
      if (request.op == Button) {
        if (a < 1 || a > 255 || (b != 0 && b != 1))
          return false;
        device.fakeMouseButton(a, b);
        buttons.set(a, b);
      }
      break;
    case Map:
      device.updateKeyMap();
      break;
    case State:
      device.updateKeyState();
      break;
    case Duplex:
      device.setHalfDuplexMask(a);
      break;
    case KeyDown:
    case Repeat:
      if (primary || c < 0 || c >= IKeyState::s_numButtons || d < 1 || d > 65535 || bytes.size() > 32 ||
          bytes.contains('\0'))
        return false;
      if (enabled && access.keyboard()) {
        remoteKeys.set(c);
        injected.setRemainingTime(500);
        if (request.op == Repeat)
          out[0] = device.fakeKeyRepeat(a, b, d, c, bytes.toStdString());
        else
          device.fakeKeyDown(a, b, c, bytes.toStdString());
      }
      break;
    case KeyUp:
      if (primary || a < 0 || a >= IKeyState::s_numButtons)
        return false;
      if (enabled && access.keyboard()) {
        out[0] = device.fakeKeyUp(a);
        remoteKeys.reset(a);
      }
      break;
    case Release:
      remoteKeys.reset();
      if (!primary && enabled)
        device.fakeAllKeysUp();
      break;
    case Clear:
      if (!primary && access.keyboard())
        device.clearStaleModifiers();
      break;
    case KeyPressed:
      if (a < 0 || a >= IKeyState::s_numButtons)
        return false;
      out[0] = access.keyboard() && device.isKeyDown(a);
      break;
    case Modifiers:
      if (access.keyboard())
        out[0] = device.getActiveModifiers();
      break;
    case PollModifiers:
      if (access.keyboard())
        out[0] = device.pollActiveModifiers();
      break;
    case Group:
      if (access.keyboard())
        out[0] = device.pollActiveGroup();
      break;
    case Pressed:
      if (access.keyboard()) {
        IKeyState::KeyButtonSet keys;
        device.pollPressedKeys(keys);
        for (const auto key : keys)
          reply.extra.append(reinterpret_cast<const char *>(&key), sizeof(key));
      }
      break;
    case OpenSaver:
      device.openScreensaver(a);
      break;
    case CloseSaver:
      device.closeScreensaver();
      break;
    case Saver:
      if (!primary && access.pointer())
        device.screensaver(a);
      break;
    case Reset:
      device.resetOptions();
      break;
    case Options: {
      if (bytes.size() % (2 * sizeof(uint32_t)))
        return false;
      OptionsList options(bytes.size() / sizeof(uint32_t));
      if (!bytes.isEmpty())
        memcpy(options.data(), bytes.constData(), bytes.size());
      device.setOptions(options);
      break;
    }
    case Sequence:
      device.setSequenceNumber(a);
      break;
    case Language:
      if (access.keyboard())
        reply.extra = QByteArray::fromStdString(util.getCurrentLanguageCode());
      break;
    case Layouts: {
      QByteArrayList layouts;
      for (const auto &code : util.getKeyboardLayoutList())
        layouts.append(QByteArray::fromStdString(code));
      reply.extra = layouts.join(',');
      break;
    }
    case Claim:
#if WINAPI_LIBEI
      if (access.clipboard()) {
        if (auto *ei = dynamic_cast<EiComputer *>(&device))
          ei->claimPortalClipboard();
      }
#endif
      break;
    default:
      return false;
    }
    return true;
  }
};
} // namespace

bool inputWorker(bool primary, Link &link)
{
  clipboardLimit();
  EventQueue queue;
  AppUtilUnix util(&queue);
  std::unique_ptr<IPlatformComputer> computer;
  if (platform::isWayland()) {
#ifdef HAVE_LIBPORTAL_CLIPBOARD
    PortalClipboard::transfer = [](PortalClipboard::Action action, int format, int fd) {
      using enum PortalClipboard::Action;
      Op op;
      switch (action) {
      case Clear:
        op = Op::ClearSelection;
        break;
      case Import:
        op = Op::Import;
        break;
      case Export:
        op = Op::Export;
        break;
      case Commit:
        op = Op::Commit;
        break;
      case Formats:
        op = Op::Formats;
        break;
      default:
        return 0;
      }
      return portal().call(Message(op, {format}, {}, local::Fd(fd))).args[0];
    };
#endif
#if WINAPI_LIBEI
    computer = std::make_unique<EiComputer>(primary, &queue, true, true);
#endif
  } else {
#if WINAPI_XWINDOWS
    computer = std::make_unique<XWindowsComputer>(
        qPrintable(Settings::value(Settings::Core::Display).toString()), primary, &queue
    );
#endif
  }
  if (!computer)
    return false;
  Controller controller{*computer, util, primary};
  auto quit = [&] { queue.addEvent(Event(EventTypes::Quit)); };
  std::atomic_bool pending = false;
  queue.addHandler(EventTypes::Unknown, computer->getEventTarget(), [&](const Event &event) {
    if (event.getType() == EventTypes::ComputerSuspend || event.getType() == EventTypes::PrimaryScreenSaverActivated) {
      quit();
      return;
    }
    if (!controller.localShortcut(event, queue) && !forward(event, controller.access, primary, link.events))
      quit();
  });
  queue.addHandler(EventTypes::DesktopRequest, &link, [&](const Event &event) {
    const auto &request = static_cast<Task *>(event.getDataObject())->request;
    Message reply(request.op);
    if (!controller.dispatch(request, reply)) {
      quit();
      return;
    }
    pending = false;
    if (!reply.send(link.requests))
      quit();
  });
  if (!Message(Op::Ready).send(link.requests))
    return false;

  // All native calls and grants are serialized on the display event thread.
  std::jthread reader([&] {
    for (;;) {
      auto task = std::make_unique<Task>();
      if (!task->request.read(link.requests) || task->request.op == Op::Finish || pending.exchange(true))
        break;
      queue.addEvent(Event(EventTypes::DesktopRequest, &link, static_cast<EventData *>(task.release())));
    }
    quit();
  });
  const auto wake = qScopeGuard([&] { link.requests.stop(); });
  const auto result = queue.loop();
  controller.release();
  if (controller.enabled)
    computer->disable();
  return result == 0;
}
} // namespace deskflow::desktop
