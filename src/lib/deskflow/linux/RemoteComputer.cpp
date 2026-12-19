// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Desktop.h"
#include "Protocol.h"
#include "base/IEventQueue.h"
#include "base/Log.h"
#include "base/SensitiveData.h"
#include "deskflow/Clipboard.h"
#include "deskflow/IPlatformComputer.h"
#include <QScopeGuard>
#include <cstring>
#include <poll.h>
#include <thread>

namespace deskflow::desktop {
namespace {
using Args = std::array<int32_t, 4>;

Message invoke(Op operation, Args args = {}, QByteArray extra = {})
{
  return input().call(Message(operation, args, std::move(extra)));
}

class RemoteComputer final : public IPlatformComputer
{
public:
  RemoteComputer(bool primary, IEventQueue *events)
      : IPlatformComputer(events),
        m_primary(primary),
        m_events(events),
        m_reader([this](std::stop_token stop) { readEvents(stop); })
  {
  }

  ~RemoteComputer() override
  {
    m_reader.request_stop();
    m_reader.join();
    setDesktopPeers({}, 0);
  }

  void *getEventTarget() const override
  {
    return const_cast<RemoteComputer *>(this);
  }
  bool isPrimary() const override
  {
    return m_primary;
  }
  std::string getSecureInputApp() const override
  {
    return {};
  }
  void enable() override
  {
    invoke(Op::Enable);
  }
  void disable() override
  {
    invoke(Op::Disable);
  }
  void enter() override
  {
    invoke(Op::Enter);
  }
  bool canLeave() override
  {
    return invoke(Op::CanLeave).args[0];
  }
  void leave() override
  {
    invoke(Op::Leave);
  }
  void getShape(int32_t &x, int32_t &y, int32_t &w, int32_t &h) const override
  {
    const auto result = invoke(Op::Shape).args;
    x = result[0];
    y = result[1];
    w = result[2];
    h = result[3];
  }
  void getCursorPos(int32_t &x, int32_t &y) const override
  {
    const auto result = invoke(Op::Position).args;
    x = result[0];
    y = result[1];
  }
  void getCursorCenter(int32_t &x, int32_t &y) const override
  {
    const auto result = invoke(Op::Center).args;
    x = result[0];
    y = result[1];
  }
  uint32_t activeSides() override
  {
    return invoke(Op::Sides).args[0];
  }
  void reconfigure(uint32_t sides) override
  {
    invoke(Op::Reconfigure, {int(sides)});
  }
  void warpCursor(int32_t x, int32_t y) override
  {
    invoke(Op::Warp, {x, y});
  }
  uint32_t registerHotKey(KeyID key, KeyModifierMask mask) override
  {
    return invoke(Op::Hotkey, {int(key), int(mask)}).args[0];
  }
  void unregisterHotKey(uint32_t id) override
  {
    invoke(Op::Unregister, {int(id)});
  }
  void fakeInputBegin() override
  {
    invoke(Op::Begin);
  }
  void fakeInputEnd() override
  {
    invoke(Op::End);
  }
  int32_t getJumpZoneSize() const override
  {
    return invoke(Op::JumpSize).args[0];
  }
  bool isAnyMouseButtonDown(uint32_t &id) const override
  {
    const auto result = invoke(Op::Buttons).args;
    id = result[1];
    return result[0];
  }
  void fakeMouseButton(ButtonID id, bool down) override
  {
    invoke(Op::Button, {id, down});
  }
  void fakeMouseMove(int32_t x, int32_t y) override
  {
    invoke(Op::Move, {x, y});
  }
  void fakeMouseRelativeMove(int32_t x, int32_t y) const override
  {
    invoke(Op::Relative, {x, y});
  }
  void fakeMouseWheel(ScrollDelta delta) const override
  {
    invoke(Op::Wheel, {delta.x, delta.y});
  }
  void updateKeyMap() override
  {
    invoke(Op::Map);
  }
  void updateKeyState() override
  {
    invoke(Op::State);
  }
  void setHalfDuplexMask(KeyModifierMask mask) override
  {
    invoke(Op::Duplex, {int(mask)});
  }
  void fakeKeyDown(KeyID key, KeyModifierMask mask, KeyButton button, const std::string &lang) override
  {
    invoke(Op::KeyDown, {int(key), int(mask), button, 1}, QByteArray::fromStdString(lang));
  }
  bool fakeKeyRepeat(KeyID key, KeyModifierMask mask, int32_t count, KeyButton button, const std::string &lang) override
  {
    return invoke(Op::Repeat, {int(key), int(mask), button, count}, QByteArray::fromStdString(lang)).args[0];
  }
  bool fakeKeyUp(KeyButton button) override
  {
    return invoke(Op::KeyUp, {button}).args[0];
  }
  void fakeAllKeysUp() override
  {
    invoke(Op::Release);
  }
  void clearStaleModifiers() override
  {
    invoke(Op::Clear);
  }
  bool fakeCtrlAltDel() override
  {
    return false;
  }
  bool fakeMediaKey(KeyID) override
  {
    return false;
  }
  bool isKeyDown(KeyButton button) const override
  {
    return invoke(Op::KeyPressed, {button}).args[0];
  }
  KeyModifierMask getActiveModifiers() const override
  {
    return invoke(Op::Modifiers).args[0];
  }
  KeyModifierMask pollActiveModifiers() const override
  {
    return invoke(Op::PollModifiers).args[0];
  }
  int32_t pollActiveGroup() const override
  {
    return invoke(Op::Group).args[0];
  }
  void pollPressedKeys(KeyButtonSet &pressed) const override
  {
    const auto buttons = invoke(Op::Pressed).extra;
    for (qsizetype i = 0; i + 2 <= buttons.size(); i += 2) {
      KeyButton button;
      memcpy(&button, buttons.constData() + i, 2);
      pressed.insert(button);
    }
  }
  void openScreensaver(bool notify) override
  {
    invoke(Op::OpenSaver, {notify});
  }
  void closeScreensaver() override
  {
    invoke(Op::CloseSaver);
  }
  void screensaver(bool active) override
  {
    invoke(Op::Saver, {active});
  }
  void resetOptions() override
  {
    invoke(Op::Reset);
  }
  void setOptions(const OptionsList &options) override
  {
    invoke(
        Op::Options, {}, QByteArray(reinterpret_cast<const char *>(options.data()), options.size() * sizeof(uint32_t))
    );
  }
  void setSequenceNumber(uint32_t seq) override
  {
    invoke(Op::Sequence, {int(seq)});
    selection().call(Message(Op::Sequence, {int(seq)}));
  }
  void setDesktopPeers(const std::string &pins, size_t bytes) override
  {
    const auto limit = static_cast<int>(std::min<size_t>(bytes, maxSelection));
    const auto data = QByteArray::fromStdString(pins);
    m_limit = selection().call(Message(Op::Peers, {limit}, data)).args[0];
    invoke(Op::Peers, {m_limit}, data);
  }
  void checkClipboards() override
  {
  }
  bool getClipboard(ClipboardID id, IClipboard *out) const override
  {
    if (!m_limit || id >= kClipboardEnd || !out)
      return false;
    auto message = selection().call(Message(Op::GetSelection, {id}), true);
    std::string data;
    const auto wipe = qScopeGuard([&] { wipeString(data); });
    if (!message.right || !unseal(message.right.get(), m_limit, data))
      return false;
    IClipboard::unmarshall(out, data, message.args[0]);
    return true;
  }
  bool setClipboard(ClipboardID id, const IClipboard *contents) override
  {
    if (!m_limit || id >= kClipboardEnd) {
      if (contents)
        LOG_WARN("Clipboard item blocked by the local desktop permissions");
      return false;
    }
    Message message(contents ? Op::SetSelection : Op::Grab, {id});
    if (contents) {
      auto data = IClipboard::marshall(contents);
      const auto wipe = qScopeGuard([&] { wipeString(data); });
      if (data.size() > static_cast<size_t>(m_limit) || !(message.right = seal(data))) {
        LOG_WARN("Could not prepare the clipboard item for the clipboard worker");
        return false;
      }
    }
    const auto reply = selection().call(std::move(message));
    if (contents && !reply.args[0])
      LOG_WARN("The clipboard worker rejected the received item");
    if (reply.args[1])
      invoke(Op::Claim);
    return reply.args[0];
  }

private:
  void handleSystemEvent(const Event &) override
  {
  }
  void readEvents(std::stop_token stop)
  {
    pollfd sources[]{{input().events.fd(), POLLIN, 0}, {selection().events.fd(), POLLIN, 0}};
    while (!stop.stop_requested()) {
      int count = poll(sources, 2, 100);
      if (count < 0 && errno == EINTR)
        continue;
      if (count < 0)
        break;
      for (int i = 0; i < 2; ++i) {
        if (!sources[i].revents)
          continue;
        auto &link = i ? selection() : input();
        local::Packet packet;
        if (!link.events.receive(packet, 0) || !dispatch(packet, i == 1)) {
          link.events.stop();
          return;
        }
      }
    }
    if (!stop.stop_requested())
      input().events.stop();
  }

  bool dispatch(const local::Packet &packet, bool clipboard)
  {
    using enum EventTypes;
    const auto type = static_cast<EventTypes>(packet.type);
    Args args;
    if (packet.data.size() != sizeof(args) || clipboard != (type == ClipboardGrabbed))
      return false;
    memcpy(args.data(), packet.data.constData(), sizeof(args));
    void *data = nullptr;
    const auto [a, b, c, d] = args;
    if (!m_primary && !clipboard && type != ComputerError && type != ComputerShapeChanged && type != ComputerSuspend &&
        type != ComputerResume)
      return false;
    switch (type) {
    case KeyStateKeyDown:
    case KeyStateKeyUp:
    case KeyStateKeyRepeat:
      if (!m_primary || c < 0 || c >= s_numButtons || d <= 0 || d > 65535)
        return false;
      m_events->addEvent(Event::owned(type, this, KeyInfo::alloc(a, b, c, d)));
      return true;
    case PrimaryComputerMotionOnPrimary:
    case PrimaryComputerMotionOnSecondary:
      data = MotionInfo::alloc(a, b);
      break;
    case PrimaryComputerWheel:
      data = WheelInfo::alloc(a, b);
      break;
    case PrimaryComputerButtonDown:
    case PrimaryComputerButtonUp:
      if (a < 0 || a > 255)
        return false;
      data = ButtonInfo::alloc(a, b);
      break;
    case PrimaryComputerHotkeyDown:
    case PrimaryComputerHotkeyUp:
      data = HotKeyInfo::alloc(a);
      break;
    case ClipboardGrabbed: {
      if (a < 0 || a >= kClipboardEnd)
        return false;
      auto *info = static_cast<ClipboardInfo *>(malloc(sizeof(ClipboardInfo)));
      if (!info)
        return false;
      *info = {static_cast<ClipboardID>(a), static_cast<uint32_t>(b)};
      data = info;
      break;
    }
    case ComputerError:
    case ComputerShapeChanged:
    case ComputerSuspend:
    case ComputerResume:
    case PrimaryScreenSaverActivated:
    case PrimaryScreenSaverDeactivated:
      break;
    default:
      return false;
    }
    m_events->addEvent(Event(type, this, data));
    return true;
  }
  const bool m_primary;
  IEventQueue *m_events;
  int m_limit = 0;
  std::jthread m_reader;
};
} // namespace
IPlatformComputer *create(bool primary, IEventQueue *events)
{
  if (!healthy())
    throw std::runtime_error("desktop workers unavailable");
  return new RemoteComputer(primary, events);
}

std::string language()
{
  return invoke(Op::Language).extra.toStdString();
}
std::vector<std::string> layouts()
{
  std::vector<std::string> result;
  for (const auto &code : invoke(Op::Layouts).extra.split(','))
    if (!code.isEmpty())
      result.push_back(code.toStdString());
  return result;
}
} // namespace deskflow::desktop
