/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "EiKeyStateTests.h"

#include "base/EventQueue.h"
#include "deskflow/AppUtil.h"
#include "deskflow/KeyTypes.h"
#include "platform/EiKeyState.h"

#include <QByteArray>
#include <QTemporaryFile>

#include <cstdint>
#ifdef HAVE_LIBEIS
#include <libeis.h>
#include <memory>
#endif

namespace {
class TestAppUtil : public AppUtil
{
public:
  int run() override
  {
    return 0;
  }

  std::vector<std::string> getKeyboardLayoutList() override
  {
    return {"en"};
  }

  std::string getCurrentLanguageCode() override
  {
    return "en";
  }
};

const char TestKeymap[] = R"XKB(xkb_keymap {
xkb_keycodes "test" {
    minimum = 8;
    maximum = 255;
    <LCTL> = 37;
    <AC01> = 38;
    <AB03> = 54;
    <LFSH> = 50;
    <NMLK> = 77;
};
xkb_types "test" {
    type "ONE_LEVEL" {
        modifiers = none;
        level_name[Level1] = "Any";
    };
};
xkb_compat "test" {
    interpret Control_L+AnyOfOrNone(all) {
        action = SetMods(modifiers=Control);
    };
    interpret Shift_L+AnyOfOrNone(all) {
        action = SetMods(modifiers=Shift);
    };
    interpret Num_Lock+AnyOfOrNone(all) {
        action = LockMods(modifiers=Mod2);
    };
};
xkb_symbols "test" {
    key <LCTL> { [ Control_L ] };
    key <AC01> { [ a ] };
    key <AB03> { [ c ] };
    modifier_map Control { <LCTL> };
    key <LFSH> { [ Shift_L ] };
    key <NMLK> { [ Num_Lock ] };
    modifier_map Shift { <LFSH> };
    modifier_map Mod2 { <NMLK> };
};
};)XKB";

class RecordedKeys : public deskflow::EiKeyState
{
public:
  explicit RecordedKeys(EventQueue &queue) : EiKeyState(nullptr, &queue)
  {
  }

  void sendKeyEvent(void *, bool press, bool repeat, KeyID id, KeyModifierMask mask, int32_t, KeyButton button) override
  {
    keys.push_back({press, repeat, id, mask, button});
  }

  struct CapturedKey
  {
    bool pressed;
    bool repeat;
    KeyID id;
    KeyModifierMask mask;
    KeyButton button;
  };
  std::vector<CapturedKey> keys;
  std::vector<int> injected;

protected:
  void fakeKey(const Keystroke &stroke) override
  {
    if (stroke.m_type != Keystroke::KeyType::Button)
      return;
    const auto &key = stroke.m_data.m_button;
    injected.push_back(key.m_press ? key.m_button : -key.m_button);
    updateXkbState(key.m_button + 8, key.m_press);
  }
};

// XKB keycodes for TestKeymap.
constexpr KeyButton LeftCtrlKeycode = 37;
constexpr KeyButton AKeycode = 38;
constexpr xkb_mod_mask_t XkbControl = 1u << 2;
constexpr std::uint32_t LeftShiftKeycode = 50;
constexpr std::uint32_t NumLockKeycode = 77;
} // namespace

void EiKeyStateTests::initTestCase()
{
  m_arch.init();
  m_log.setFilter(LogLevel::Level::Verbose);
}

void EiKeyStateTests::clearStaleModifiers_shiftDownAndNumLockOn_shiftClearedAndNumLockPreserved()
{
  TestAppUtil appUtil;
  EventQueue eventQueue;
  deskflow::EiKeyState keyState(nullptr, &eventQueue);

  QTemporaryFile keymapFile;
  QVERIFY(keymapFile.open());
  const QByteArray keymapData = QByteArray::fromRawData(TestKeymap, sizeof(TestKeymap) - 1);
  QCOMPARE(keymapFile.write(keymapData), keymapData.size());
  QVERIFY(keymapFile.flush());
  keyState.init(keymapFile.handle(), keymapFile.size());

  keyState.updateXkbState(LeftShiftKeycode, true);
  keyState.updateXkbState(NumLockKeycode, true);
  keyState.updateXkbState(NumLockKeycode, false);

  QVERIFY((keyState.pollActiveModifiers() & KeyModifierShift) != 0);
  QVERIFY((keyState.pollActiveModifiers() & KeyModifierNumLock) != 0);

  keyState.clearStaleModifiers();

  QVERIFY((keyState.pollActiveModifiers() & KeyModifierShift) == 0);
  QVERIFY((keyState.pollActiveModifiers() & KeyModifierNumLock) != 0);
}

void EiKeyStateTests::updateLockedModifiers_compositorLockState_numLockFollowsCompositor()
{
  // Real modifier Mod2 is index 4 (Shift, Lock, Control, Mod1, Mod2, ...).
  constexpr std::uint32_t xkbMod2Mask = 1 << 4;

  TestAppUtil appUtil;
  EventQueue eventQueue;
  deskflow::EiKeyState keyState(nullptr, &eventQueue);

  QTemporaryFile keymapFile;
  QVERIFY(keymapFile.open());
  const QByteArray keymapData = QByteArray::fromRawData(TestKeymap, sizeof(TestKeymap) - 1);
  QCOMPARE(keymapFile.write(keymapData), keymapData.size());
  QVERIFY(keymapFile.flush());
  keyState.init(keymapFile.handle(), keymapFile.size());

  keyState.updateXkbState(LeftShiftKeycode, true);
  QVERIFY((keyState.pollActiveModifiers() & KeyModifierNumLock) == 0);

  // NumLock toggled on locally, reported by the compositor
  keyState.updateLockedModifiers(xkbMod2Mask);
  QVERIFY((keyState.pollActiveModifiers() & KeyModifierNumLock) != 0);
  QVERIFY((keyState.pollActiveModifiers() & KeyModifierShift) != 0);

  keyState.clearStaleModifiers();
  QVERIFY((keyState.pollActiveModifiers() & KeyModifierNumLock) != 0);

  // NumLock toggled off locally
  keyState.updateLockedModifiers(0);
  QVERIFY((keyState.pollActiveModifiers() & KeyModifierNumLock) == 0);
}

void EiKeyStateTests::captureModifiersWithoutKeyDown()
{
  TestAppUtil appUtil;
  EventQueue queue;
  RecordedKeys server(queue);
  RecordedKeys client(queue);
  QTemporaryFile file;
  QVERIFY(file.open());
  QCOMPARE(file.write(TestKeymap, sizeof(TestKeymap) - 1), sizeof(TestKeymap) - 1);
  QVERIFY(file.flush());
  for (auto *keyboard : {&server, &client}) {
    keyboard->init(file.handle(), file.size());
    keyboard->updateKeyMap();
    keyboard->updateKeyState();
  }

  // Ctrl was already depressed before capture. No Ctrl key event follows.
  server.updateCaptureModifiers(XkbControl, 0, 0, 0);
  server.updateKeyState();
  server.updateXkbState(AKeycode, true);
  server.sendCapturedKey(nullptr, AKeycode, server.mapKeyFromKeyval(AKeycode), true);
  QCOMPARE(server.keys.size(), 1u);
  const auto &a = server.keys.front();
  QCOMPARE(a.mask, KeyModifierControl);
  client.fakeKeyDown(a.id, a.mask, a.button, "");
  QVERIFY(client.fakeKeyUp(a.button));
  // Linux input codes are XKB codes minus eight.
  QCOMPARE(client.injected, (std::vector<int>{29, 30, -29, -30}));
  QVERIFY(!client.hasHeldKeys());

  server.updateCaptureModifiers(0, XkbControl, 0, 0);
  QCOMPARE(server.pollActiveModifiers(), KeyModifierControl);
  server.updateCaptureModifiers(0, 0, 0, 0);
  QCOMPARE(server.pollActiveModifiers(), 0u);
}

void EiKeyStateTests::physicalCtrlBetweenModifierReports()
{
  TestAppUtil appUtil;
  EventQueue queue;
  RecordedKeys server(queue);
  server.updateCaptureModifiers(0, 0, 0, 0);
  server.updateXkbState(LeftCtrlKeycode, true);
  server.updateXkbState(AKeycode, true);
  server.sendCapturedKey(nullptr, AKeycode, 'a', true);
  QCOMPARE(server.keys.back().mask, KeyModifierControl);
  server.updateXkbState(AKeycode, false);
  server.sendCapturedKey(nullptr, AKeycode, 'a', false);
  server.updateXkbState(LeftCtrlKeycode, false);
  QCOMPARE(server.pollActiveModifiers(), 0u);

  // A local Shift transition must not clear Ctrl reported at the edge.
  server.updateCaptureModifiers(XkbControl, 0, 0, 0);
  server.updateXkbState(LeftShiftKeycode, true);
  QCOMPARE(server.pollActiveModifiers(), KeyModifierControl | KeyModifierShift);
  server.updateXkbState(LeftShiftKeycode, false);
  QCOMPARE(server.pollActiveModifiers(), KeyModifierControl);
  server.updateCaptureModifiers(0, 0, 0, 0);
  QCOMPARE(server.pollActiveModifiers(), 0u);
}

void EiKeyStateTests::ctrlHeldAcrossEmptyModifierReport()
{
  TestAppUtil appUtil;
  EventQueue queue;
  RecordedKeys server(queue);
  RecordedKeys client(queue);
  QTemporaryFile file;
  QVERIFY(file.open());
  QCOMPARE(file.write(TestKeymap, sizeof(TestKeymap) - 1), sizeof(TestKeymap) - 1);
  QVERIFY(file.flush());
  server.init(file.handle(), file.size());
  client.init(file.handle(), file.size());
  client.updateKeyMap();
  client.updateKeyState();

  constexpr KeyButton cKeycode = 54;
  auto relay = [&](KeyButton button, bool pressed) {
    const auto key = server.mapKeyFromKeyval(button);
    server.updateXkbState(button, pressed);
    server.sendCapturedKey(nullptr, button, key, pressed);
    const auto &event = server.keys.back();
    if (event.pressed)
      client.fakeKeyDown(event.id, event.mask, event.button, "");
    else
      client.fakeKeyUp(event.button);
  };

  relay(LeftCtrlKeycode, true);
  // The screen transition can be processed after capture has already begun.
  server.updateKeyState();
  QCOMPARE(server.pollActiveModifiers(), KeyModifierControl);
  server.updateCaptureModifiers(0, 0, 0, 0);
  relay(cKeycode, true);
  relay(cKeycode, false);
  relay(LeftCtrlKeycode, false);
  relay(cKeycode, true);
  relay(cKeycode, false);
  QCOMPARE(client.injected, (std::vector<int>{29, 46, -46, -29, 46, -46}));
  QCOMPARE(server.pollActiveModifiers(), 0u);
  QVERIFY(!client.hasHeldKeys());
}

void EiKeyStateTests::workspaceSwitchMissingModifierRelease_data()
{
  QTest::addColumn<bool>("missingCtrl");
  QTest::addColumn<bool>("missingAlt");
  QTest::newRow("normal") << false << false;
  QTest::newRow("Ctrl") << true << false;
  QTest::newRow("Alt") << false << true;
  QTest::newRow("both") << true << true;
}

void EiKeyStateTests::workspaceSwitchMissingModifierRelease()
{
  QFETCH(bool, missingCtrl);
  QFETCH(bool, missingAlt);
  TestAppUtil appUtil;
  EventQueue queue;
  RecordedKeys server(queue);
  constexpr KeyButton alt = 64;
  constexpr KeyButton right = 114;
  constexpr KeyButton v = 55;
  constexpr xkb_mod_mask_t xkbAlt = 1u << 3;
  auto relay = [&](KeyButton button, KeyID id, bool pressed) {
    server.updateXkbState(button, pressed);
    server.sendCapturedKey(nullptr, button, id, pressed);
  };

  server.updateCaptureModifiers(0, 0, 0, 0);
  relay(LeftCtrlKeycode, kKeyControl_L, true);
  server.updateCaptureModifiers(XkbControl, 0, 0, 0);
  relay(alt, kKeyAlt_L, true);
  server.updateCaptureModifiers(XkbControl | xkbAlt, 0, 0, 0);
  relay(right, kKeyRight, true);
  relay(right, kKeyRight, false);
  // Switching workspaces is not itself a release. A repeated shortcut with
  // both modifiers held must still reach the client.
  server.updateCaptureModifiers(XkbControl | xkbAlt, 0, 0, 0);
  relay(right, kKeyRight, true);
  QCOMPARE(server.keys.back().mask, KeyModifierControl | KeyModifierAlt);
  relay(right, kKeyRight, false);

  // The compositor reports the release but the individual key-up may be
  // lost as focus changes. Keep Ctrl until its own report arrives.
  if (!missingAlt)
    relay(alt, kKeyAlt_L, false);
  server.updateCaptureModifiers(XkbControl, 0, 0, 0);
  QCOMPARE(server.pollActiveModifiers(), KeyModifierControl);
  if (!missingCtrl)
    relay(LeftCtrlKeycode, kKeyControl_L, false);
  server.updateCaptureModifiers(0, 0, 0, 0);
  QVERIFY(!server.hasHeldKeys());
  QCOMPARE(server.keys.size(), 8u);
  QCOMPARE(server.keys[6].button, alt);
  QVERIFY(!server.keys[6].pressed);
  QCOMPARE(server.keys[7].button, LeftCtrlKeycode);
  QVERIFY(!server.keys[7].pressed);

  // Late releases must not duplicate events or turn Ctrl+V into Ctrl+Alt+V.
  if (missingAlt)
    relay(alt, kKeyAlt_L, false);
  if (missingCtrl)
    relay(LeftCtrlKeycode, kKeyControl_L, false);
  QCOMPARE(server.keys.size(), 8u);
  relay(LeftCtrlKeycode, kKeyControl_L, true);
  relay(v, 'v', true);
  QCOMPARE(server.keys.back().mask, KeyModifierControl);
  relay(v, 'v', false);
  relay(LeftCtrlKeycode, kKeyControl_L, false);
  QVERIFY(!server.hasHeldKeys());
}

void EiKeyStateTests::workspaceSwitchWithoutReports_data()
{
  QTest::addColumn<bool>("lostAlt");
  QTest::addColumn<bool>("arrowFirst");
  QTest::newRow("lost Alt") << true << true;
  QTest::newRow("lost Ctrl") << false << true;
  QTest::newRow("lost Alt, arrow last") << true << false;
  QTest::newRow("lost Ctrl, arrow last") << false << false;
}

void EiKeyStateTests::workspaceSwitchWithoutReports()
{
  QFETCH(bool, lostAlt);
  QFETCH(bool, arrowFirst);
  TestAppUtil appUtil;
  EventQueue queue;
  RecordedKeys server(queue);
  constexpr KeyButton alt = 64;
  constexpr KeyButton right = 114;
  constexpr KeyButton left = 113;
  constexpr KeyButton rightCtrl = 105;
  auto relay = [&](KeyButton button, KeyID id, bool pressed) {
    server.updateXkbState(button, pressed);
    server.sendCapturedKey(nullptr, button, id, pressed);
  };

  // GNOME can send a stream of key events without any modifier reports.
  relay(LeftCtrlKeycode, kKeyControl_L, true);
  relay(alt, kKeyAlt_L, true);
  relay(right, kKeyRight, true);
  relay(right, kKeyRight, false);
  relay(left, kKeyLeft, true);
  QCOMPARE(server.keys.size(), 5u);
  QCOMPARE(server.keys.back().mask, KeyModifierControl | KeyModifierAlt);
  if (arrowFirst)
    relay(left, kKeyLeft, false);
  if (lostAlt)
    relay(LeftCtrlKeycode, kKeyControl_L, false);
  else
    relay(alt, kKeyAlt_L, false);
  if (!arrowFirst) {
    QCOMPARE(server.keys.size(), 6u);
    relay(left, kKeyLeft, false);
  }
  QVERIFY(!server.hasHeldKeys());
  QCOMPARE(server.pollActiveModifiers(), 0u);
  QCOMPARE(server.keys.size(), 8u);
  QCOMPARE(server.keys.back().button, lostAlt ? alt : LeftCtrlKeycode);
  QVERIFY(!server.keys.back().pressed);

  // Even a late release during a new shortcut must not clear the other Ctrl.
  relay(rightCtrl, kKeyControl_R, true);
  if (lostAlt)
    relay(alt, kKeyAlt_L, false);
  else
    relay(LeftCtrlKeycode, kKeyControl_L, false);
  relay(AKeycode, 'a', true);
  QCOMPARE(server.keys.size(), 10u);
  QCOMPARE(server.keys.back().mask, KeyModifierControl);
  relay(AKeycode, 'a', false);
  relay(rightCtrl, kKeyControl_R, false);
  QVERIFY(!server.hasHeldKeys());
}

void EiKeyStateTests::workspaceSwitchPreservesOtherShortcuts()
{
  TestAppUtil appUtil;
  EventQueue queue;
  RecordedKeys server(queue);
  constexpr KeyButton alt = 64;
  constexpr KeyButton right = 114;
  auto relay = [&](KeyButton button, KeyID id, bool pressed) {
    server.updateXkbState(button, pressed);
    server.sendCapturedKey(nullptr, button, id, pressed);
  };

  // Ctrl+Right and Ctrl+Alt+letter must leave deliberately held Ctrl alone.
  relay(LeftCtrlKeycode, kKeyControl_L, true);
  relay(right, kKeyRight, true);
  relay(right, kKeyRight, false);
  QCOMPARE(server.pollActiveModifiers(), KeyModifierControl);
  relay(alt, kKeyAlt_L, true);
  relay(AKeycode, 'a', true);
  relay(AKeycode, 'a', false);
  relay(alt, kKeyAlt_L, false);
  QCOMPARE(server.pollActiveModifiers(), KeyModifierControl);
  relay(LeftCtrlKeycode, kKeyControl_L, false);

  // A single compositor report can account for both releases.
  server.updateCaptureModifiers(0, 0, 0, 0);
  relay(LeftCtrlKeycode, kKeyControl_L, true);
  relay(alt, kKeyAlt_L, true);
  server.updateCaptureModifiers(XkbControl | (1u << 3), 0, 0, 0);
  relay(right, kKeyRight, true);
  relay(right, kKeyRight, false);
  server.updateCaptureModifiers(0, 0, 0, 0);
  QVERIFY(!server.hasHeldKeys());
  QCOMPARE(server.pollActiveModifiers(), 0u);
  QCOMPARE(server.keys.size(), 14u);
}

void EiKeyStateTests::capturedClipboardNeedsFreshModifiers()
{
  TestAppUtil appUtil;
  EventQueue queue;
  RecordedKeys server(queue);
  constexpr KeyButton alt = 64;
  constexpr KeyButton right = 114;
  constexpr auto chord = KeyModifierControl | KeyModifierAlt;
  constexpr xkb_mod_mask_t xkbAlt = 1u << 3;

  auto press = [&](KeyButton button, KeyID key) {
    server.updateXkbState(button, true);
    server.sendCapturedKey(nullptr, button, key, true);
  };
  auto pressChord = [&] {
    press(LeftCtrlKeycode, kKeyControl_L);
    press(alt, kKeyAlt_L);
    QCOMPARE(server.pollActiveModifiers(), chord);
  };

  // A snapshot alone, or carrying modifiers over a workspace switch,
  // must not authorize sending even if no release report ever arrives.
  server.updateCaptureModifiers(XkbControl | xkbAlt, 0, 0, 0);
  QVERIFY(!server.consumeShortcutModifiers(chord));
  server.endCapture(nullptr);
  pressChord();
  press(right, kKeyRight);
  server.updateXkbState(right, false);
  server.sendCapturedKey(nullptr, right, kKeyRight, false);
  QVERIFY(!server.consumeShortcutModifiers(chord));
  server.endCapture(nullptr);

  // A contradictory report before the letter disqualifies this gesture.
  pressChord();
  server.updateCaptureModifiers(XkbControl, 0, 0, 0);
  QVERIFY(!server.consumeShortcutModifiers(chord));
  server.endCapture(nullptr);

  pressChord();
  server.updateCaptureModifiers(XkbControl | xkbAlt, 0, 0, 0);
  QVERIFY(server.consumeShortcutModifiers(chord));
  QVERIFY(!server.consumeShortcutModifiers(chord));
  server.endCapture(nullptr);
  constexpr KeyButton super = 133;
  press(super, kKeySuper_L);
  press(LeftCtrlKeycode, kKeyControl_L);
  QVERIFY(server.consumeShortcutModifiers(KeyModifierControl | KeyModifierSuper));
}

void EiKeyStateTests::captureInterruptedWithKeysDown()
{
  TestAppUtil appUtil;
  EventQueue queue;
  RecordedKeys server(queue);
  server.updateCaptureModifiers(XkbControl, 0, 0, 0);
  server.sendCapturedKey(nullptr, LeftCtrlKeycode, kKeyControl_L, true);
  server.sendCapturedKey(nullptr, 58, 'm', true);
  QVERIFY(server.hasHeldKeys());
  server.endCapture(nullptr);
  server.endCapture(nullptr);
  // A late release and a second pause must not send more releases.
  server.sendCapturedKey(nullptr, 58, 'm', false);
  QCOMPARE(server.keys.size(), 4u);
  QVERIFY(!server.keys[2].pressed);
  QVERIFY(!server.keys[3].pressed);
  QCOMPARE(server.keys[3].id, KeyID('m'));
  QVERIFY(!server.hasHeldKeys());
  QCOMPARE(server.pollActiveModifiers(), 0u);
  server.sendCapturedKey(nullptr, 58, 'm', true);
  QVERIFY(!server.keys.back().repeat);
  QCOMPARE(server.keys.back().mask, 0u);
}

void EiKeyStateTests::releaseMatchesPhysicalPress()
{
  TestAppUtil appUtil;
  EventQueue queue;
  RecordedKeys server(queue);
  server.sendCapturedKey(nullptr, 38, 'a', true);
  server.sendCapturedKey(nullptr, 40, 'a', true);
  server.sendCapturedKey(nullptr, 38, 'A', true);
  server.sendCapturedKey(nullptr, 38, kKeyNone, false);
  QCOMPARE(server.keys.size(), 4u);
  QVERIFY(!server.keys[1].repeat);
  QVERIFY(server.keys[2].repeat);
  QCOMPARE(server.keys.back().id, KeyID('a'));
  QVERIFY(!server.keys.back().pressed);
  IKeyState::KeyButtonSet held;
  server.pollPressedKeys(held);
  QCOMPARE(held, (IKeyState::KeyButtonSet{40}));
  server.endCapture(nullptr);
  QCOMPARE(server.keys.back().button, 40);
}

void EiKeyStateTests::heldShortcutRemainsActiveUntilRelease()
{
  TestAppUtil appUtil;
  EventQueue queue;
  RecordedKeys client(queue);
  client.updateKeyMap();
  client.updateKeyState();
  client.fakeKeyDown(kKeyControl_L, KeyModifierControl, LeftCtrlKeycode, "");
  QVERIFY(client.hasHeldKeys());
  client.fakeKeyDown('a', KeyModifierControl, AKeycode, "");
  QVERIFY(client.fakeKeyUp(AKeycode));
  QVERIFY(client.hasHeldKeys());
  QVERIFY(client.fakeKeyUp(LeftCtrlKeycode));
  QVERIFY(!client.hasHeldKeys());
}

#ifdef HAVE_LIBEIS
void EiKeyStateTests::clientKeyboardPauseAndLeave()
{
  TestAppUtil appUtil;
  EventQueue queue;
  std::unique_ptr<eis, decltype(&eis_unref)> server(eis_new(nullptr), eis_unref);
  std::unique_ptr<eis_device, decltype(&eis_device_unref)> keyboard(nullptr, eis_device_unref);
  QVERIFY(server);
  QCOMPARE(eis_setup_backend_fd(server.get()), 0);
  QTemporaryFile file;
  QVERIFY(file.open());
  QCOMPARE(file.write(TestKeymap, sizeof(TestKeymap)), sizeof(TestKeymap));
  QVERIFY(file.flush());

  // Use a private socket pair and defer opening the actual desktop portal.
  deskflow::EiComputer client(false, &queue, true, true);
  deskflow::EiComputer::EiConnectInfo info{eis_backend_fd_add_client(server.get())};
  QVERIFY(info.m_fd >= 0);
  QVERIFY(queue.dispatchEvent(Event(EventTypes::EIConnected, client.getEventTarget(), &info)));
  std::vector<int> keys;
  auto dispatch = [&] {
    queue.dispatchEvent(Event(EventTypes::System, queue.getSystemTarget()));
    eis_dispatch(server.get());
    while (auto *event = eis_get_event(server.get())) {
      switch (eis_event_get_type(event)) {
      case EIS_EVENT_CLIENT_CONNECT: {
        auto *peer = eis_event_get_client(event);
        eis_client_connect(peer);
        auto *seat = eis_client_new_seat(peer, "test");
        eis_seat_configure_capability(seat, EIS_DEVICE_CAP_KEYBOARD);
        eis_seat_add(seat);
        eis_seat_unref(seat);
        break;
      }
      case EIS_EVENT_SEAT_BIND: {
        keyboard.reset(eis_seat_new_device(eis_event_get_seat(event)));
        eis_device_configure_type(keyboard.get(), EIS_DEVICE_TYPE_VIRTUAL);
        eis_device_configure_name(keyboard.get(), "test keyboard");
        eis_device_configure_capability(keyboard.get(), EIS_DEVICE_CAP_KEYBOARD);
        auto *keymap = eis_device_new_keymap(keyboard.get(), EIS_KEYMAP_TYPE_XKB, file.handle(), file.size());
        eis_keymap_add(keymap);
        eis_keymap_unref(keymap);
        eis_device_add(keyboard.get());
        eis_device_resume(keyboard.get());
        break;
      }
      case EIS_EVENT_KEYBOARD_KEY: {
        const auto code = static_cast<int>(eis_event_keyboard_get_key(event));
        keys.push_back(eis_event_keyboard_get_key_is_press(event) ? code : -code);
        break;
      }
      default:
        break;
      }
      eis_event_unref(event);
    }
  };

  QTRY_VERIFY_WITH_TIMEOUT((dispatch(), keyboard != nullptr), 1000);
  dispatch();
  client.enter();
  client.fakeKeyDown('a', 0, AKeycode, "");
  client.fakeKeyUp(AKeycode);
  dispatch();
  QCOMPARE(keys, (std::vector<int>{30, -30}));

  // Ctrl arrives while the keyboard is unavailable. On resume, the next
  // letter must be modified even though no Ctrl press reached the compositor.
  eis_device_pause(keyboard.get());
  dispatch();
  client.fakeKeyDown(kKeyControl_L, KeyModifierControl, LeftCtrlKeycode, "");
  dispatch();
  eis_device_resume(keyboard.get());
  dispatch();
  client.fakeKeyDown('a', KeyModifierControl, AKeycode, "");
  client.fakeKeyUp(AKeycode);
  client.fakeKeyUp(LeftCtrlKeycode);
  dispatch();
  QCOMPARE(keys, (std::vector<int>{30, -30, 29, 30, -29, -30}));

  // Leave after the logical key map was cleared. The compositor still needs
  // the actual Ctrl release before emulation stops.
  client.fakeKeyDown(kKeyControl_L, KeyModifierControl, LeftCtrlKeycode, "");
  client.updateKeyState();
  client.leave();
  client.enter();
  client.fakeKeyDown('a', 0, AKeycode, "");
  client.fakeKeyUp(AKeycode);
  client.leave();
  dispatch();
  QCOMPARE(keys, (std::vector<int>{30, -30, 29, 30, -29, -30, 29, -29, 30, -30}));
}
#endif

QTEST_MAIN(EiKeyStateTests)
