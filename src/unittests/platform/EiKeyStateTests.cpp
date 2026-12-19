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

QTEST_MAIN(EiKeyStateTests)
