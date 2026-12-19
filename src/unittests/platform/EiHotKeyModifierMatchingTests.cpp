/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "EiHotKeyModifierMatchingTests.h"

#include "platform/EiComputer.h"
#if defined(HAVE_LIBPORTAL_CLIPBOARD) && defined(Q_OS_LINUX)
#include "platform/PortalClipboard.h"
#endif

namespace {
constexpr KeyModifierMask AllLockModifiers = KeyModifierCapsLock | KeyModifierNumLock | KeyModifierScrollLock;
constexpr KeyModifierMask CommandModifiers[] = {
    KeyModifierShift, KeyModifierControl, KeyModifierAlt,        KeyModifierMeta,
    KeyModifierSuper, KeyModifierAltGr,   KeyModifierLevel5Lock,
};
constexpr KeyModifierMask LockModifiers[] = {
    0,
    KeyModifierCapsLock,
    KeyModifierNumLock,
    KeyModifierScrollLock,
    KeyModifierCapsLock | KeyModifierNumLock,
    KeyModifierCapsLock | KeyModifierScrollLock,
    KeyModifierNumLock | KeyModifierScrollLock,
    AllLockModifiers,
};
} // namespace

namespace deskflow {

#if defined(HAVE_LIBPORTAL_CLIPBOARD) && defined(Q_OS_LINUX)
void EiHotKeyModifierMatchingTests::clipboardSendRequiresOneFreshAuthorization()
{
  using namespace std::chrono_literals;
  const auto now = std::chrono::steady_clock::now();
  PortalClipboard::PendingSend send;
  const char *text[] = {"text/plain", nullptr};
  QVERIFY(!send.arm(now));
  send.changed(text, false);
  QVERIFY(!send.take(now).type);
  QVERIFY(send.arm(now));
  const auto offer = send.take(now + 9s);
  QVERIFY(send.current(offer));
  QCOMPARE(offer.type->format, IClipboard::Format::Text);
  QVERIFY(!send.take(now + 9s).type);
  QVERIFY(send.arm(now));
  QVERIFY(!send.take(now + 10s).type);
}

void EiHotKeyModifierMatchingTests::clipboardSendCancelledOnChange()
{
  PortalClipboard::PendingSend send;
  const char *text[] = {"text/plain", nullptr};
  send.changed(text, false);
  QVERIFY(send.arm());
  send.changed(text, false);
  QVERIFY(!send.take().type);
  QVERIFY(send.arm());
  const auto reading = send.take();
  QVERIFY(send.current(reading));
  send.changed(text, false);
  QVERIFY(!send.current(reading));
  QVERIFY(send.arm());
  send.cancel();
  QVERIFY(!send.take().type);
  QVERIFY(send.arm());
  const auto interrupted = send.take();
  send.cancel();
  QVERIFY(!send.current(interrupted));
}

void EiHotKeyModifierMatchingTests::clipboardSendRejectsUnavailableOffers()
{
  PortalClipboard::PendingSend send;
  const char *secret[] = {"text/plain", "application/x-kde-passwordManagerHint", nullptr};
  const char *unsupported[] = {"text/uri-list", nullptr};
  const char *image[] = {"image/png", nullptr};
  send.changed(secret, false);
  QVERIFY(!send.arm());
  send.changed(unsupported, false);
  QVERIFY(!send.arm());
  send.changed(image, true);
  QVERIFY(!send.arm());
  send.changed(image, false);
  QVERIFY(send.arm());
  send.changed(nullptr, false);
  QVERIFY(!send.take().type);
  QVERIFY(!send.arm());
}
#endif

void EiHotKeyModifierMatchingTests::findByMask_lockModifiers_matchHotkey_data()
{
  QTest::addColumn<KeyModifierMask>("modifiers");
  QTest::addColumn<KeyModifierMask>("lockModifiers");

  const KeyModifierMask modifiers[] = {
      0,
      KeyModifierShift,
      KeyModifierControl,
      KeyModifierAlt,
      KeyModifierMeta,
      KeyModifierSuper,
      KeyModifierAltGr,
      KeyModifierLevel5Lock,
      KeyModifierControl | KeyModifierShift,
  };
  for (auto mask : modifiers) {
    for (auto locks : LockModifiers) {
      const auto name = QByteArray::number(mask, 16) + '/' + QByteArray::number(locks, 16);
      QTest::newRow(name.constData()) << mask << locks;
    }
  }
}

void EiHotKeyModifierMatchingTests::findByMask_lockModifiers_matchHotkey()
{
  QFETCH(KeyModifierMask, modifiers);
  QFETCH(KeyModifierMask, lockModifiers);
  EiComputer::HotKeySet hotkeys(kKeyF12);
  hotkeys.addItem({modifiers, 1});

  const auto id = hotkeys.findByMask(modifiers | lockModifiers);

  QCOMPARE(id, 1u);
}

void EiHotKeyModifierMatchingTests::findByMask_differentCommandModifiers_doNotMatch_data()
{
  QTest::addColumn<KeyModifierMask>("registeredModifiers");
  QTest::addColumn<KeyModifierMask>("eventModifiers");

  for (auto mask : CommandModifiers) {
    const auto name = QByteArray::number(mask, 16);
    QTest::newRow((name + "/missing").constData()) << mask << AllLockModifiers;
    QTest::newRow((name + "/extra").constData()) << KeyModifierMask{0} << (mask | AllLockModifiers);
  }
  QTest::newRow("different") << KeyModifierControl << (KeyModifierShift | AllLockModifiers);
}

void EiHotKeyModifierMatchingTests::findByMask_differentCommandModifiers_doNotMatch()
{
  QFETCH(KeyModifierMask, registeredModifiers);
  QFETCH(KeyModifierMask, eventModifiers);
  EiComputer::HotKeySet hotkeys(kKeyF12);
  hotkeys.addItem({registeredModifiers, 1});

  const auto id = hotkeys.findByMask(eventModifiers);

  QCOMPARE(id, 0u);
}

void EiHotKeyModifierMatchingTests::findByMask_multipleHotkeys_selectsMatchingModifiers()
{
  EiComputer::HotKeySet hotkeys(kKeyF12);
  hotkeys.addItem({0, 1});
  hotkeys.addItem({KeyModifierControl, 2});
  hotkeys.addItem({KeyModifierControl | KeyModifierShift, 3});

  const auto id = hotkeys.findByMask(KeyModifierControl | KeyModifierShift | AllLockModifiers);

  QCOMPARE(id, 3u);
}

} // namespace deskflow

QTEST_GUILESS_MAIN(deskflow::EiHotKeyModifierMatchingTests)
