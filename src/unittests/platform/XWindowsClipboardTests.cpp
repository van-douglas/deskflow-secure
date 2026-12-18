/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Chris Rizzitello <sithlord48@gmail.com>
 * SPDX-FileCopyrightText: (C) 2012 - 2016 Synergy App Ltd
 * SPDX-FileCopyrightText: (C) 2011 Nick Bolton
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "XWindowsClipboardTests.h"

#include "platform/XWindowsClipboard.h"
#include "platform/XWindowsUtil.h"

#include <memory>

class TestXWindowsClipboard : public XWindowsClipboard
{
public:
  class TestCICCCMGetClipboard : public CICCCMGetClipboard
  {
  public:
    TestCICCCMGetClipboard() : CICCCMGetClipboard(None, None, None)
    {
    }
  };
};

void XWindowsClipboardTests::defaultCtor()
{
  TestXWindowsClipboard::TestCICCCMGetClipboard clipboard;
  QCOMPARE(None, clipboard.error());
}

void XWindowsClipboardTests::selectionOwnership()
{
  // Taking ownership replaces the user's selection on a real display.
  if (qEnvironmentVariable("DESKFLOW_TEST_ISOLATED_X11") != "1")
    QSKIP("Requires a private X11 display");

  std::unique_ptr<Display, decltype(&XCloseDisplay)> display(XOpenDisplay(nullptr), XCloseDisplay);
  QVERIFY(display);
  auto *dpy = display.get();
  const auto window = XCreateSimpleWindow(dpy, DefaultRootWindow(dpy), 0, 0, 1, 1, 0, 0, 0);
  XWindowsClipboard clipboard(dpy, window, kClipboardSelection);

  // The X server ignores an ownership request older than the current selection.
  const auto now = XWindowsUtil::getCurrentTime(dpy, window);
  XSetSelectionOwner(dpy, clipboard.getSelection(), DefaultRootWindow(dpy), now);
  QVERIFY(clipboard.open(now - 1));
  QVERIFY(!clipboard.empty());
  clipboard.close();
  QCOMPARE(XGetSelectionOwner(dpy, clipboard.getSelection()), DefaultRootWindow(dpy));

  QVERIFY(clipboard.open(CurrentTime));
  QVERIFY(clipboard.empty());
  QCOMPARE(XGetSelectionOwner(dpy, clipboard.getSelection()), window);
  clipboard.add(IClipboard::Format::Text, "first");
  QVERIFY(clipboard.has(IClipboard::Format::Text));
  QCOMPARE(clipboard.get(IClipboard::Format::Text), "first");
  clipboard.add(IClipboard::Format::Text, "second");
  QCOMPARE(clipboard.get(IClipboard::Format::Text), "second");
  clipboard.close();
}

QTEST_MAIN(XWindowsClipboardTests)
