/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "EventQueueTests.h"

#include "base/EventQueue.h"

#include <QTest>

#include <memory>
#include <thread>
#include <vector>

void EventQueueTests::initTestCase()
{
  m_arch.init();
}

void EventQueueTests::dispatchEvent_noHandler_returnsFalse()
{
  EventQueue events;

  QVERIFY(!events.dispatchEvent(Event(EventTypes::ClientDisconnected, this)));
}

void EventQueueTests::dispatchEvent_noTypeHandler_dispatchesUnknownHandler()
{
  EventQueue events;
  bool fallbackCalled = false;
  events.addHandler(EventTypes::Unknown, this, [&fallbackCalled](const Event &) { fallbackCalled = true; });

  QVERIFY(events.dispatchEvent(Event(EventTypes::ClientDisconnected, this)));
  QVERIFY(fallbackCalled);
}

void EventQueueTests::dispatchEvent_handlerRemovesItself_keepsHandlerAliveUntilReturn()
{
  EventQueue events;
  auto handlerLifetime = std::make_shared<int>(1);
  std::weak_ptr<int> handlerLifetimeObserver = handlerLifetime;
  bool handlerAliveAfterRemoval = false;

  events.addHandler(
      EventTypes::ClientDisconnected, this,
      [this, &events, &handlerLifetimeObserver, &handlerAliveAfterRemoval, handlerLifetime](const Event &) {
        events.removeHandler(EventTypes::ClientDisconnected, this);
        handlerAliveAfterRemoval = handlerLifetime != nullptr && !handlerLifetimeObserver.expired();
      }
  );
  handlerLifetime.reset();

  QVERIFY(events.dispatchEvent(Event(EventTypes::ClientDisconnected, this)));
  QVERIFY(handlerAliveAfterRemoval);
  QVERIFY(handlerLifetimeObserver.expired());
}

void EventQueueTests::waitForReady_loopSignalledBeforeWait_returns()
{
  EventQueue events;
  events.addEvent(Event(EventTypes::Quit));
  events.loop();

  events.waitForReady();
}

void EventQueueTests::addEvent_duringStartup_deliversInOrder()
{
  EventQueue events;
  std::vector<EventTypes> received;
  events.addHandler(EventTypes::Unknown, this, [&](const Event &event) { received.push_back(event.getType()); });
  constexpr int count = 128;
  events.addEvent(Event(EventTypes::ClientConnected, this));
  std::thread producer([&] {
    for (int i = 0; i < count; ++i)
      events.addEvent(Event(EventTypes::ClientDisconnected, this));
    events.waitForReady();
    events.addEvent(Event(EventTypes::Quit));
  });
  events.loop();
  producer.join();
  QCOMPARE(received.size(), count + 1);
  QCOMPARE(received.front(), EventTypes::ClientConnected);
  for (size_t i = 1; i < received.size(); ++i)
    QCOMPARE(received[i], EventTypes::ClientDisconnected);
}

QTEST_MAIN(EventQueueTests)
