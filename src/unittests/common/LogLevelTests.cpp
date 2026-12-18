/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Chris Rizzitello <sithlord48@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "LogLevelTests.h"

#include "common/LogLevel.h"

void LogLevelTests::checkLogLevels_Valid()
{
  QCOMPARE(LogLevel::fromOption(QStringLiteral("Fatal")), LogLevel::Level::Fatal);
  QCOMPARE(LogLevel::fromOption(QStringLiteral("erRor")), LogLevel::Level::Error);
  QCOMPARE(LogLevel::fromOption(QStringLiteral("wArning")), LogLevel::Level::Warning);
  QCOMPARE(LogLevel::fromOption(QStringLiteral("info")), LogLevel::Level::Info);
  QCOMPARE(LogLevel::fromOption("deBug"), LogLevel::Level::Debug);
  QCOMPARE(LogLevel::fromOption("vERBOse"), LogLevel::Level::Verbose);
}

void LogLevelTests::checkLogLevels_Invalid()
{
  QCOMPARE(LogLevel::fromOption({}), LogLevel::Level::Info);
  QCOMPARE(LogLevel::fromOption(QStringLiteral("INVALID")), LogLevel::Level::Info);
  QCOMPARE(LogLevel::fromOption(QStringLiteral("deBug3")), LogLevel::Level::Info);
  QCOMPARE(LogLevel::fromOption(QStringLiteral("infomatic")), LogLevel::Level::Info);
  QCOMPARE(LogLevel::fromOption(QStringLiteral("warn")), LogLevel::Level::Info);
}

void LogLevelTests::integerLevels()
{
  const auto options = LogLevel::logLevelOptions();
  const auto names = LogLevel::logLevelNames();
  QCOMPARE(options.size(), names.size());
  const int count = static_cast<int>(options.size());
  for (int level = 0; level < count; ++level) {
    QCOMPARE(LogLevel::toOption(level), options.at(level));
    QCOMPARE(LogLevel::toString(level), names.at(level));
  }
  for (int level : {-1, count, count + 1}) {
    QVERIFY(LogLevel::toOption(level).isEmpty());
    QVERIFY(LogLevel::toString(level).isEmpty());
  }
}

QTEST_MAIN(LogLevelTests)
