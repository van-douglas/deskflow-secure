/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Chris Rizzitello <sithlord48@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include <QTest>

class SecureUtilsTests : public QObject
{
  Q_OBJECT
private Q_SLOTS:
  void privateKeyPermissions();
  void handshake_data();
  void handshake();
  void pairAndRevoke();
#ifndef Q_OS_LINUX
  void systemIdentity();
#endif
  void checkHex();
  void checkArt();
};
