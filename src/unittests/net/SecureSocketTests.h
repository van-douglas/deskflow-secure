// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#pragma once
#include "arch/Arch.h"
#include "base/Log.h"
#include "deskflow/ipc/CoreIpcServer.h"
#include <QTest>

class SecureSocketTests : public QObject
{
  Q_OBJECT
private Q_SLOTS:
  void initTestCase()
  {
    m_arch.init();
  }
  void loopback_data();
  void loopback();

private:
  Arch m_arch;
  Log m_log;
  deskflow::core::ipc::CoreIpcServer m_ipc{nullptr};
};
