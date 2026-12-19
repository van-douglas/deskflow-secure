// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "PeerTrust.h"
#include "common/Settings.h"
#ifdef Q_OS_LINUX
#include <unistd.h>
#endif

namespace deskflow {

bool loadPairings(bool clients, PeerTrust &db)
{
#ifdef Q_OS_LINUX
  return db.readSystem(clients, geteuid());
#else
  return db.load((clients ? Settings::tlsTrustedClientsDb() : Settings::tlsTrustedServersDb()) + ".paired.json");
#endif
}

} // namespace deskflow
