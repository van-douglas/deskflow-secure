// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "common/LinuxNetwork.h"
#include "common/Settings.h"
#include "net/PeerTrust.h"
#include <unistd.h>

// Linked only into test executables. Confined tests exercise the real files
// in a disposable mount namespace. Ordinary unit tests use a temporary home.
bool deskflow::loadPairings(bool clients, PeerTrust &db)
{
  if (lan::active())
    return db.readSystem(clients, geteuid());
  return db.load((clients ? Settings::tlsTrustedClientsDb() : Settings::tlsTrustedServersDb()) + ".paired.json");
}
