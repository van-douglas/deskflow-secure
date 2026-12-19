// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

// Storage for platforms without the Linux system service and GTK test doubles.
#include "PairingRequest.h"
#include "common/Settings.h"

namespace deskflow::gui {

void changePairing(
    QObject *, bool clients, const QString &digest, const PeerPermissions &grant, const QByteArray &revision,
    std::function<void(QString)> done
)
{
  PeerTrust db;
  if (!loadPairings(clients, db) || db.revision() != revision)
    return done("Pairings changed. Reopen the dialog and try again.");
  const auto path = (clients ? Settings::tlsTrustedClientsDb() : Settings::tlsTrustedServersDb()) + ".paired.json";
  const auto *previous = db.lookup(digest, {});
  if (grant.identity.empty() && !previous)
    return done("This pairing is no longer available.");
  if (previous && (grant.identity.empty() || previous->identity == grant.identity))
    db.revoke(digest);
  if ((!grant.identity.empty() && !db.pair(digest, grant)) || !db.save(path))
    return done("Check the pairing file and the computer name.");
  done({});
}

} // namespace deskflow::gui
