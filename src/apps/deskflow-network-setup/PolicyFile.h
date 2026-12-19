// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include "common/NetworkSetupProtocol.h"
#include "net/PeerTrust.h"

namespace deskflow::lan::setup {

std::optional<Policy> validate(const QByteArray &request);
Result install(uid_t uid, const Policy &policy, const QByteArray &expected);

// An empty identity only removes a pairing. The service constructs the full
// replacement from the protected record and one validated change.
struct PairingChange
{
  bool clients;
  QString digest;
  PeerPermissions grant;
  QByteArray expected;

  Result prepare(uid_t uid, PeerTrust &updated, QString &prompt) const;
  Result commit(uid_t uid, const PeerTrust &updated) const;
};

} // namespace deskflow::lan::setup
