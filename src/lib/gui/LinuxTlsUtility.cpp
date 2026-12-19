// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "TlsUtility.h"
#include "net/LinuxIdentity.h"

namespace deskflow::gui::TlsUtility {

bool isCertValid(const QString &)
{
  return !identity::fingerprint().isEmpty();
}

QByteArray certFingerprint(const QString &)
{
  return identity::fingerprint();
}

} // namespace deskflow::gui::TlsUtility
