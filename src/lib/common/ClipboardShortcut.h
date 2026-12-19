// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include <QStringList>

namespace deskflow {
// Both the preferences dialog and the input worker use this allowlist.
// A malformed preference must never turn an ordinary key into a send.
inline QStringList clipboardShortcuts()
{
  QStringList choices;
  for (const auto &prefix : {QStringLiteral("Ctrl+Alt+"), QStringLiteral("Ctrl+Super+")})
    for (char letter = 'A'; letter <= 'Z'; ++letter)
      choices.append(prefix + QLatin1Char(letter));
  return choices;
}
} // namespace deskflow
