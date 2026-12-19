// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include "net/PeerTrust.h"
#include <functional>

class QObject;

namespace deskflow::gui {

// Empty identity means forget. An empty error means the change was confirmed.
void changePairing(
    QObject *context, bool clients, const QString &digest, const PeerPermissions &grant, const QByteArray &revision,
    std::function<void(QString)> done
);

} // namespace deskflow::gui
