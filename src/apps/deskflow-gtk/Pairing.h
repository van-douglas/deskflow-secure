// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#pragma once

#include "Widgets.h"
#include "net/PeerTrust.h"
#include <optional>

namespace deskflow::gtk {

AdwDialog *pairingDialog(
    const QByteArray &local, const QByteArray &remote, const QString &endpoint,
    std::function<void(std::optional<PeerPermissions>)> finished
);

} // namespace deskflow::gtk
