// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include "Widgets.h"
#include "common/NetworkSetupProtocol.h"

namespace deskflow::gtk {

using InstallReply = std::function<void(lan::setup::Result)>;
void requestInstall(const lan::Policy &policy, const QByteArray &revision, InstallReply reply);
QByteArray firewallRules(const lan::Policy &policy);
void addFirewallRow(GtkWidget *section, const lan::Policy &policy, bool server);

struct SetupBackend
{
  std::function<QList<lan::Interface>()> networks = lan::interfaces;
  std::function<void(const lan::Policy &, const QByteArray &, InstallReply)> install = requestInstall;
};

AdwDialog *networkSetup(
    bool server, std::optional<lan::Policy> current, std::function<void(const lan::Policy &)> finish,
    SetupBackend backend = {}
);

} // namespace deskflow::gtk
