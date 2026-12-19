// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include "LanPolicy.h"

namespace deskflow::lan::setup {
inline constexpr auto service = "org.deskflow.NetworkSetup1";
inline constexpr auto path = "/org/deskflow/NetworkSetup1";
inline constexpr auto action = "org.deskflow.network.configure";
inline constexpr auto method = "Install";
inline constexpr auto pairingMethod = "ChangePairing";
inline constexpr auto pairingAction = "org.deskflow.network.pair";

enum class Result
{
  Saved,
  NeedsApproval,
  Invalid,
  Changed,
  Denied,
  Unavailable,
  WriteFailed
};

// The wizard configures one direction at a time. Restrict the interface
// alphabet because it will be shown in the system authorization prompt.
inline bool supported(const QByteArray &device)
{
  if (device.isEmpty() || device == "lo")
    return false;
  for (char c : device) {
    if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' && c != '_' &&
        c != '.')
      return false;
  }
  return true;
}

} // namespace deskflow::lan::setup
