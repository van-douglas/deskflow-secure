// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

namespace deskflow::identity {
inline constexpr auto service = "org.deskflow.Identity1";
inline constexpr auto path = "/org/deskflow/Identity1";
inline constexpr auto get = "GetIdentity";
inline constexpr auto open = "OpenIdentity";
inline constexpr auto rotate = "RotateIdentity";
inline constexpr auto authorizeUse = "org.deskflow.network.use-identity";
inline constexpr auto authorizeRotation = "org.deskflow.network.rotate-identity";
} // namespace deskflow::identity
