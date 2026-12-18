// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include "common/NetworkSetupProtocol.h"

namespace deskflow::lan::setup {

std::optional<Policy> validate(const QByteArray &request);
Result install(uid_t uid, const Policy &policy, const QByteArray &expected);

} // namespace deskflow::lan::setup
