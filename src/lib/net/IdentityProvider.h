// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include <openssl/types.h>

namespace deskflow::identity {
// Install an opaque Ed25519 key backed by a connected, session-scoped Unix
// socket. Only public material is exposed through the OpenSSL key interface.
bool attach(SSL_CTX *context, X509 *certificate, int channel);
} // namespace deskflow::identity
