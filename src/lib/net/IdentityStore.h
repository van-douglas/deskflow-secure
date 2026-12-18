// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#pragma once

#include <QByteArray>

namespace deskflow::identityStore {

// The account is the SHA-256 certificate fingerprint in hex. Never overwrite
// a previous identity on rotation, as the certificate commit may still fail.
bool save(const QByteArray &account, const QByteArray &pem);
QByteArray read(const QByteArray &account);

} // namespace deskflow::identityStore
