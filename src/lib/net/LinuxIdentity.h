// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include <QByteArray>
#include <QString>
#include <functional>
class QObject;

namespace deskflow::identity {
QByteArray fingerprint();
void replace(QObject *context, const QByteArray &previous, std::function<void(bool)> done);
QString start(bool server);
bool available();
} // namespace deskflow::identity
