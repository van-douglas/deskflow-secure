/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#pragma once

#include <QString>

namespace deskflow::ipcSecurity {

constexpr int kMaxClients = 8;
constexpr int kMaxFrameBytes = 16 * 1024;
constexpr int kMaxQueuedBytes = 256 * 1024;
constexpr int kFrameTimeoutMs = 5000;

QString endpoint(const QString &name);
bool authorizedClient(qintptr descriptor, bool daemon);
bool authorizedServer(qintptr descriptor, bool daemon, qint64 expectedPid);
#ifdef Q_OS_WIN
bool privilegedProcess();
bool privilegedClient(qintptr descriptor);
bool trustedServiceSettings(const QString &path);
#endif
bool validFrame(const QByteArray &frame);

} // namespace deskflow::ipcSecurity
