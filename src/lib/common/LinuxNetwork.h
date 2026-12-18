// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include "LanPolicy.h"

class QProcess;

namespace deskflow::lan {

// Called before creating the application or any worker threads.
bool metadataOnly(int argc, char **argv);
bool initialize(bool core);
bool active();
void configureCore(QProcess &process);
const std::optional<Policy> &policy();
QString checkAccess(bool server, const QString &hosts);
int listenSocket(const sockaddr *local);
int connectSocket(const sockaddr *peer);
bool approvedConnection(int fd, const sockaddr *expected, sockaddr_storage *address);
int acceptSocket(int queue, sockaddr_storage *address);

} // namespace deskflow::lan
