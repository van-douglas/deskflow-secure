// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include "LanPolicy.h"

#include <functional>

class QProcess;

namespace deskflow::lan {

// Called before creating the application or any worker threads. Portal registration,
// when needed, runs after network isolation and before disabling dumpability.
bool metadataOnly(int argc, char **argv);
bool initialize(bool core, const std::function<void()> &registerPortal = {});
bool active();
void configureCore(QProcess &process, int control = -1);
const std::optional<Policy> &policy();
QString checkAccess(bool server, const QString &hosts);
int listenSocket(const sockaddr *local);
int connectSocket(const sockaddr *peer);
bool approvedConnection(int fd, const sockaddr *expected, sockaddr_storage *address);
int acceptSocket(int queue, sockaddr_storage *address);

} // namespace deskflow::lan
