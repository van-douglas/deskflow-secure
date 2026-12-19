// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include <string>
#include <vector>

class IPlatformComputer;
class IEventQueue;
namespace deskflow::desktop {
enum class Role
{
  Core,
  Input,
  Clipboard,
  Failure
};
bool restrictFiles(Role role);
bool restrictCalls(Role role);
Role prepare();
bool start(bool primary);
bool healthy();
void finish();
int runWorker(Role role, bool primary);
IPlatformComputer *create(bool primary, IEventQueue *events);
bool isolated();
int clipboardLimit();
std::string language();
std::vector<std::string> layouts();
} // namespace deskflow::desktop
