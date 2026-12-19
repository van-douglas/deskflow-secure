// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include "LanPolicy.h"

#include <functional>

namespace deskflow::lan::detail {
inline constexpr auto brokerVariable = "DESKFLOW_BROKER_FD";

struct Listener
{
  int socket = -1;
  int queue = -1;
  ~Listener()
  {
    close();
  }
  Listener() = default;
  Listener(const Listener &) = delete;
  Listener &operator=(const Listener &) = delete;
  int start(const Policy &policy);
  void forward(const Policy &policy) const;
  void close();
};

bool confine(const Policy *broker = nullptr, const std::function<void()> &registerPortal = {});
bool restrictFiles(const QByteArray &path);
int openSocket(const Policy &rules, unsigned index);
bool reply(int channel, int fd);
int receive(int channel);

} // namespace deskflow::lan::detail
