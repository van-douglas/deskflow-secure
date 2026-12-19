// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include <cstdint>

namespace deskflow::lan::setup {
class CoreVerifier
{
public:
  CoreVerifier();
  ~CoreVerifier();
  CoreVerifier(const CoreVerifier &) = delete;
  CoreVerifier &operator=(const CoreVerifier &) = delete;
  bool installed(uint32_t pid);

private:
  int m_channel = -1;
  int m_child = -1;
};
} // namespace deskflow::lan::setup
