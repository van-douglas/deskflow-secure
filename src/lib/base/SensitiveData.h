// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#pragma once

#include <cstddef>
#include <string>

namespace deskflow {

// Use observable stores even when the buffer will immediately be freed.
inline void wipeBytes(void *data, size_t length)
{
  auto *bytes = static_cast<volatile unsigned char *>(data);
  for (size_t i = 0; i < length; ++i) {
    bytes[i] = 0;
  }
}

inline void wipeString(std::string &data)
{
  wipeBytes(data.data(), data.size());
  data.clear();
}

} // namespace deskflow
