/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2015 - 2016 Synergy App Ltd
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "deskflow/Chunk.h"
#include "base/SensitiveData.h"

Chunk::Chunk(size_t size) : m_chunk{new char[size]}, m_capacity(size)
{
  memset(m_chunk, 0, size);
}

Chunk::~Chunk()
{
  deskflow::wipeBytes(m_chunk, m_capacity);
  delete[] m_chunk;
}
