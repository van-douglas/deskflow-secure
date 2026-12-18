/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2012 - 2016 Synergy App Ltd
 * SPDX-FileCopyrightText: (C) 2002 Chris Schoeneman
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "deskflow/Clipboard.h"
#include "base/Log.h"
#include "base/SensitiveData.h"

//
// Clipboard
//

Clipboard::Clipboard()
{
  open(0);
  empty();
  close();
}

Clipboard::~Clipboard()
{
  for (auto &item : m_data) {
    deskflow::wipeString(item);
  }
}

void Clipboard::clear()
{
  if (open(0)) {
    empty();
    close();
  }
}

bool Clipboard::safeToShare() const
{
  std::scoped_lock lock{m_mutex};
  bool present = false;
  for (size_t i = 0; i < std::size(m_data); ++i) {
    if (!m_added[i]) {
      continue;
    }
    present = true;
    const auto &item = m_data[i];
    if (item.find("-----BEGIN ") != std::string::npos && (item.find("PRIVATE KEY-----") != std::string::npos ||
                                                          item.find("PRIVATE KEY BLOCK-----") != std::string::npos)) {
      return false;
    }
  }
  return present;
}

bool Clipboard::empty()
{
  std::scoped_lock lock{m_mutex};
  if (!m_open) {
    LOG_WARN("cannot empty clipboard, not open");
    return false;
  }

  // clear all data
  for (int32_t index = 0; index < static_cast<int>(Format::TotalFormats); ++index) {
    deskflow::wipeString(m_data[index]);
    m_added[index] = false;
  }

  // save time
  m_timeOwned = m_time;

  // we're the owner now
  m_owner = true;

  return true;
}

void Clipboard::add(Format format, const std::string &data)
{
  std::scoped_lock lock{m_mutex};
  if (!m_open) {
    LOG_WARN("cannot add to clipboard, not open");
    return;
  }

  if (!m_owner) {
    LOG_WARN("cannot add to clipboard, no owner");
    return;
  }

  const auto formatID = static_cast<int>(format);
  deskflow::wipeString(m_data[formatID]);
  m_data[formatID] = data;
  m_added[formatID] = true;
}

bool Clipboard::open(Time time) const
{
  std::scoped_lock lock{m_mutex};
  if (m_open) {
    LOG_DEBUG("skipping clipboard open, already open");
    return true;
  }

  m_open = true;
  m_time = time;

  return true;
}

void Clipboard::close() const
{
  std::scoped_lock lock{m_mutex};
  if (!m_open) {
    LOG_WARN("clipboard is not open");
  }
  m_open = false;
}

Clipboard::Time Clipboard::getTime() const
{
  return m_timeOwned;
}

bool Clipboard::has(Format format) const
{
  std::scoped_lock lock{m_mutex};
  if (!m_open) {
    LOG_WARN("cannot check for clipboard format, not open");
    return false;
  }
  return m_added[static_cast<int>(format)];
}

std::string Clipboard::get(Format format) const
{
  std::scoped_lock lock{m_mutex};
  if (!m_open) {
    LOG_WARN("cannot get clipboard format, not open");
    return "";
  }
  return m_data[static_cast<int>(format)];
}

void Clipboard::unmarshall(const std::string &data, Time time)
{
  IClipboard::unmarshall(this, data, time);
}

std::string Clipboard::marshall() const
{
  return IClipboard::marshall(this);
}
