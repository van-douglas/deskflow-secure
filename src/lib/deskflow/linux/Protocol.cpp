// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Desktop.h"
#include "Protocol.h"
#include "base/SensitiveData.h"
#include "common/Settings.h"
#include <algorithm>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <cstring>

namespace deskflow::desktop {
bool Message::send(local::Channel &channel) const
{
  QByteArray bytes(reinterpret_cast<const char *>(args.data()), sizeof(args));
  bytes += extra;
  return channel.send(static_cast<uint32_t>(op), bytes, right.get());
}

bool Message::read(local::Channel &channel, int timeout, bool allowFd)
{
  local::Packet packet;
  if (!channel.receive(packet, timeout, allowFd) || packet.data.size() < static_cast<qsizetype>(sizeof(args)))
    return false;
  op = static_cast<Op>(packet.type);
  memcpy(args.data(), packet.data.constData(), sizeof(args));
  extra = packet.data.sliced(sizeof(args));
  right = std::move(packet.descriptor);
  return true;
}

Message Link::call(Message request, bool allowFd)
{
  std::scoped_lock guard(lock);
  Message reply;
  if (!request.send(requests) || !reply.read(requests, 5000, allowFd) || reply.op != request.op) {
    requests.stop();
    return {};
  }
  const bool variable = reply.op == Op::Language || reply.op == Op::Layouts || reply.op == Op::Pressed;
  if ((!variable && !reply.extra.isEmpty()) || (reply.right && reply.op != Op::GetSelection) ||
      (reply.op == Op::Peers && (reply.args[0] < 0 || reply.args[0] > request.args[0])) ||
      (reply.op == Op::Pressed && (reply.extra.size() % 2 || reply.extra.size() > 1024)) ||
      (reply.op == Op::Language && reply.extra.size() > 32)) {
    requests.stop();
    return {};
  }
  return reply;
}

int clipboardLimit()
{
  // Each process reads the local opt-in before the clipboard sandbox
  // closes access to settings. Changes require a fresh sharing session.
  static const int limit =
      Settings::value(Settings::Server::EnableClipboard).toBool()
          ? std::clamp(Settings::value(Settings::Server::ClipboardSize).toInt(), 0, 64) * 1024 * 1024
          : 0;
  return limit;
}

bool Access::update(const Message &message, bool primary)
{
  *this = {};
  if (message.op != Op::Peers || message.args[1] || message.args[2] || message.args[3] || message.right ||
      message.extra.size() % 64 || message.extra.size() > (primary ? 128 : 1) * 64 || message.args[0] < 0 ||
      message.args[0] > maxSelection)
    return false;
  if (message.extra.isEmpty())
    return true;
  PeerTrust trust;
  if (!trust.readSystem(primary, geteuid()))
    return true; // A revocation may race a disconnect. Keep all access closed.
  m_stamp = trust.stamp();
  for (qsizetype i = 0; i < message.extra.size(); i += 64) {
    const auto it = trust.peers().constFind(QString::fromLatin1(message.extra.constData() + i, 64));
    if (it == trust.peers().cend()) {
      *this = {};
      return true;
    }
    m_pointer = true;
    m_keyboard |= it->keyboard;
    if (it->clipboard)
      m_clipboard = std::min(message.args[0], clipboardLimit());
  }
  return true;
}

local::Fd seal(const std::string &data)
{
  if (data.empty() || data.size() > maxSelection)
    return local::Fd();
  local::Fd fd(memfd_create("deskflow-transfer", MFD_CLOEXEC | MFD_ALLOW_SEALING));
  if (!fd || write(fd.get(), data.data(), data.size()) != static_cast<ssize_t>(data.size()) ||
      fcntl(fd.get(), F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_WRITE | F_SEAL_SEAL))
    return local::Fd();
  return fd;
}

bool unseal(int fd, int limit, std::string &data)
{
  constexpr int required = F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_WRITE | F_SEAL_SEAL;
  const auto seals = fcntl(fd, F_GET_SEALS);
  struct stat info{};
  if (seals < 0 || (seals & required) != required || fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_size < 4 ||
      info.st_size > std::min(limit, maxSelection))
    return false;
  data.resize(info.st_size);
  if (pread(fd, data.data(), data.size(), 0) == info.st_size)
    return true;
  wipeString(data);
  return false;
}
} // namespace deskflow::desktop
