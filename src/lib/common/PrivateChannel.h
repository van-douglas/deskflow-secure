// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include <QByteArray>
#include <array>
#include <cstdint>
#include <utility>
#include <unistd.h>

namespace deskflow::local {

class Fd
{
public:
  explicit Fd(int fd = -1) : m_fd(fd)
  {
  }
  Fd(const Fd &) = delete;
  Fd(Fd &&other) noexcept : m_fd(other.release())
  {
  }
  Fd &operator=(Fd other) noexcept
  {
    std::swap(m_fd, other.m_fd);
    return *this;
  }
  ~Fd()
  {
    if (m_fd >= 0)
      close(m_fd);
  }
  int get() const
  {
    return m_fd;
  }
  int release()
  {
    return std::exchange(m_fd, -1);
  }
  explicit operator bool() const
  {
    return m_fd >= 0;
  }

private:
  int m_fd;
};

inline constexpr auto controlVariable = "DESKFLOW_CONTROL_FD";
struct Pair
{
  Fd local, remote;
  bool create();
};

struct Packet
{
  uint32_t type = 0;
  QByteArray data;
  Fd descriptor;
};

// Anonymous, connected SOCK_SEQPACKET. One reader and one writer per end.
// Each direction has its own sequence space. Any error poisons the channel.
class Channel
{
public:
  static constexpr int limit = 16384;
  bool attach(Fd socket, pid_t peer);
  int fd() const
  {
    return m_socket.get();
  }
  bool alive() const;
  bool send(uint32_t type, const QByteArray &data = {}, int descriptor = -1);
  bool receive(Packet &packet, int timeoutMs = -1, bool acceptFd = false);
  bool stop() const;

private:
  Fd m_socket, m_process;
  pid_t m_peer = -1;
  uint64_t m_sent = 0, m_received = 0;
};
} // namespace deskflow::local
