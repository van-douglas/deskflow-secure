// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include "common/PrivateChannel.h"
#include "net/PeerTrust.h"
#include <array>
#include <mutex>

namespace deskflow::desktop {
// Fixed-width local messages. No pointers or variable-length object streams.
// Only clipboard transfers may carry one sealed buffer or portal pipe.
enum class Op : uint32_t
{
  Start = 1,
  Ready,
  Finish,
  Peers,
  Sequence,
  Enable,
  Disable,
  Enter,
  CanLeave,
  Leave,
  Shape,
  Position,
  Center,
  Sides,
  Reconfigure,
  Warp,
  Hotkey,
  Unregister,
  Begin,
  End,
  JumpSize,
  Buttons,
  Move,
  Relative,
  Button,
  Wheel,
  Map,
  State,
  Duplex,
  KeyDown,
  KeyUp,
  Repeat,
  Release,
  Clear,
  KeyPressed,
  Modifiers,
  PollModifiers,
  Group,
  Pressed,
  OpenSaver,
  CloseSaver,
  Saver,
  Reset,
  Options,
  Language,
  Layouts,
  GetSelection,
  SetSelection,
  Grab,
  Claim,
  Import,
  Export,
  Formats,
  Capture,
  ClearSelection,
  Commit
};

struct Message
{
  Op op{};
  std::array<int32_t, 4> args{};
  QByteArray extra;
  local::Fd right;
  Message() = default;
  explicit Message(Op op, std::array<int32_t, 4> args = {}, QByteArray extra = {}, local::Fd fd = local::Fd())
      : op(op),
        args(args),
        extra(std::move(extra)),
        right(std::move(fd))
  {
  }
  bool send(local::Channel &channel) const;
  bool read(local::Channel &channel, int timeout = -1, bool allowFd = false);
};

class Access
{
public:
  bool update(const Message &message, bool primary);
  bool pointer() const
  {
    return m_pointer && m_stamp.current();
  }
  bool keyboard() const
  {
    return m_keyboard && pointer();
  }
  int clipboard() const
  {
    return m_clipboard && pointer() ? m_clipboard : 0;
  }

private:
  bool m_pointer = false, m_keyboard = false;
  int m_clipboard = 0;
  TrustStamp m_stamp;
};

struct Link
{
  local::Channel requests;
  local::Channel events;
  pid_t pid = -1;
  std::mutex lock;
  Message call(Message request, bool allowFd = false);
};

Link &input();
Link &selection();
Link &portal();
bool inputWorker(bool primary, Link &link);
bool clipboardWorker(bool primary, Link &link);

constexpr int maxSelection = 64 * 1024 * 1024;
local::Fd seal(const std::string &data);
bool unseal(int fd, int limit, std::string &data);
} // namespace deskflow::desktop
