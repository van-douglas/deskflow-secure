/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2012 - 2016 Synergy App Ltd
 * SPDX-FileCopyrightText: (C) 2002 Chris Schoeneman
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "server/ClientProxy1_1.h"

#include "base/Log.h"
#include "deskflow/ProtocolUtil.h"
#include "io/IStream.h"

//
// ClientProxy1_1
//

ClientProxy1_1::ClientProxy1_1(const std::string &name, deskflow::IStream *stream, IEventQueue *events)
    : ClientProxy1_0(name, stream, events)
{
  // do nothing
}

void ClientProxy1_1::keyDown(KeyID key, KeyModifierMask mask, KeyButton button, const std::string &)
{
  if (getStream()->peerPermissions().keyboard) {
    ProtocolUtil::writef(getStream(), kMsgDKeyDown1_1, key, mask, button);
  }
}

void ClientProxy1_1::keyRepeat(KeyID key, KeyModifierMask mask, int32_t count, KeyButton button, const std::string &)
{
  if (getStream()->peerPermissions().keyboard) {
    ProtocolUtil::writef(getStream(), kMsgDKeyRepeat1_1, key, mask, count, button);
  }
}

void ClientProxy1_1::keyUp(KeyID key, KeyModifierMask mask, KeyButton button)
{
  if (getStream()->peerPermissions().keyboard) {
    ProtocolUtil::writef(getStream(), kMsgDKeyUp, key, mask, button);
  }
}
