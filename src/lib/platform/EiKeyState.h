/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2024 Synergy App Ltd
 * SPDX-FileCopyrightText: (C) 2022 Red Hat, Inc.
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#pragma once

#include "deskflow/KeyState.h"
#include "platform/EiComputer.h"

#include <map>
#include <memory>
#include <xkbcommon/xkbcommon.h>

struct xkb_context;
struct xkb_keymap;
struct xkb_state;

namespace deskflow {

/// A key state for Ei
class EiKeyState : public KeyState
{
public:
  EiKeyState(EiComputer *computer, IEventQueue *events);
  ~EiKeyState() override;

  void init(int fd, std::size_t len);
  void initDefaultKeymap();

  // IKeyState overrides
  bool fakeCtrlAltDel() override;
  KeyModifierMask pollActiveModifiers() const override;
  std::int32_t pollActiveGroup() const override;
  void pollPressedKeys(KeyButtonSet &pressedKeys) const override;
  KeyID mapKeyFromKeyval(std::uint32_t keyval, bool baseSymbol = false) const;
  void updateXkbState(std::uint32_t keyval, bool isPressed);
  void updateCaptureModifiers(
      xkb_mod_mask_t depressed, xkb_mod_mask_t latched, xkb_mod_mask_t locked, xkb_layout_index_t group
  );
  void updateLockedModifiers(xkb_mod_mask_t lockedMods);
  void sendCapturedKey(void *target, KeyButton button, KeyID key, bool pressed);
  // Record a shortcut and return whether its modifiers were freshly pressed.
  bool consumeShortcutModifiers(KeyModifierMask mask);
  void endCapture(void *target);
  bool hasHeldKeys() const;
  void clearStaleModifiers() override;

protected:
  // KeyState overrides
  void getKeyMap(KeyMap &keyMap) override;
  void fakeKey(const Keystroke &keystroke) override;

private:
  std::uint32_t convertModMask(xkb_mod_mask_t xkbModMaskIn, bool mapMod2ToNumLock = false) const;
  void assignGeneratedModifiers(std::uint32_t keycode, KeyMap::KeyItem &item);

  EiComputer *m_computer = nullptr;

  xkb_context *m_xkb = nullptr;
  xkb_keymap *m_xkbKeymap = nullptr;
  xkb_state *m_xkbState = nullptr;
  // Once EIS supplies masks, keep key transitions and serialized masks
  // in separate XKB states. XKB tracks physical key counts only in the former.
  std::unique_ptr<xkb_state, decltype(&xkb_state_unref)> m_physicalKeys{nullptr, xkb_state_unref};
  std::map<KeyButton, KeyID> m_capturedKeys;
  KeyModifierMask m_reportedModifiers = 0;
  KeyModifierMask m_shortcutModifiers = 0;
  KeyModifierMask m_freshModifiers = 0;
  bool m_workspaceShortcut = false;
};

} // namespace deskflow
