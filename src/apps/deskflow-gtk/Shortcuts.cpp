// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Window.h"

namespace deskflow::gtk {

namespace {

// Deskflow stores platform-independent Qt key numbers in its settings file.
// Translate only the key pressed while the user is recording a shortcut.
int storedKey(guint key)
{
  if (key >= GDK_KEY_F1 && key <= GDK_KEY_F35)
    return Qt::Key_F1 + static_cast<int>(key - GDK_KEY_F1);
  switch (key) {
  case GDK_KEY_Tab:
    return Qt::Key_Tab;
  case GDK_KEY_ISO_Left_Tab:
    return Qt::Key_Backtab;
  case GDK_KEY_Return:
    return Qt::Key_Return;
  case GDK_KEY_KP_Enter:
    return Qt::Key_Enter;
  case GDK_KEY_BackSpace:
    return Qt::Key_Backspace;
  case GDK_KEY_Insert:
    return Qt::Key_Insert;
  case GDK_KEY_Delete:
    return Qt::Key_Delete;
  case GDK_KEY_Home:
    return Qt::Key_Home;
  case GDK_KEY_End:
    return Qt::Key_End;
  case GDK_KEY_Page_Up:
    return Qt::Key_PageUp;
  case GDK_KEY_Page_Down:
    return Qt::Key_PageDown;
  case GDK_KEY_Left:
    return Qt::Key_Left;
  case GDK_KEY_Right:
    return Qt::Key_Right;
  case GDK_KEY_Up:
    return Qt::Key_Up;
  case GDK_KEY_Down:
    return Qt::Key_Down;
  case GDK_KEY_Pause:
    return Qt::Key_Pause;
  case GDK_KEY_Scroll_Lock:
    return Qt::Key_ScrollLock;
  case GDK_KEY_Num_Lock:
    return Qt::Key_NumLock;
  case GDK_KEY_Caps_Lock:
    return Qt::Key_CapsLock;
  default:
    const auto value = gdk_keyval_to_unicode(gdk_keyval_to_upper(key));
    return value >= 32 && value < 65536 ? static_cast<int>(value) : 0;
  }
}

struct Recording
{
  GtkWidget *button = gtk_toggle_button_new();
  std::shared_ptr<KeySequence> sequence;

  Recording(GtkWidget *section, const char *title, const KeySequence &original)
      : sequence(std::make_shared<KeySequence>(original))
  {
    auto *field = row(section, "input-keyboard-symbolic", title);
    gtk_widget_set_valign(button, GTK_ALIGN_CENTER);
    adw_action_row_add_suffix(ADW_ACTION_ROW(field), button);
    auto update = [button = button, sequence = sequence] {
      const auto display = sequence->isMouseButton() ? "Mouse " + sequence->toString() : sequence->toString();
      gtk_button_set_label(
          GTK_BUTTON(button), gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(button)) ? "Press keys…"
                              : display.isEmpty()                                     ? "Record"
                                                                                      : display.toUtf8().constData()
      );
    };
    on(button, "toggled", update);
    update();
    auto *keys = gtk_event_controller_key_new();
    gtk_event_controller_set_propagation_phase(keys, GTK_PHASE_CAPTURE);
    on<guint, guint, GdkModifierType>(
        keys, "key-pressed",
        [button = button, sequence = sequence](guint key, guint, GdkModifierType mods) -> gboolean {
          if (!gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(button)))
            return false;
          if (key != GDK_KEY_Escape) {
            KeySequence result;
            if (mods & GDK_CONTROL_MASK)
              result.appendKey(Qt::Key_Control, Qt::ControlModifier);
            if (mods & GDK_ALT_MASK)
              result.appendKey(Qt::Key_Alt, Qt::AltModifier);
            if (mods & GDK_SHIFT_MASK)
              result.appendKey(Qt::Key_Shift, Qt::ShiftModifier);
            if ((mods & GDK_META_MASK) || (mods & GDK_SUPER_MASK))
              result.appendKey(Qt::Key_Meta, Qt::MetaModifier);
            if (!result.appendKey(storedKey(key), 0) || !result.valid())
              return true;
            *sequence = result;
          }
          gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(button), false);
          return true;
        }
    );
    gtk_widget_add_controller(button, keys);
    auto *focus = gtk_event_controller_focus_new();
    on(focus, "leave", [button = button] { gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(button), false); });
    gtk_widget_add_controller(button, focus);
  }

  void addMouseButtons()
  {
    auto *menu = gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(menu), "input-mouse-symbolic");
    gtk_widget_set_tooltip_text(menu, "Use a mouse button");
    gtk_widget_set_valign(menu, GTK_ALIGN_CENTER);
    auto *popover = gtk_popover_new();
    auto *choices = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_popover_set_child(GTK_POPOVER(popover), choices);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(menu), popover);
    adw_action_row_add_suffix(ADW_ACTION_ROW(gtk_widget_get_ancestor(button, ADW_TYPE_ACTION_ROW)), menu);
    auto add = [=, button = button, sequence = sequence](const char *label, Qt::MouseButton key) {
      auto *option = gtk_button_new_with_label(label);
      gtk_widget_add_css_class(option, "flat");
      gtk_box_append(GTK_BOX(choices), option);
      on(option, "clicked", [=] {
        *sequence = KeySequence();
        sequence->appendMouseButton(key);
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(button), false);
        gtk_button_set_label(GTK_BUTTON(button), ("Mouse " + sequence->toString()).toUtf8());
        gtk_menu_button_popdown(GTK_MENU_BUTTON(menu));
      });
    };
    add("Left button", Qt::LeftButton);
    add("Right button", Qt::RightButton);
    add("Middle button", Qt::MiddleButton);
  }
};

using ReadAction = std::function<std::optional<Action>()>;

ReadAction actionEditor(GtkWidget *box, const QStringList &computers, const Action &original)
{
  auto *section = group(box, "Action");
  auto *remove = iconButton("user-trash-symbolic", "Remove action");
  adw_preferences_group_set_header_suffix(ADW_PREFERENCES_GROUP(section), remove);
  on(remove, "clicked", [section] { gtk_widget_set_visible(section, false); });
  auto *type = choice(
      section, "Action",
      {"Press key", "Release key", "Send keystroke", "Switch to computer", "Switch in direction",
       "Switch to next computer", "Lock pointer", "Restart connections"},
      original.type()
  );
  auto *target =
      choice(section, "Computer", computers, std::max(0, int(computers.indexOf(original.switchComputerName()))));
  auto *direction = choice(section, "Direction", {"Left", "Right", "Up", "Down"}, original.switchDirection());
  auto *lock = choice(section, "Pointer lock", {"Toggle", "On", "Off"}, original.lockCursorMode());
  auto *keys = group(box, "Send keys");
  Recording sequence(keys, "Keystroke", original.keySequence());
  QList<GtkWidget *> targets;
  for (const auto &name : computers)
    targets.append(
        toggle(keys, name.toUtf8(), !original.haveComputers() || original.typeComputerNames().contains(name))
    );
  auto update = [=] {
    const auto value = static_cast<Action::Type>(selected(type));
    gtk_widget_set_visible(target, value == Action::Type::switchToComputer);
    gtk_widget_set_visible(direction, value == Action::Type::switchInDirection);
    gtk_widget_set_visible(lock, value == Action::Type::lockCursorToComputer);
    gtk_widget_set_visible(keys, gtk_widget_get_visible(section) && value <= Action::Type::keystroke);
  };
  on<GParamSpec *>(type, "notify::selected", [update](GParamSpec *) { update(); });
  on<GParamSpec *>(section, "notify::visible", [update](GParamSpec *) { update(); });
  update();
  return [=]() -> std::optional<Action> {
    if (!gtk_widget_get_visible(section))
      return std::nullopt;
    Action action;
    action.setType(selected(type));
    action.setActiveOnRelease(original.activeOnRelease());
    action.setRestartServer(selected(type) == static_cast<int>(Action::Type::restartAllConnections));
    action.setSwitchComputerName(computers.value(selected(target)));
    action.setSwitchDirection(selected(direction));
    action.setLockCursorMode(selected(lock));
    action.setKeySequence(*sequence.sequence);
    for (int i = 0; i < targets.size(); ++i)
      if (active(targets[i]))
        action.addComputer(computers[i]);
    action.setHaveComputers(action.typeComputerNames().size() != computers.size());
    return action;
  };
}

void editShortcut(
    GtkWidget *parent, const std::shared_ptr<HotkeyList> &draft, qsizetype index, const QStringList &names,
    std::function<void()> done
)
{
  const bool create = index == draft->size();
  const auto original = draft->value(index);
  Form form(create ? "Add Shortcut" : "Edit Shortcut", "Done", 520, 610);
  auto *section = group(form.body);
  Recording shortcut(section, "Shortcut", original.keySequence());
  shortcut.addMouseButtons();
  auto *actions = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
  gtk_box_append(GTK_BOX(form.body), actions);
  auto editors = std::make_shared<QList<ReadAction>>();
  for (const auto &action : original.actions())
    editors->append(actionEditor(actions, names, action));
  auto *add = gtk_button_new_with_label("Add Action");
  gtk_box_append(GTK_BOX(form.body), add);
  auto append = [=] {
    Action action{};
    action.setType(static_cast<int>(Action::Type::switchInDirection));
    editors->append(actionEditor(actions, names, action));
  };
  on(add, "clicked", append);
  if (create)
    append();
  on(form.apply, "clicked", [=, done = std::move(done)] {
    auto &list = *draft;
    Hotkey result;
    result.setKeySequence(*shortcut.sequence);
    if (!shortcut.sequence->valid() || shortcut.sequence->toString().isEmpty()) {
      alert(parent, "No shortcut recorded", "Select Record and press the keys to use.");
      return;
    }
    for (qsizetype i = 0; i < list.size(); ++i) {
      if (i != index && list[i].text() == result.text()) {
        alert(parent, "Shortcut already used", "Add another action to the existing shortcut.");
        return;
      }
    }
    for (const auto &read : *editors) {
      auto action = read();
      if (!action)
        continue;
      if (action->type() < 0 ||
          (action->type() <= static_cast<int>(Action::Type::keystroke) &&
           (action->keySequence().toString().isEmpty() || action->typeComputerNames().isEmpty()))) {
        alert(parent, "Incomplete action", "Choose an action, keystroke and at least one target computer.");
        return;
      }
      result.addAction(*action);
    }
    if (result.actions().isEmpty()) {
      alert(parent, "No actions", "Add an action for this shortcut.");
      return;
    }
    if (create)
      list.append(std::move(result));
    else
      list[index] = std::move(result);
    done();
    adw_dialog_close(form.dialog);
  });
  adw_dialog_present(form.dialog, parent);
}

void populate(GtkWidget *parent, GtkWidget *items, const std::shared_ptr<HotkeyList> &draft, const QStringList &names)
{
  if (auto *old = gtk_widget_get_first_child(items))
    gtk_box_remove(GTK_BOX(items), old);
  auto *list = group(items, "Server shortcuts", "Shortcuts work while this computer shares its keyboard and mouse.");
  for (qsizetype i = 0; i < draft->size(); ++i) {
    const auto &key = draft->at(i);
    const auto count = key.actions().size();
    const bool mouse = key.keySequence().isMouseButton();
    auto *item =
        row(list, mouse ? "input-mouse-symbolic" : "input-keyboard-symbolic",
            mouse ? "Mouse " + key.keySequence().toString() : key.keySequence().toString(),
            count == 1 ? "1 action" : QString("%1 actions").arg(count));
    auto *remove = iconButton("user-trash-symbolic", "Remove shortcut");
    adw_action_row_add_suffix(ADW_ACTION_ROW(item), remove);
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(item), true);
    on(item, "activated",
       [=] { editShortcut(parent, draft, i, names, [=] { populate(parent, items, draft, names); }); });
    on(remove, "clicked", [=] {
      draft->removeAt(i);
      populate(parent, items, draft, names);
    });
  }
}

} // namespace

bool changeShortcutTarget(ServerConfig &config, const QString &before, const QString &after)
{
  if (before.isEmpty() || before == after)
    return true;
  for (auto &shortcut : config.hotkeys()) {
    for (int i = 0; i < shortcut.actions().size(); ++i) {
      auto &action = shortcut.actionAt(i);
      const auto type = static_cast<Action::Type>(action.type());
      if (type == Action::Type::switchToComputer && action.switchComputerName() == before) {
        if (after.isEmpty())
          return false;
        action.setSwitchComputerName(after);
      }
      if (type <= Action::Type::keystroke && action.haveComputers() && action.typeComputerNames().contains(before)) {
        if (after.isEmpty())
          return false;
        action.removeComputer(before);
        action.addComputer(after);
      }
    }
  }
  return true;
}

void Window::shortcuts()
{
  Form form("Keyboard Shortcuts");
  auto draft = std::make_shared<HotkeyList>(m_config.hotkeys());
  QStringList names{m_config.getServerName()};
  for (const auto &computer : m_config.computers())
    if (!computer.isNull() && !computer.isServer())
      names.append(computer.name());
  auto *items = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
  gtk_box_append(GTK_BOX(form.body), items);
  auto refresh = [=, this] { populate(m_window, items, draft, names); };
  refresh();
  auto *add = gtk_button_new_with_label("Add Shortcut");
  gtk_box_append(GTK_BOX(form.body), add);
  on(add, "clicked", [=, this] { editShortcut(m_window, draft, draft->size(), names, refresh); });
  on(form.apply, "clicked", [=, this] {
    m_config.hotkeys() = *draft;
    commitLayout();
    restartIfRunning();
    adw_dialog_close(form.dialog);
  });
  adw_dialog_present(form.dialog, m_window);
}

} // namespace deskflow::gtk
