// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Window.h"

#include <array>

namespace deskflow::gtk {

namespace {

struct Layout
{
  ServerConfig config;
  QList<GtkWidget *> buttons;

  void refresh()
  {
    for (int i = 0; i < buttons.size(); ++i) {
      auto *button = buttons[i];
      const auto &computer = config.computers().at(i);
      auto *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
      gtk_widget_set_valign(content, GTK_ALIGN_CENTER);
      const auto *icon = computer.isNull() ? "list-add-symbolic" : "video-display-symbolic";
      auto *display = gtk_image_new_from_icon_name(icon);
      gtk_image_set_pixel_size(GTK_IMAGE(display), computer.isNull() ? 16 : 28);
      gtk_box_append(GTK_BOX(content), display);
      if (!computer.isNull()) {
        auto *name = label(content, computer.name(), "caption");
        gtk_label_set_ellipsize(GTK_LABEL(name), PANGO_ELLIPSIZE_END);
        gtk_label_set_max_width_chars(GTK_LABEL(name), 11);
        gtk_label_set_wrap(GTK_LABEL(name), false);
      }
      gtk_button_set_child(GTK_BUTTON(button), content);
      gtk_widget_set_tooltip_text(button, computer.isNull() ? "Add client" : computer.name().toUtf8().constData());
      for (auto *style : {"suggested-action", "flat"})
        gtk_widget_remove_css_class(button, style);
      if (computer.isServer())
        gtk_widget_add_css_class(button, "suggested-action");
      if (computer.isNull())
        gtk_widget_add_css_class(button, "flat");
    }
  }

  bool unique(const QStringList &names, int index) const
  {
    QSet<QString> used;
    for (int i = 0; i < config.computers().size(); ++i) {
      if (i == index)
        continue;
      const auto &computer = config.computers().at(i);
      used.insert(computer.name().toLower());
      for (const auto &alias : computer.aliases())
        used.insert(alias.toLower());
    }
    for (const auto &name : names) {
      if (!validName(name) || used.contains(name.toLower()))
        return false;
      used.insert(name.toLower());
    }
    return true;
  }
};

void edit(GtkWidget *parent, const std::shared_ptr<Layout> &layout, int index)
{
  const auto &config = layout->config;
  const auto &computer = config.computers().at(index);
  Form form(
      computer.isServer() ? "This Computer"
      : computer.isNull() ? "Add Client"
                          : "Edit Client",
      computer.isNull() ? "Add" : "Done", 500, 590
  );
  auto *identity = group(form.body);
  auto *name = entry(identity, "Computer name", computer.name());
  gtk_editable_set_editable(GTK_EDITABLE(name), !computer.isServer());
  auto *alias = entry(identity, "Aliases, separated by commas", computer.aliases().join(", "));
  QStringList positions;
  for (int i = 0; i < config.computers().size(); ++i) {
    positions.append(QString("Row %1, column %2  %3")
                         .arg(i / config.columns() + 1)
                         .arg(i % config.columns() + 1)
                         .arg(config.computers().at(i).name()));
  }
  auto *position = choice(identity, "Position", positions, index);

  const QStringList keys{"Shift", "Ctrl", "Alt", "Meta", "Super", "AltGr", "None"};
  auto *keyGroup = group(form.body, "Modifier keys");
  std::array<GtkWidget *, 6> modifiers;
  for (int i = 0; i < modifiers.size(); ++i)
    modifiers[i] = choice(keyGroup, keys[i].toUtf8(), keys, computer.modifier(i));

  auto *corners = group(form.body, "Prevent switching in corners");
  auto *size = number(corners, "Corner size (pixels)", computer.switchCornerSize(), 0, 999);
  const char *labels[] = {"Top left", "Top right", "Bottom left", "Bottom right"};
  std::array<GtkWidget *, 4> corner;
  auto *compatibility = group(form.body, "Compatibility");
  const char *fixNames[] = {
      "Half-duplex Caps Lock", "Half-duplex Num Lock", "Half-duplex Scroll Lock", "XTest is unaware of Xinerama"
  };
  std::array<GtkWidget *, 4> fixes;
  for (int i = 0; i < corner.size(); ++i) {
    corner[i] = toggle(corners, labels[i], computer.switchCorner(i));
    fixes[i] = toggle(compatibility, fixNames[i], computer.fix(static_cast<Computer::Fix>(i)));
  }

  if (!computer.isNull() && !computer.isServer()) {
    auto *remove = gtk_button_new_with_label("Remove Client");
    gtk_widget_add_css_class(remove, "destructive-action");
    gtk_box_append(GTK_BOX(form.body), remove);
    on(remove, "clicked", [=] {
      if (!changeShortcutTarget(layout->config, layout->config.computers().at(index).name(), {})) {
        alert(
            parent, "Client used by a shortcut",
            "Update the keyboard shortcuts that target this computer before removing it."
        );
        return;
      }
      layout->config.computers()[index] = Computer();
      layout->refresh();
      adw_dialog_close(form.dialog);
    });
  }
  on(form.apply, "clicked", [=] {
    auto aliases = text(alias).split(',', Qt::SkipEmptyParts);
    for (auto &item : aliases)
      item = item.trimmed();
    const auto value = text(name).trimmed();
    if (!layout->unique(QStringList{value} + aliases, index)) {
      alert(
          parent, "Check names and aliases",
          "Use unique computer names with letters, digits, dots, underscores or hyphens. Start and end with a letter "
          "or digit."
      );
      return;
    }
    auto &computers = layout->config.computers();
    auto &item = computers[index];
    changeShortcutTarget(layout->config, item.name(), value);
    item.setName(value);
    item.setAliases(aliases);
    for (int i = 0; i < modifiers.size(); ++i)
      item.setModifier(static_cast<KeyboardModifier>(i), selected(modifiers[i]));
    item.setSwitchCornerSize(static_cast<int>(adw_spin_row_get_value(ADW_SPIN_ROW(size))));
    for (int i = 0; i < corner.size(); ++i) {
      item.setSwitchCorner(static_cast<Computer::SwitchCorner>(i), active(corner[i]));
      item.setFix(static_cast<Computer::Fix>(i), active(fixes[i]));
    }
    computers.swapItemsAt(index, selected(position));
    layout->refresh();
    adw_dialog_close(form.dialog);
  });
  adw_dialog_present(form.dialog, parent);
}

GtkWidget *grid(GtkWidget *parent, const std::shared_ptr<Layout> &layout)
{
  auto *grid = GTK_GRID(gtk_grid_new());
  gtk_grid_set_column_homogeneous(grid, true);
  gtk_grid_set_row_homogeneous(grid, true);
  gtk_grid_set_column_spacing(grid, 6);
  gtk_grid_set_row_spacing(grid, 6);
  gtk_widget_set_hexpand(GTK_WIDGET(grid), true);
  const int width = layout->config.columns();
  for (int i = 0; i < layout->config.computers().size(); ++i) {
    auto *button = gtk_button_new();
    gtk_widget_set_size_request(button, 90, 82);
    gtk_grid_attach(grid, button, i % width, i / width, 1, 1);
    layout->buttons.append(button);
    on(button, "clicked", [=] { edit(parent, layout, i); });
    auto *drag = gtk_drag_source_new();
    gtk_drag_source_set_actions(drag, GDK_ACTION_MOVE);
    on<double, double>(drag, "prepare", [=](double, double) -> GdkContentProvider * {
      if (layout->config.computers().at(i).isNull())
        return nullptr;
      return gdk_content_provider_new_typed(G_TYPE_INT, i);
    });
    gtk_widget_add_controller(button, GTK_EVENT_CONTROLLER(drag));
    auto *drop = gtk_drop_target_new(G_TYPE_INT, GDK_ACTION_MOVE);
    on<const GValue *, double, double>(drop, "drop", [=](const GValue *value, double, double) -> gboolean {
      const int source = g_value_get_int(value);
      auto &computers = layout->config.computers();
      if (source < 0 || source >= computers.size() || computers.at(source).isNull())
        return false;
      computers.swapItemsAt(source, i);
      layout->refresh();
      return true;
    });
    gtk_widget_add_controller(button, GTK_EVENT_CONTROLLER(drop));
  }
  layout->refresh();
  return GTK_WIDGET(grid);
}

} // namespace

void Window::layout(const QString &newClient)
{
  auto draft = std::make_shared<Layout>(Layout{m_config, {}});
  draft->config.ensureServer();
  if (!newClient.isEmpty() && draft->unique({newClient}, -1))
    draft->config.addClient(newClient);

  Form form("Screen Layout", "Save", 660, 570);
  label(
      form.body, "Select an empty space to add a client. Drag computers to match your desk. Computers that share an "
                 "edge can switch directly."
  );
  auto *scroll = GTK_SCROLLED_WINDOW(gtk_scrolled_window_new());
  gtk_scrolled_window_set_min_content_height(scroll, 268);
  gtk_scrolled_window_set_child(scroll, grid(m_window, draft));
  gtk_box_append(GTK_BOX(form.body), GTK_WIDGET(scroll));
  auto *files = group(form.body);
  auto *external = toggle(files, "Use an external configuration", m_config.useExternalConfig());
  auto *path = entry(files, "Configuration file", m_config.configFile());
  browse(path);
  g_object_bind_property(external, "active", path, "sensitive", G_BINDING_SYNC_CREATE);
  g_object_bind_property(
      external, "active", scroll, "sensitive",
      static_cast<GBindingFlags>(G_BINDING_SYNC_CREATE | G_BINDING_INVERT_BOOLEAN)
  );

  on(form.apply, "clicked", [=, this] {
    const QFileInfo file(text(path).trimmed());
    if (active(external) && (!file.isFile() || !file.isReadable())) {
      alert(m_window, "Cannot read configuration", "Choose a readable server configuration file.");
      return;
    }
    if (!active(external) && !draft->config.ensureServer()) {
      alert(m_window, "No space for this computer", "Remove a client to make room for the server.");
      return;
    }
    Settings::setValue(Settings::Server::ExternalConfig, active(external));
    Settings::setValue(Settings::Server::ExternalConfigFile, file.absoluteFilePath());
    m_config = draft->config;
    commitLayout();
    adw_dialog_close(form.dialog);
    restartIfRunning();
    update();
  });
  adw_dialog_present(form.dialog, m_window);
}

void Window::commitLayout()
{
  const ServerConfig previous;
  m_config.commit();
  for (const auto &computer : previous.computers()) {
    const auto &name = computer.name();
    if (validName(name) && !m_config.computerExists(name))
      Settings::proxy().remove("computer_" + name);
  }
  Settings::proxy().sync();
  Settings::save(false);
}

void Window::unknownClient(const QString &name)
{
  if (!server() || !m_core.isStarted() || m_config.useExternalConfig() || m_ignored.contains(name) ||
      m_config.isFull() || m_config.computerExists(name) || !validName(name) ||
      adw_application_window_get_visible_dialog(ADW_APPLICATION_WINDOW(m_window)))
    return;
  m_ignored.insert(name);
  present();
  confirm(
      m_window, "Add " + name + "?", "This client is missing from your screen layout.", "Edit Layout",
      [this, name] { layout(name); }
  );
}

} // namespace deskflow::gtk
