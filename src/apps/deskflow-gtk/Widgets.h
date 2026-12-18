// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#pragma once

#include <QStringList>
#include <adwaita.h>
#include <functional>
#include <utility>

namespace deskflow::gtk {

// GTK owns each callback for the lifetime of its signal connection.
template <class... Args, class Callback> void on(gpointer source, const char *signal, Callback callback)
{
  auto invoke = +[](gpointer, Args... args, gpointer data) { return (*static_cast<Callback *>(data))(args...); };
  g_signal_connect_data(
      source, signal, G_CALLBACK(invoke), new Callback(std::move(callback)),
      [](gpointer data, GClosure *) { delete static_cast<Callback *>(data); }, G_CONNECT_DEFAULT
  );
}

struct Form
{
  explicit Form(const char *title, const char *action = "Save", int width = 500, int height = 540);
  AdwDialog *dialog = adw_dialog_new();
  GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 22);
  GtkWidget *apply = nullptr;
};

GtkWidget *group(GtkWidget *box, const char *title = nullptr, const char *description = nullptr);
GtkWidget *entry(GtkWidget *group, const char *title, const QString &value = {});
GtkWidget *toggle(GtkWidget *group, const char *title, bool active);
GtkWidget *number(GtkWidget *group, const char *title, double value, double min, double max, double step = 1);
GtkWidget *choice(GtkWidget *group, const char *title, const QStringList &items, int selected);
GtkWidget *row(GtkWidget *group, const char *icon, const QString &title, const QString &subtitle = {});
GtkWidget *iconButton(const char *icon, const char *tooltip);
GtkWidget *label(GtkWidget *box, const QString &text, const char *style = nullptr);
void margins(GtkWidget *widget, int size);
void setSubtitle(GtkWidget *row, const QString &text);
void alert(GtkWidget *parent, const QString &title, const QString &message);
void confirm(
    GtkWidget *parent, const QString &title, const QString &message, const char *action, std::function<void()> accept,
    bool destructive = false
);
QString text(GtkWidget *entry);
bool active(GtkWidget *toggle);
int selected(GtkWidget *combo);
void browse(GtkWidget *entry, bool save = false);

} // namespace deskflow::gtk
