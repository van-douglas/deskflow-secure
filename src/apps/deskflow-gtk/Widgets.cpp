// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Widgets.h"

namespace deskflow::gtk {

Form::Form(const char *title, const char *action, int width, int height)
{
  adw_dialog_set_title(dialog, title);
  adw_dialog_set_content_width(dialog, width);
  adw_dialog_set_content_height(dialog, height);
  auto *toolbar = ADW_TOOLBAR_VIEW(adw_toolbar_view_new());
  auto *header = ADW_HEADER_BAR(adw_header_bar_new());
  adw_toolbar_view_add_top_bar(toolbar, GTK_WIDGET(header));
  if (action) {
    adw_header_bar_set_show_start_title_buttons(header, false);
    adw_header_bar_set_show_end_title_buttons(header, false);
    auto *cancel = gtk_button_new_with_label("Cancel");
    on(cancel, "clicked", [dialog = dialog] { adw_dialog_close(dialog); });
    adw_header_bar_pack_start(header, cancel);
    apply = gtk_button_new_with_label(action);
    gtk_widget_add_css_class(apply, "suggested-action");
    adw_header_bar_pack_end(header, apply);
    adw_dialog_set_default_widget(dialog, apply);
  }
  margins(body, 20);
  auto *scroll = GTK_SCROLLED_WINDOW(gtk_scrolled_window_new());
  gtk_scrolled_window_set_policy(scroll, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
  gtk_scrolled_window_set_child(scroll, body);
  adw_toolbar_view_set_content(toolbar, GTK_WIDGET(scroll));
  adw_dialog_set_child(dialog, GTK_WIDGET(toolbar));
}

void margins(GtkWidget *widget, int size)
{
  gtk_widget_set_margin_top(widget, size);
  gtk_widget_set_margin_bottom(widget, size);
  gtk_widget_set_margin_start(widget, size);
  gtk_widget_set_margin_end(widget, size);
}

GtkWidget *group(GtkWidget *box, const char *title, const char *description)
{
  auto *widget = adw_preferences_group_new();
  if (title)
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(widget), title);
  if (description)
    adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(widget), description);
  gtk_box_append(GTK_BOX(box), widget);
  return widget;
}

static GtkWidget *add(GtkWidget *group, GtkWidget *widget, const char *title)
{
  adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(widget), false);
  adw_preferences_row_set_title(ADW_PREFERENCES_ROW(widget), title);
  adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), widget);
  return widget;
}

GtkWidget *entry(GtkWidget *group, const char *title, const QString &value)
{
  auto *widget = add(group, adw_entry_row_new(), title);
  gtk_editable_set_text(GTK_EDITABLE(widget), value.toUtf8());
  return widget;
}

GtkWidget *toggle(GtkWidget *group, const char *title, bool active)
{
  auto *widget = add(group, adw_switch_row_new(), title);
  adw_switch_row_set_active(ADW_SWITCH_ROW(widget), active);
  return widget;
}

GtkWidget *number(GtkWidget *group, const char *title, double value, double min, double max, double step)
{
  auto *widget = add(group, adw_spin_row_new_with_range(min, max, step), title);
  adw_spin_row_set_value(ADW_SPIN_ROW(widget), value);
  return widget;
}

GtkWidget *choice(GtkWidget *group, const char *title, const QStringList &items, int selected)
{
  auto *widget = add(group, adw_combo_row_new(), title);
  auto *model = gtk_string_list_new(nullptr);
  for (const auto &item : items)
    gtk_string_list_append(model, item.toUtf8());
  adw_combo_row_set_model(ADW_COMBO_ROW(widget), G_LIST_MODEL(model));
  g_object_unref(model);
  adw_combo_row_set_selected(ADW_COMBO_ROW(widget), selected);
  return widget;
}

GtkWidget *row(GtkWidget *group, const char *icon, const QString &title, const QString &subtitle)
{
  auto *widget = add(group, adw_action_row_new(), title.toUtf8());
  if (icon)
    adw_action_row_add_prefix(ADW_ACTION_ROW(widget), gtk_image_new_from_icon_name(icon));
  setSubtitle(widget, subtitle);
  return widget;
}

void setSubtitle(GtkWidget *widget, const QString &text)
{
  adw_action_row_set_subtitle(ADW_ACTION_ROW(widget), text.toUtf8());
}

GtkWidget *iconButton(const char *icon, const char *tooltip)
{
  auto *widget = gtk_button_new_from_icon_name(icon);
  gtk_widget_set_tooltip_text(widget, tooltip);
  gtk_widget_set_valign(widget, GTK_ALIGN_CENTER);
  gtk_widget_add_css_class(widget, "flat");
  return widget;
}

GtkWidget *label(GtkWidget *box, const QString &text, const char *style)
{
  auto *widget = gtk_label_new(text.toUtf8());
  gtk_label_set_wrap(GTK_LABEL(widget), true);
  gtk_label_set_wrap_mode(GTK_LABEL(widget), PANGO_WRAP_WORD_CHAR);
  gtk_label_set_justify(GTK_LABEL(widget), GTK_JUSTIFY_CENTER);
  if (style)
    gtk_widget_add_css_class(widget, style);
  gtk_box_append(GTK_BOX(box), widget);
  return widget;
}

QString text(GtkWidget *entry)
{
  return QString::fromUtf8(gtk_editable_get_text(GTK_EDITABLE(entry)));
}

bool active(GtkWidget *toggle)
{
  return adw_switch_row_get_active(ADW_SWITCH_ROW(toggle));
}

int selected(GtkWidget *combo)
{
  return static_cast<int>(adw_combo_row_get_selected(ADW_COMBO_ROW(combo)));
}

void alert(GtkWidget *parent, const QString &title, const QString &message)
{
  auto *dialog = adw_alert_dialog_new(title.toUtf8(), message.toUtf8());
  adw_alert_dialog_add_response(ADW_ALERT_DIALOG(dialog), "close", "Close");
  adw_dialog_present(dialog, parent);
}

void confirm(
    GtkWidget *parent, const QString &title, const QString &message, const char *action, std::function<void()> accept,
    bool destructive
)
{
  auto *dialog = ADW_ALERT_DIALOG(adw_alert_dialog_new(title.toUtf8(), message.toUtf8()));
  adw_alert_dialog_add_responses(dialog, "cancel", "Cancel", "accept", action, nullptr);
  adw_alert_dialog_set_response_appearance(
      dialog, "accept", destructive ? ADW_RESPONSE_DESTRUCTIVE : ADW_RESPONSE_SUGGESTED
  );
  adw_alert_dialog_set_close_response(dialog, "cancel");
  on<const char *>(dialog, "response", [accept = std::move(accept)](const char *response) {
    if (g_str_equal(response, "accept"))
      accept();
  });
  adw_dialog_present(ADW_DIALOG(dialog), parent);
}

void browse(GtkWidget *entry, bool save)
{
  auto *button = iconButton("document-open-symbolic", "Choose file");
  adw_entry_row_add_suffix(ADW_ENTRY_ROW(entry), button);
  on(button, "clicked", [entry, save] {
    auto *dialog = gtk_file_dialog_new();
    auto *window = GTK_WINDOW(gtk_widget_get_root(entry));
    auto finish = +[](GObject *source, GAsyncResult *result, gpointer data) {
      auto *dialog = GTK_FILE_DIALOG(source);
      auto *file = g_object_get_data(source, "save") ? gtk_file_dialog_save_finish(dialog, result, nullptr)
                                                     : gtk_file_dialog_open_finish(dialog, result, nullptr);
      if (file) {
        g_autofree char *path = g_file_get_path(file);
        if (path && gtk_widget_get_root(GTK_WIDGET(data)))
          gtk_editable_set_text(GTK_EDITABLE(data), path);
        g_object_unref(file);
      }
      g_object_unref(data);
    };
    g_object_set_data(G_OBJECT(dialog), "save", GINT_TO_POINTER(save));
    (save ? gtk_file_dialog_save : gtk_file_dialog_open)(dialog, window, nullptr, finish, g_object_ref(entry));
    g_object_unref(dialog);
  });
}

} // namespace deskflow::gtk
