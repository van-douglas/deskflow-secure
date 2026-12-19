// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#pragma once

#include "Widgets.h"
#include "gui/core/CoreProcess.h"
#include "gui/core/NetworkMonitor.h"

#include <QElapsedTimer>
#include <QSet>

namespace deskflow::gtk {

bool validName(const QString &name);
bool validHosts(const QString &hosts);
bool changeShortcutTarget(ServerConfig &config, const QString &before, const QString &after);

class Window : public QObject
{
public:
  explicit Window(GtkApplication *app);
  ~Window() override;
  void present();
  void quit();

private:
  void buildMenu(AdwHeaderBar *header);
  void bindCore();
  void update();
  void updateHistory();
  void start();
  bool saveConnection(bool interactive);
  void showLog();
  void log(const QString &line);
  void preferences();
#ifdef Q_OS_LINUX
  void setupNetwork();
#endif
  void layout(const QString &newClient = {});
  void shortcuts();
  void commitLayout();
  void refreshSettings();
  void identity();
  bool ensureIdentity();
  void pair(const QString &fingerprint, quint64 generation);
  void showPeers(GtkWidget *body, bool clients);
  void unknownClient(const QString &name);
  bool server() const;
  bool busy() const;
  void restartIfRunning();
  bool canHide() const;

  ServerConfig m_config;
  gui::CoreProcess m_core{m_config};
  gui::NetworkMonitor m_network;
  QByteArray m_fingerprint;
  QElapsedTimer m_declined;
  QSet<QString> m_ignored;
  QStringList m_clients;
  QStringList m_addresses;
  QString m_tls;
  QString m_notice;
  QString m_retry;
  bool m_quitting = false;
  bool m_stopping = false;
  bool m_restarting = false;
  GtkWidget *m_window;
  GtkWidget *m_status;
  GtkWidget *m_detail;
  GtkWidget *m_icon;
  GtkWidget *m_run;
  GtkWidget *m_restart;
  GtkWidget *m_mode;
  GtkWidget *m_server;
  GtkWidget *m_client;
  GtkWidget *m_name;
  GtkWidget *m_host;
  GtkWidget *m_history;
  GtkWidget *m_layout;
  GtkWidget *m_shortcuts;
  GtkWidget *m_address;
  GtkWidget *m_identity;
  GtkWidget *m_options;
  bool m_pendingGrant = false;
  AdwDialog *m_pairing = nullptr;
  GtkTextBuffer *m_buffer = gtk_text_buffer_new(nullptr);
  GtkTextView *m_logView = nullptr;
};

} // namespace deskflow::gtk
