// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Window.h"

#ifdef Q_OS_LINUX
#include "NetworkSetup.h"
#include "common/LinuxNetwork.h"
#endif
#include "common/VersionInfo.h"
#include "gui/TlsUtility.h"
#include "net/PeerTrust.h"

#include <QRegularExpression>

namespace deskflow::gtk {

using core::ConnectionState;
using core::ProcessState;
using gui::CoreProcess;
using gui::NetworkMonitor;

#ifdef Q_OS_LINUX
static void checkKeyboard(GtkWidget *parent)
{
  Form form("Keyboard Check", nullptr, 460, 360);
  auto *test = group(
      form.body, "Test one keyboard at a time",
      "Press Ctrl+A or Ctrl+V, then release all keys. Try the local keyboard and the shared keyboard. "
      "This dialog shows what GTK receives without pasting or logging keys."
  );
  auto *control = row(test, "input-keyboard-symbolic", "Last Ctrl event", "Waiting for Ctrl");
  auto *chord = row(test, "preferences-desktop-keyboard-shortcuts-symbolic", "Last shortcut", "Waiting for A or V");
  auto *keys = gtk_event_controller_key_new();
  gtk_event_controller_set_propagation_phase(keys, GTK_PHASE_CAPTURE);
  on<guint, guint, GdkModifierType>(
      keys, "key-pressed", [control, chord](guint key, guint, GdkModifierType state) -> gboolean {
        if (key == GDK_KEY_Control_L || key == GDK_KEY_Control_R) {
          setSubtitle(control, key == GDK_KEY_Control_L ? "Left Ctrl pressed" : "Right Ctrl pressed");
          return true;
        }
        key = gdk_keyval_to_lower(key);
        if (key != GDK_KEY_a && key != GDK_KEY_v)
          return false;
        QStringList parts;
        if (state & GDK_CONTROL_MASK)
          parts << "Ctrl";
        if (state & GDK_ALT_MASK)
          parts << "Alt";
        if (state & GDK_SHIFT_MASK)
          parts << "Shift";
        if (state & (GDK_SUPER_MASK | GDK_META_MASK | GDK_HYPER_MASK))
          parts << "Super";
        parts << (key == GDK_KEY_a ? "A" : "V");
        setSubtitle(chord, parts.join('+') + (state & GDK_CONTROL_MASK ? "" : " without Ctrl"));
        return true;
      }
  );
  on<guint, guint, GdkModifierType>(keys, "key-released", [control](guint key, guint, GdkModifierType) {
    if (key == GDK_KEY_Control_L || key == GDK_KEY_Control_R)
      setSubtitle(control, key == GDK_KEY_Control_L ? "Left Ctrl released" : "Right Ctrl released");
  });
  gtk_widget_add_controller(GTK_WIDGET(form.dialog), keys);
  adw_dialog_present(form.dialog, parent);
}
#endif

bool validName(const QString &name)
{
  static const QRegularExpression valid(R"(\A[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,253}[A-Za-z0-9])?\z)");
  return valid.match(name).hasMatch();
}

bool validHosts(const QString &hosts)
{
#ifdef Q_OS_LINUX
  return lan::validHosts(hosts);
#else
  static const QRegularExpression host(R"(\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}\z)");
  static const QRegularExpression port(R"(\A[0-9]{1,5}\z)");
  for (const auto &item : hosts.split(',')) {
    auto address = item.trimmed();
    if (address.startsWith('[') || address.count(':') == 1) {
      const auto suffix = address.section(':', -1);
      if (!port.match(suffix).hasMatch() || suffix.toInt() < 1 || suffix.toInt() > 65535)
        return false;
      address.chop(suffix.size() + 1);
      if (address.startsWith('[') && address.endsWith(']'))
        address = address.mid(1, address.size() - 2);
    }
    if (!host.match(address).hasMatch() && QHostAddress(address).isNull())
      return false;
  }
  return true;
#endif
}

Window::Window(GtkApplication *app) : m_window(adw_application_window_new(app))
{
  gtk_window_set_default_size(GTK_WINDOW(m_window), 550, 694);
  gtk_window_set_icon_name(GTK_WINDOW(m_window), kRevFqdnName);
  auto *toolbar = ADW_TOOLBAR_VIEW(adw_toolbar_view_new());
  auto *header = ADW_HEADER_BAR(adw_header_bar_new());
  adw_toolbar_view_add_top_bar(toolbar, GTK_WIDGET(header));
  buildMenu(header);

  auto *scroll = GTK_SCROLLED_WINDOW(gtk_scrolled_window_new());
  gtk_scrolled_window_set_policy(scroll, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
  auto *clamp = ADW_CLAMP(adw_clamp_new());
  adw_clamp_set_maximum_size(clamp, 520);
  auto *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 18);
  margins(body, 22);
  gtk_widget_set_margin_top(body, 8);
  adw_clamp_set_child(clamp, body);
  gtk_scrolled_window_set_child(scroll, GTK_WIDGET(clamp));
  adw_toolbar_view_set_content(toolbar, GTK_WIDGET(scroll));
  adw_application_window_set_content(ADW_APPLICATION_WINDOW(m_window), GTK_WIDGET(toolbar));

  auto *status = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
  gtk_box_append(GTK_BOX(body), status);
  m_icon = gtk_image_new();
  gtk_image_set_pixel_size(GTK_IMAGE(m_icon), 56);
  gtk_box_append(GTK_BOX(status), m_icon);
  m_status = label(status, {}, "title-1");
  m_detail = label(status, {}, "dim-label");

  auto *controls = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
  gtk_widget_set_halign(controls, GTK_ALIGN_CENTER);
  gtk_box_append(GTK_BOX(body), controls);
  m_run = gtk_button_new();
  gtk_widget_add_css_class(m_run, "pill");
  gtk_widget_set_size_request(m_run, 158, -1);
  gtk_box_append(GTK_BOX(controls), m_run);
  m_restart = iconButton("view-refresh-symbolic", "Restart sharing");
  gtk_widget_add_css_class(m_restart, "circular");
  gtk_box_append(GTK_BOX(controls), m_restart);

  m_mode = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
  gtk_widget_add_css_class(m_mode, "linked");
  gtk_box_set_homogeneous(GTK_BOX(m_mode), true);
  gtk_box_append(GTK_BOX(body), m_mode);
  m_server = gtk_toggle_button_new_with_label("Server");
  m_client = gtk_toggle_button_new_with_label("Client");
  gtk_toggle_button_set_group(GTK_TOGGLE_BUTTON(m_client), GTK_TOGGLE_BUTTON(m_server));
  gtk_box_append(GTK_BOX(m_mode), m_server);
  gtk_box_append(GTK_BOX(m_mode), m_client);
  const auto mode = Settings::value(Settings::Core::CoreMode).toInt();
  gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(mode == Settings::Client ? m_client : m_server), true);

  auto *connection = group(body);
  m_name = entry(connection, "Computer name", m_config.getServerName());
  m_host = entry(connection, "Server address", Settings::value(Settings::Client::RemoteHost).toString());
  m_history = gtk_menu_button_new();
  gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(m_history), "document-open-recent-symbolic");
  gtk_widget_set_tooltip_text(m_history, "Recent servers");
  gtk_widget_set_valign(m_history, GTK_ALIGN_CENTER);
  gtk_widget_add_css_class(m_history, "flat");
  adw_entry_row_add_suffix(ADW_ENTRY_ROW(m_host), m_history);
  m_address = row(connection, "network-wired-symbolic", "Server address");
  auto *copy = iconButton("edit-copy-symbolic", "Copy server address");
  adw_action_row_add_suffix(ADW_ACTION_ROW(m_address), copy);
  on(copy, "clicked", [this] {
    const auto *address = adw_action_row_get_subtitle(ADW_ACTION_ROW(m_address));
    if (address)
      gdk_clipboard_set_text(gtk_widget_get_clipboard(m_window), address);
  });
  auto link = [](GtkWidget *section, const char *icon, const char *title, auto fn) {
    auto *button = row(section, icon, title);
    adw_action_row_add_suffix(ADW_ACTION_ROW(button), gtk_image_new_from_icon_name("go-next-symbolic"));
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(button), true);
    on(button, "activated", fn);
    return button;
  };
  m_layout = link(connection, "video-display-symbolic", "Screen layout", [this] {
    if (saveConnection(true))
      layout();
  });
  m_shortcuts = link(connection, "input-keyboard-symbolic", "Keyboard shortcuts", [this] {
    if (saveConnection(true))
      shortcuts();
  });
  auto *options = group(body);
  m_options = link(options, "preferences-system-symbolic", "Preferences", [this] { preferences(); });
  m_identity = link(options, "changes-prevent-symbolic", "Identity and pairings", [this] { identity(); });

  for (auto *button : {m_server, m_client}) {
    on(button, "toggled", [this, button] {
      if (gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(button))) {
        m_notice.clear();
        update();
      }
    });
  }
  for (auto *field : {m_host, m_name}) {
    on(field, "changed", [this] { update(); });
    on(field, "entry-activated", [this] {
      if (!busy())
        start();
    });
  }
  on(m_run, "clicked", [this] {
    if (busy()) {
      m_stopping = true;
      m_core.stop(Settings::Desktop);
    } else {
      start();
    }
  });
  on(m_restart, "clicked", [this] { restartIfRunning(); });
  on(m_window, "close-request", [this]() -> gboolean {
    if (canHide() && m_core.isStarted() && Settings::value(Settings::Gui::RunInBackground).toBool())
      gtk_widget_set_visible(m_window, false);
    else
      quit();
    return true;
  });

  bindCore();
  m_network.startMonitoring();
  refreshSettings();
  present();
#ifdef Q_OS_LINUX
  if (lan::active() && !lan::policy()) {
    setupNetwork();
    return;
  }
#endif
  if (Settings::value(Settings::Gui::AutoStartCore).toBool() && (mode == Settings::Client || mode == Settings::Server))
    start();
}

void Window::buildMenu(AdwHeaderBar *header)
{
  auto *log = iconButton("utilities-terminal-symbolic", "View log");
  adw_header_bar_pack_start(header, log);
  on(log, "clicked", [this] { showLog(); });
  auto *button = gtk_menu_button_new();
  gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(button), "open-menu-symbolic");
  gtk_widget_set_tooltip_text(button, "Main menu");
  adw_header_bar_pack_end(header, button);
  g_autoptr(GMenu) menu = g_menu_new();
  auto add = [this, menu](const char *name, const char *title, const char *shortcut, auto fn) {
    auto *action = g_simple_action_new(name, nullptr);
    on<GVariant *>(action, "activate", [this, fn](GVariant *) {
      if (!m_quitting && !adw_application_window_get_visible_dialog(ADW_APPLICATION_WINDOW(m_window)))
        fn();
    });
    auto *app = gtk_window_get_application(GTK_WINDOW(m_window));
    g_action_map_add_action(G_ACTION_MAP(app), G_ACTION(action));
    g_object_unref(action);
    const auto detailed = QByteArray("app.") + name;
    g_menu_append(menu, title, detailed);
    if (shortcut) {
      const char *keys[] = {shortcut, nullptr};
      gtk_application_set_accels_for_action(app, detailed, keys);
    }
  };
#ifdef Q_OS_LINUX
  add("network-setup", "Network Setup", nullptr, [this] { setupNetwork(); });
  add("keyboard-check", "Keyboard Check", nullptr, [this] { checkKeyboard(m_window); });
#endif
  add("preferences", "Preferences", "<Primary>comma", [this] { preferences(); });
  add("log", "View Log", "<Primary>l", [this] { showLog(); });
  add("identity", "Identity and Pairings", nullptr, [this] { identity(); });
  add("minimize", "Minimize", "<Primary>m", [this] { gtk_window_minimize(GTK_WINDOW(m_window)); });
  add("help", "Help", "F1", [this] {
    alert(
        m_window, "Share your keyboard and mouse",
        "Choose Server on the computer with the keyboard and mouse. Open Screen layout and add the other computer by "
        "its exact Deskflow name. Place it next to this one.\n\n"
        "Start sharing. On the other computer, choose Client, enter the server address and connect. Compare "
        "fingerprints and enter the verification code shown on the other computer.\n\n"
        "Move the pointer across the shared edge to switch computers. "
#ifdef Q_OS_LINUX
        "Use Stop or Ctrl+Alt+Shift+Esc to end sharing.\n\n"
        "To share one item, enable Clipboard in Preferences and allow it in Identity and Pairings on both computers. "
        "Copy normally, release all keys and press the send shortcut on the source keyboard. "
        "On a Wayland server, move the pointer onto the client within 10 seconds. Copying again cancels the send. "
        "Paste on the destination. Choose the shortcut in Preferences."
#else
        "Both computers must allow clipboard access for copying and pasting."
#endif
    );
  });
  add("about", "About Deskflow", nullptr, [this] {
    auto *about = ADW_ABOUT_DIALOG(adw_about_dialog_new());
    adw_about_dialog_set_application_name(about, kAppName);
    adw_about_dialog_set_application_icon(about, kRevFqdnName);
    adw_about_dialog_set_developer_name(about, "Deskflow Developers");
    adw_about_dialog_set_version(about, kDisplayVersion);
    adw_about_dialog_set_comments(about, kAppDescription);
    adw_about_dialog_set_copyright(about, kCopyright);
    adw_about_dialog_set_license_type(about, GTK_LICENSE_GPL_2_0_ONLY);
    adw_dialog_present(ADW_DIALOG(about), m_window);
  });
  add("quit", "Quit", "<Primary>q", [this] { quit(); });
  gtk_menu_button_set_menu_model(GTK_MENU_BUTTON(button), G_MENU_MODEL(menu));
}

void Window::updateHistory()
{
  auto *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
  auto *popover = gtk_popover_new();
  gtk_popover_set_child(GTK_POPOVER(popover), box);
  gtk_menu_button_set_popover(GTK_MENU_BUTTON(m_history), popover);
  const auto hosts = Settings::value(Settings::Client::RecentRemoteHosts).toStringList();
  gtk_widget_set_visible(m_history, !hosts.isEmpty());
  for (const auto &host : hosts) {
    auto *item = gtk_button_new_with_label(host.toUtf8());
    gtk_widget_add_css_class(item, "flat");
    gtk_box_append(GTK_BOX(box), item);
    on(item, "clicked", [this, host] {
      gtk_editable_set_text(GTK_EDITABLE(m_host), host.toUtf8());
      gtk_menu_button_popdown(GTK_MENU_BUTTON(m_history));
    });
  }
  auto *clear = gtk_button_new_with_label("Clear history");
  gtk_box_append(GTK_BOX(box), clear);
  on(clear, "clicked", [this] {
    gtk_menu_button_popdown(GTK_MENU_BUTTON(m_history));
    Settings::setValue(Settings::Client::RecentRemoteHosts, {});
    gtk_widget_set_visible(m_history, false);
  });
}

bool Window::canHide() const
{
  auto *app = G_APPLICATION(gtk_window_get_application(GTK_WINDOW(m_window)));
  return g_application_get_dbus_connection(app) && !(g_application_get_flags(app) & G_APPLICATION_NON_UNIQUE);
}

Window::~Window()
{
  disconnect(&m_core, nullptr, this, nullptr);
  m_core.cleanup();
  g_object_unref(m_buffer);
}

void Window::present()
{
  if (m_quitting)
    return;
  gtk_window_present(GTK_WINDOW(m_window));
}

bool Window::server() const
{
  return gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(m_server));
}

bool Window::busy() const
{
  return m_core.processState() != ProcessState::Stopped;
}

void Window::quit()
{
  if (m_quitting)
    return;
  m_quitting = true;
  m_restarting = false;
  saveConnection(false);
  if (!busy()) {
    gtk_window_destroy(GTK_WINDOW(m_window));
    return;
  }
  gtk_widget_set_sensitive(m_window, false);
  if (m_core.processState() != ProcessState::Stopping)
    m_core.stop(Settings::Desktop);
  QTimer::singleShot(3000, this, [this] { gtk_window_destroy(GTK_WINDOW(m_window)); });
}

void Window::bindCore()
{
  connect(&m_network, &NetworkMonitor::ipAddressesChanged, this, [this](const QStringList &addresses) {
    m_addresses = addresses;
    update();
  });
  connect(&m_core, &CoreProcess::logLine, this, &Window::log);
  connect(&m_core, &CoreProcess::peerFingerprint, this, &Window::pair);
  connect(&m_core, &CoreProcess::unrecognisedClient, this, &Window::unknownClient);
  connect(&m_core, &CoreProcess::processStateChanged, this, [this](ProcessState state) {
    m_retry.clear();
    if (state == ProcessState::Stopped) {
      if (m_quitting) {
        gtk_window_destroy(GTK_WINDOW(m_window));
        return;
      }
      if (!m_stopping) {
        m_notice = "Sharing stopped unexpectedly. Check the log for details.";
        present();
      }
      if (m_restarting) {
        m_restarting = false;
        QTimer::singleShot(0, this, &Window::start);
      }
      m_stopping = false;
    }
    if (state != ProcessState::Started) {
      m_clients.clear();
      m_tls.clear();
      if (m_pairing)
        adw_dialog_force_close(m_pairing);
    }
    update();
  });
  connect(&m_core, &CoreProcess::connectionStateChanged, this, [this](ConnectionState state) {
    m_notice.clear();
    m_retry.clear();
    if (state != ConnectionState::Connected)
      m_tls.clear();
    update();
  });
  connect(&m_core, &CoreProcess::securityLevelChanged, this, [this](const QString &protocol) {
    m_tls = protocol;
    update();
  });
  connect(&m_core, &CoreProcess::connectedClientsChanged, this, [this](const QStringList &clients) {
    m_clients = clients;
    update();
  });
  connect(&m_core, &CoreProcess::retryIn, this, [this](int seconds) {
    m_retry = seconds == 1 ? QStringLiteral("Retrying in 1 second.") : QString("Retrying in %1 seconds.").arg(seconds);
#ifdef Q_OS_LINUX
    if (!server())
      m_retry += QString(" Check both firewalls for TCP port %1 (outbound here, inbound on the server).")
                     .arg(Settings::value(Settings::Core::Port).toInt());
#endif
    update();
  });
  connect(&m_core, &CoreProcess::connectionRefused, this, [this](core::ConnectionRefusal reason) {
    using enum core::ConnectionRefusal;
    switch (reason) {
    case AlreadyConnected:
      m_notice = "A computer with this name is already connected.";
      break;
    case IncompatibleVersion:
      m_notice = "Check the Deskflow versions on both computers.";
      break;
    case UnknownClient:
      m_notice = "Add this computer to the server’s screen layout.";
      break;
    case ProtocolError:
      m_notice = "Protocol error. Check the log for details.";
      break;
    }
    log(m_notice);
    update();
  });
  connect(&m_core, &CoreProcess::missingKeyboardLayouts, this, [this](const QString &layouts) {
    if (!Settings::value(Settings::Gui::IgnoreMissingKeyboardLayouts).toBool())
      alert(m_window, "Keyboard layouts missing", "Install these layouts to match the other computer.\n" + layouts);
  });
  connect(&m_core, &CoreProcess::error, this, [this](CoreProcess::Error error) {
    if (m_quitting)
      return;
    if (error == CoreProcess::Error::IdentityUnavailable) {
      m_notice = "The system did not authorize this sharing session.";
      update();
      alert(
          m_window, "Identity approval failed",
          "Run the installed Deskflow package and approve the system prompt. "
          "If no prompt appears, check Polkit, Network Setup and the Deskflow identity service."
      );
      return;
    }
    alert(m_window, "Could not start sharing", "Check the server configuration and the deskflow-core installation.");
  });
}

void Window::refreshSettings()
{
  m_fingerprint = gui::TlsUtility::certFingerprint();
  const auto title = Settings::value(Settings::Gui::ShowVersionInTitle).toBool()
                         ? QString("%1 %2").arg(kAppName, kDisplayVersion)
                         : QString(kAppName);
  gtk_window_set_title(GTK_WINDOW(m_window), title.toUtf8());
  updateHistory();
  update();
}

void Window::update()
{
  const bool running = busy();
  const bool isServer = server();
  const bool writable = Settings::isWritable();
  const bool external = m_config.useExternalConfig();
  const bool canEdit = !running && writable;
  for (auto *widget : {m_mode, m_name, m_host})
    gtk_widget_set_sensitive(widget, canEdit);
  gtk_widget_set_visible(m_host, !isServer);
  for (auto *widget : {m_address, m_layout, m_shortcuts})
    gtk_widget_set_visible(widget, isServer);
  gtk_widget_set_sensitive(m_shortcuts, !external && writable);
  gtk_widget_set_sensitive(m_layout, writable);
  gtk_widget_set_sensitive(m_options, writable);
  gtk_widget_set_sensitive(m_run, m_core.processState() != ProcessState::Stopping);
  gtk_widget_set_visible(m_restart, m_core.isStarted());
  gtk_button_set_label(GTK_BUTTON(m_run), running ? "Stop" : isServer ? "Start Sharing" : "Connect");
  gtk_widget_remove_css_class(m_run, running ? "suggested-action" : "destructive-action");
  gtk_widget_add_css_class(m_run, running ? "destructive-action" : "suggested-action");

#ifdef Q_OS_LINUX
  const auto &policy = lan::policy();
  const auto addresses = policy ? QStringList{policy->address} : QStringList{};
#else
  const auto bind = Settings::value(Settings::Core::Interface).toString();
  const auto addresses = bind.isEmpty() ? m_addresses : QStringList{bind};
#endif
  setSubtitle(m_address, addresses.isEmpty() ? "No active network" : addresses.first());
  gtk_widget_set_tooltip_text(m_address, addresses.join('\n').toUtf8());
  gtk_widget_set_sensitive(m_address, !addresses.isEmpty());

  int clients = 0;
  for (const auto &computer : m_config.computers())
    if (!computer.isNull() && !computer.isServer())
      ++clients;
  setSubtitle(
      m_layout, external       ? m_config.configFile()
                : clients == 0 ? "Add a computer"
                : clients == 1 ? "1 client"
                               : QString("%1 clients").arg(clients)
  );
  const auto code = PeerTrust::verificationCode(m_fingerprint);
  setSubtitle(m_identity, code.isEmpty() ? "View or create a certificate" : "Verification code  " + code);

#ifdef Q_OS_LINUX
  if (lan::active() && !policy) {
    setSubtitle(m_address, "No approved network");
    gtk_button_set_label(GTK_BUTTON(m_run), "Set Up Network");
    gtk_image_set_from_icon_name(GTK_IMAGE(m_icon), "network-offline-symbolic");
    gtk_label_set_text(GTK_LABEL(m_status), "Network access blocked");
    gtk_label_set_text(GTK_LABEL(m_detail), "Choose a trusted network and approve the other computer before sharing.");
    return;
  }
#endif
  QString title = "Ready to share";
  QString detail = "Use this keyboard and mouse on other computers.";
  const char *icon = "input-keyboard-symbolic";
  if (!isServer) {
    title = "Ready to connect";
    detail = "Use the keyboard and mouse from a server.";
    icon = "video-display-symbolic";
  }
  if (running) {
    switch (m_core.connectionState()) {
    case ConnectionState::Listening:
      title = "Listening";
      detail = QString("Waiting for clients on port %1").arg(Settings::value(Settings::Core::Port).toInt());
      break;
    case ConnectionState::Connected:
      title = "Connected";
      detail = isServer ? m_clients.join(", ") : text(m_host);
      if (!m_tls.isEmpty())
        detail += "  ·  " + m_tls;
      icon = "network-transmit-receive-symbolic";
      break;
    case ConnectionState::Connecting:
      title = isServer ? "Starting…" : "Connecting…";
      detail = isServer ? text(m_name) : text(m_host);
      break;
    case ConnectionState::Disconnected:
      title = "Disconnected";
      detail = "Waiting to reconnect";
      break;
    }
    if (m_core.processState() == ProcessState::RetryPending) {
      title = "Restarting Deskflow core…";
      detail = "The sharing process stopped. Open View Log for details.";
    } else if (m_core.processState() == ProcessState::Stopping) {
      title = "Stopping…";
      detail.clear();
    }
  }
  if (!m_notice.isEmpty())
    detail = m_notice;
  else if (!m_retry.isEmpty())
    detail = m_retry;
  gtk_image_set_from_icon_name(GTK_IMAGE(m_icon), icon);
  gtk_label_set_text(GTK_LABEL(m_status), title.toUtf8());
  gtk_label_set_text(GTK_LABEL(m_detail), detail.toUtf8());
}

bool Window::saveConnection(bool interactive)
{
  const auto name = text(m_name).trimmed();
  const auto host = text(m_host).trimmed();
  if (!validName(name)) {
    if (interactive)
      alert(
          m_window, "Invalid computer name",
          "Use up to 255 letters, digits, dots, underscores or hyphens. Start and end with a letter or digit."
      );
    return false;
  }
  if (!server() && !validHosts(host) && interactive) {
#ifdef Q_OS_LINUX
    alert(
        m_window, "Enter a LAN address",
        "Use approved numeric IP addresses only, without ports. Separate multiple addresses with commas."
    );
#else
    alert(m_window, "Enter a server address", "Use a hostname or IP address. Separate multiple addresses with commas.");
#endif
    return false;
  }
  for (const auto &computer : std::as_const(m_config).computers()) {
    if ((!computer.isServer() && computer.name().compare(name, Qt::CaseInsensitive) == 0) ||
        computer.aliases().contains(name, Qt::CaseInsensitive)) {
      if (interactive)
        alert(m_window, "Name already in use", "Choose a unique name for this computer.");
      return false;
    }
  }
  if (!Settings::isWritable())
    return true;
  if (name != m_config.getServerName()) {
    changeShortcutTarget(m_config, m_config.getServerName(), name);
    Settings::setValue(Settings::Core::ComputerName, name);
    m_config.updateServerName();
    commitLayout();
  }
  Settings::setValue(Settings::Core::CoreMode, server() ? Settings::Server : Settings::Client);
  if (!server() && (host.isEmpty() || validHosts(host)))
    Settings::setValue(Settings::Client::RemoteHost, host);
  Settings::save(false);
  return true;
}

#ifdef Q_OS_LINUX
void Window::setupNetwork()
{
  if (busy()) {
    alert(m_window, "Stop sharing first", "Stop the current connection before changing network access.");
    return;
  }
  if (!Settings::isWritable()) {
    alert(
        m_window, "Settings are read-only", "Make your Deskflow preferences writable before setting up this computer."
    );
    return;
  }

  auto *dialog = networkSetup(server(), lan::policy(), [this](const lan::Policy &policy) {
    if (m_quitting)
      return;
    const bool isServer = !policy.incoming.isEmpty();
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(isServer ? m_server : m_client), true);
    if (!isServer)
      gtk_editable_set_text(GTK_EDITABLE(m_host), policy.outgoing.join(", ").toUtf8());
    // The current process is already confined. Reopen from the desktop so a
    // new broker can restrict itself to the freshly authorized policy.
    quit();
  });
  adw_dialog_present(dialog, m_window);
}
#endif

void Window::start()
{
#ifdef Q_OS_LINUX
  if (!m_quitting && lan::active() && !lan::policy()) {
    setupNetwork();
    return;
  }
#endif
  if (m_quitting || busy() || !saveConnection(true))
    return;
#ifdef Q_OS_LINUX
  if (lan::active()) {
    const auto error = lan::checkAccess(server(), text(m_host));
    if (!error.isEmpty()) {
      alert(m_window, "Network access denied", error);
      return;
    }
  }
#endif
  if (!ensureIdentity())
    return;
  if (server() && !m_config.useExternalConfig() && !m_config.computerExists(m_config.getServerName())) {
    if (!m_config.ensureServer()) {
      alert(m_window, "No space in layout", "Remove a client to make room for this computer.");
      return;
    }
    commitLayout();
  }
  if (!server() && Settings::isWritable()) {
    auto history = Settings::value(Settings::Client::RecentRemoteHosts).toStringList();
    const auto host = text(m_host).trimmed();
    history.removeAll(host);
    history.prepend(host);
    Settings::setValue(Settings::Client::RecentRemoteHosts, history.mid(0, 10));
    updateHistory();
  }
  m_notice.clear();
  m_ignored.clear();
  m_core.setMode(server() ? Settings::Server : Settings::Client);
  m_core.start(Settings::Desktop);
}

void Window::restartIfRunning()
{
  if (m_core.isStarted()) {
    m_stopping = true;
    m_restarting = true;
    m_core.stop(Settings::Desktop);
  }
}

void Window::log(const QString &line)
{
  GtkTextIter start, end;
  gtk_text_buffer_get_end_iter(m_buffer, &end);
  gtk_text_buffer_insert(m_buffer, &end, (line.left(8192) + '\n').toUtf8(), -1);
  const int extra = gtk_text_buffer_get_line_count(m_buffer) - 2000;
  if (extra > 0) {
    gtk_text_buffer_get_start_iter(m_buffer, &start);
    gtk_text_buffer_get_iter_at_line(m_buffer, &end, extra);
    gtk_text_buffer_delete(m_buffer, &start, &end);
  }
  if (m_logView) {
    gtk_text_buffer_get_end_iter(m_buffer, &end);
    gtk_text_view_scroll_to_iter(m_logView, &end, 0, false, 0, 0);
  }
}

void Window::showLog()
{
  Form form("Connection Log", nullptr, 740, 560);
  auto *tools = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
  gtk_box_append(GTK_BOX(form.body), tools);
  auto *search = gtk_search_entry_new();
  gtk_widget_set_hexpand(search, true);
  gtk_box_append(GTK_BOX(tools), search);
  auto *copy = iconButton("edit-copy-symbolic", "Copy log");
  gtk_box_append(GTK_BOX(tools), copy);
  auto *clear = iconButton("edit-clear-all-symbolic", "Clear log");
  gtk_box_append(GTK_BOX(tools), clear);
  auto *scroller = gtk_scrolled_window_new();
  gtk_widget_set_vexpand(scroller, true);
  gtk_box_append(GTK_BOX(form.body), scroller);
  m_logView = GTK_TEXT_VIEW(gtk_text_view_new_with_buffer(m_buffer));
  gtk_text_view_set_editable(m_logView, false);
  gtk_text_view_set_monospace(m_logView, true);
  gtk_text_view_set_wrap_mode(m_logView, GTK_WRAP_WORD_CHAR);
  gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroller), GTK_WIDGET(m_logView));
  on(form.dialog, "closed", [this] { m_logView = nullptr; });
  on(clear, "clicked", [this] { gtk_text_buffer_set_text(m_buffer, "", -1); });
  on(copy, "clicked", [this] {
    GtkTextIter start, end;
    gtk_text_buffer_get_bounds(m_buffer, &start, &end);
    g_autofree char *lines = gtk_text_buffer_get_text(m_buffer, &start, &end, false);
    gdk_clipboard_set_text(gtk_widget_get_clipboard(m_window), lines);
  });
  auto find = [this, search](bool next) {
    const auto query = text(search);
    if (query.isEmpty() || !m_logView)
      return;
    GtkTextIter pos, start, end;
    gtk_text_buffer_get_start_iter(m_buffer, &pos);
    if (next)
      gtk_text_buffer_get_iter_at_mark(m_buffer, &pos, gtk_text_buffer_get_insert(m_buffer));
    if (gtk_text_iter_forward_search(&pos, query.toUtf8(), GTK_TEXT_SEARCH_CASE_INSENSITIVE, &start, &end, nullptr)) {
      gtk_text_buffer_select_range(m_buffer, &end, &start);
      gtk_text_view_scroll_to_iter(m_logView, &start, 0, true, 0, 0.5);
    } else {
      gtk_text_buffer_get_start_iter(m_buffer, &pos);
      gtk_text_buffer_place_cursor(m_buffer, &pos);
    }
  };
  on(search, "search-changed", [find] { find(false); });
  on(search, "activate", [find] { find(true); });
  adw_dialog_present(form.dialog, m_window);
}

} // namespace deskflow::gtk
