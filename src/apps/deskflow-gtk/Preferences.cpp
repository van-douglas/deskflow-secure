// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Window.h"

#include "common/LogLevel.h"
#ifdef Q_OS_LINUX
#include "NetworkSetup.h"
#include "common/ClipboardShortcut.h"
#include "common/LinuxNetwork.h"
#include "common/PlatformInfo.h"
#endif
#include "gui/TlsUtility.h"

namespace deskflow::gtk {

void Window::preferences()
{
  using Core = Settings::Core;
  using Server = struct Settings::Server;
  using Client = struct Settings::Client;
  using Gui = Settings::Gui;
  using Log = Settings::Log;

  Form form("Preferences", "Save", 540, 650);
  // Keep edits in the dialog until Save, including changes to dependent fields.
  QList<std::function<void()>> writes;
  auto flag = [&](GtkWidget *section, const char *title, const QString &key) {
    auto *field = toggle(section, title, Settings::value(key).toBool());
    writes.append([=] { Settings::setValue(key, active(field)); });
    return field;
  };
  auto spin = [&](GtkWidget *section, const char *title, const QString &key, double min, double max, double step = 1.) {
    auto *field = number(section, title, Settings::value(key).toDouble(), min, max, step);
    writes.append([=] {
      const auto value = adw_spin_row_get_value(ADW_SPIN_ROW(field));
      Settings::setValue(key, step < 1 ? QVariant(value) : QVariant(static_cast<int>(value)));
    });
    return field;
  };
  auto edit = [&](GtkWidget *section, const char *title, const QString &key) {
    auto *field = entry(section, title, Settings::value(key).toString());
    writes.append([=] { Settings::setValue(key, text(field).trimmed()); });
    return field;
  };
  auto depend = [](GtkWidget *toggle, GtkWidget *widget) {
    g_object_bind_property(toggle, "active", widget, "sensitive", G_BINDING_SYNC_CREATE);
  };

  auto *general = group(form.body, "General");
  flag(general, "Start sharing when Deskflow opens", Gui::AutoStartCore);
  if (canHide()) {
    auto *background = flag(general, "Keep sharing when the window closes", Gui::RunInBackground);
    setSubtitle(background, "Open Deskflow again to restore the window. Quit stops sharing.");
  }
  flag(general, "Prevent sleep while sharing", Core::PreventSleep);
  flag(general, "Show version in window title", Gui::ShowVersionInTitle);
  flag(general, "Hide missing keyboard layout warnings", Gui::IgnoreMissingKeyboardLayouts);

  auto *network = group(form.body, "Connection");
#ifdef Q_OS_LINUX
  auto *setup =
      row(network, "security-high-symbolic", "Network Setup",
          busy() ? QString("Stop sharing to change network access.")
                 : QString("Change approved networks and computers."));
  adw_action_row_add_suffix(ADW_ACTION_ROW(setup), gtk_image_new_from_icon_name("go-next-symbolic"));
  gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(setup), true);
  gtk_widget_set_sensitive(setup, !busy());
  on(setup, "activated", [this] { setupNetwork(); });
  row(network, nullptr, "Administrator policy", lan::Policy::path());
  if (const auto &policy = lan::policy(); policy) {
    row(network, "network-wired-symbolic", "Local address",
        QString("%1 on %2").arg(policy->address, QString::fromLatin1(policy->device)));
    row(network, nullptr, "TCP port", QString::number(policy->port));
    const auto &peers = server() ? policy->incoming : policy->outgoing;
    row(network, nullptr, server() ? "Approved clients" : "Approved servers",
        peers.isEmpty() ? QString("None") : peers.join(", "));
    if (!peers.isEmpty())
      addFirewallRow(network, *policy, server());
  }
#else
  spin(network, "Port", Core::Port, 1, 65535);
#endif
#ifdef Q_OS_LINUX
  auto *sharing = group(
      form.body, "Clipboard",
      "Enable on both computers and grant clipboard permission when pairing. Copy normally, release all keys, "
      "then press the send shortcut on the same keyboard. Received items expire in Deskflow after one minute."
  );
  auto *clipboard = flag(sharing, "Send and receive individual items", Server::EnableClipboard);
  const auto shortcuts = clipboardShortcuts();
  const int currentShortcut = shortcuts.indexOf(Settings::value(Core::ClipboardShortcut).toString());
  auto *shortcut = choice(sharing, "Send current clipboard", shortcuts, currentShortcut < 0 ? 2 : currentShortcut);
  depend(clipboard, shortcut);
  writes.append([=] { Settings::setValue(Core::ClipboardShortcut, shortcuts.value(selected(shortcut))); });
  depend(clipboard, spin(sharing, "Size limit (MiB)", Server::ClipboardSize, 1, 64));
  setSubtitle(
      clipboard, server() ? "On Wayland, press the shortcut, then move onto the client within 10 seconds. "
                            "Copying again cancels the send."
                          : "Use this computer’s keyboard to send back to the server."
  );
  if (!server() && platform::isWayland()) {
    auto *retry = toggle(sharing, "Ask for desktop permissions again", false);
    setSubtitle(
        retry, "Save to forget this client’s previous desktop approval. In the next Remote Desktop prompt, "
               "allow remote interaction and clipboard access."
    );
    depend(clipboard, retry);
    writes.append([=] {
      if (active(clipboard) && active(retry)) {
        // The input worker can have saved a new token since Preferences opened.
        Settings::save(false);
        Settings::setValue(Client::XdpRestoreToken, QVariant());
      }
    });
  }
  row(general, "process-stop-symbolic", "Emergency stop",
      "Ctrl+Alt+Shift+Esc stops sharing. You can also use Stop in the main window.");
#endif
  if (server()) {
#ifndef Q_OS_LINUX
    auto interfaces = gui::NetworkMonitor::validAddresses();
    const auto bind = Settings::value(Core::Interface).toString();
    if (!bind.isEmpty() && !interfaces.contains(bind))
      interfaces.prepend(bind);
    interfaces.prepend("All interfaces");
    const int current = bind.isEmpty() ? 0 : static_cast<int>(interfaces.indexOf(bind));
    auto *interface = choice(network, "Listen on", interfaces, current);
#endif
    auto *protocol = choice(network, "Protocol", {"Synergy", "Barrier"}, static_cast<int>(Settings::networkProtocol()));
    writes.append([=] {
#ifndef Q_OS_LINUX
      Settings::setValue(Core::Interface, selected(interface) == 0 ? QString() : interfaces.value(selected(interface)));
#endif
      Settings::setValue(Server::Protocol, networkProtocolToOption(static_cast<NetworkProtocol>(selected(protocol))));
    });
    auto *heartbeat = flag(network, "Send heartbeats", Server::EnableHeartbeat);
    depend(heartbeat, spin(network, "Heartbeat interval (ms)", Server::Heartbeat, 1000, 30000, 1000));
#ifndef Q_OS_LINUX
    auto *sharing = group(form.body, "Clipboard", "Each paired computer also needs clipboard permission.");
    auto *clipboard = flag(sharing, "Share clipboard", Server::EnableClipboard);
    depend(clipboard, spin(sharing, "Size limit (MiB)", Server::ClipboardSize, 1, 10000));
#endif
    auto *switching = group(form.body, "Switching computers");
    auto *delay = flag(switching, "Wait at the screen edge", Server::EnableSwitchDelay);
    depend(delay, spin(switching, "Delay (ms)", Server::SwitchDelay, 10, 10000, 10));
    auto *tap = flag(switching, "Require a double tap at the edge", Server::EnableSwitchDoubleTap);
    depend(tap, spin(switching, "Double tap interval (ms)", Server::SwitchDoubleTap, 10, 10000, 10));
    flag(switching, "Use relative mouse movements", Server::RelativeMouseMoves);
    flag(switching, "Lock pointer to this computer at startup", Server::DefaultLockToComputerState);
    flag(switching, "Disable pointer locking", Server::DisableLockToComputer);
    flag(switching, "Keep foreground window on Windows", Server::Win32KeepForeground);
  } else {
    flag(network, "Use adaptive connection retries", Client::DynamicConnectionRetry);
    auto *input = group(form.body, "Keyboard and mouse");
    flag(input, "Synchronize keyboard layouts", Client::LanguageSync);
    flag(input, "Invert vertical scrolling", Client::InvertYScroll);
    spin(input, "Vertical scroll speed", Client::YScrollScale, 0.1, 10, 0.1);
    flag(input, "Invert horizontal scrolling", Client::InvertXScroll);
    spin(input, "Horizontal scroll speed", Client::XScrollScale, 0.1, 10, 0.1);
  }
#ifndef Q_OS_LINUX
  auto *security = group(form.body, "Identity");
  auto *cert = edit(security, "Certificate path", Settings::Security::Certificate);
  browse(cert);
  gtk_widget_set_sensitive(cert, !busy());
#endif
  auto *logging = group(form.body, "Logging");
  auto *level = choice(
      logging, "Log level", LogLevel::logLevelNames(), static_cast<int>(LogLevel::fromOption(Settings::logLevelText()))
  );
  auto *file = flag(logging, "Save log to file", Log::ToFile);
  auto *path = edit(logging, "Log file", Log::File);
  browse(path, true);
  depend(file, path);
#ifndef Q_OS_LINUX
  auto *commands = group(form.body, "Local commands", "Only enable commands you trust.");
  auto *enter = flag(commands, "Run when the pointer enters", Core::EnableEnterCommand);
  depend(enter, edit(commands, "Enter command", Core::ComputerEnterCommand));
  auto *leave = flag(commands, "Run when the pointer leaves", Core::EnableExitCommand);
  depend(leave, edit(commands, "Exit command", Core::ComputerExitCommand));
#endif
  on(form.apply, "clicked", [=, this] {
#ifndef Q_OS_LINUX
    const auto certificate = text(cert).trimmed();
    if (!QDir::isAbsolutePath(certificate) ||
        (certificate != Settings::value(Settings::Security::Certificate).toString() && QFile::exists(certificate) &&
         !gui::TlsUtility::isCertValid(certificate))) {
      alert(m_window, "Invalid certificate path", "Choose an Ed25519 certificate or an unused absolute path.");
      return;
    }
#endif
    if (active(file) && !QDir::isAbsolutePath(text(path).trimmed())) {
      alert(m_window, "Invalid log file", "Choose an absolute path for the log file.");
      return;
    }
    const bool clipboard = Settings::value(Server::EnableClipboard).toBool();
    for (const auto &write : writes)
      write();
    if (clipboard != Settings::value(Server::EnableClipboard).toBool()) {
      Settings::setValue(Client::XdpRestoreToken, QString());
      Settings::setValue(Server::XdpRestoreToken, QString());
      Settings::setValue(Server::XdpClipboardRetried, false);
    }
    Settings::setValue(Log::Level, LogLevel::toOption(selected(level)));
    Settings::save(false);
    adw_dialog_close(form.dialog);
    refreshSettings();
    restartIfRunning();
  });
  adw_dialog_present(form.dialog, m_window);
}

} // namespace deskflow::gtk
