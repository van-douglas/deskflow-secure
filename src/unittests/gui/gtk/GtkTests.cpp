// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Pairing.h"
#include "Window.h"
#ifdef Q_OS_LINUX
#include "NetworkSetup.h"
#endif
#include "net/SecureUtils.h"

#include <QScopeGuard>
#include <QTemporaryDir>
#include <QTest>

using namespace deskflow::gtk;

namespace {

GtkWidget *find(GtkWidget *widget, GType type, const char *title)
{
  if (!widget)
    return nullptr;
  if (G_TYPE_CHECK_INSTANCE_TYPE(widget, type)) {
    const char *value = nullptr;
    if (ADW_IS_PREFERENCES_ROW(widget))
      value = adw_preferences_row_get_title(ADW_PREFERENCES_ROW(widget));
    else if (GTK_IS_BUTTON(widget))
      value = gtk_button_get_label(GTK_BUTTON(widget));
    else if (GTK_IS_LABEL(widget))
      value = gtk_label_get_text(GTK_LABEL(widget));
    if (g_strcmp0(value ? value : gtk_widget_get_tooltip_text(widget), title) == 0)
      return widget;
  }
  for (auto *child = gtk_widget_get_first_child(widget); child; child = gtk_widget_get_next_sibling(child))
    if (auto *match = find(child, type, title))
      return match;
  return nullptr;
}

bool clickButton(GtkWidget *root, const char *title)
{
  auto *button = find(root, GTK_TYPE_BUTTON, title);
  if (!button || !gtk_widget_get_sensitive(button))
    return false;
  g_signal_emit_by_name(button, "clicked");
  return true;
}

// Exercise the same GLib event loop used by the GTK application.
bool waitUntil(std::function<bool()> ready)
{
  QElapsedTimer timer;
  timer.start();
  while (!ready() && timer.elapsed() < 5000) {
    g_main_context_iteration(nullptr, false);
    g_usleep(1000);
  }
  return ready();
}

} // namespace

class GtkTests : public QObject
{
  Q_OBJECT
  QTemporaryDir m_temp;
  AdwApplication *m_app = nullptr;

private Q_SLOTS:
  void initTestCase()
  {
    QVERIFY(m_temp.isValid());
    for (const auto *key : {"XDG_CONFIG_HOME", "XDG_STATE_HOME", "TMPDIR"})
      qputenv(key, m_temp.path().toUtf8());
    Settings::setValue(Settings::Core::ComputerName, "studio");
    Settings::setValue(Settings::Gui::AutoStartCore, false);
    if (!gtk_init_check()) {
      QVERIFY2(!qEnvironmentVariableIsSet("DESKFLOW_TEST_REQUIRE_GTK_DISPLAY"), "GTK could not open the test display");
      return;
    }
    QVERIFY(QDir().mkpath(Settings::tlsDir()));
    deskflow::generatePemSelfSignedCert(
        Settings::value(Settings::Security::Certificate).toString(), deskflow::KeyStorage::OwnerOnlyFile
    );
    adw_init();
    g_object_set(gtk_settings_get_default(), "gtk-enable-animations", false, nullptr);
    m_app = adw_application_new("org.deskflow.GtkTests", G_APPLICATION_NON_UNIQUE);
    QVERIFY(g_application_register(G_APPLICATION(m_app), nullptr, nullptr));
  }

  void cleanupTestCase()
  {
    g_clear_object(&m_app);
  }

  void addresses()
  {
    QVERIFY(validName("studio-2.local"));
    QVERIFY(!validName("bad name"));
    QVERIFY(!validName("-unstable"));
    QVERIFY(!validName(QString(256, 'x')));
#ifdef Q_OS_LINUX
    QVERIFY(validHosts("10.0.0.10, fd00::1"));
    QVERIFY(!validHosts("studio.local"));
    QVERIFY(!validHosts("10.0.0.10:24800"));
    QVERIFY(!validHosts("203.0.113.1"));
#else
    QVERIFY(validHosts("studio.local, 10.0.0.10:24800, [::1]:1234, ::1"));
#endif
    QVERIFY(!validHosts(""));
    QVERIFY(!validHosts("server:0"));
    QVERIFY(!validHosts("server:123456"));
    QVERIFY(!validHosts("host, ,host"));
    QVERIFY(!validHosts("[::1]:bad"));
  }

#ifdef Q_OS_LINUX
  void renewDesktopPermissions()
  {
    if (!m_app)
      QSKIP("No GTK display");
    const auto session = qgetenv("XDG_SESSION_TYPE");
    const auto cleanup = qScopeGuard([&] {
      if (session.isNull())
        qunsetenv("XDG_SESSION_TYPE");
      else
        qputenv("XDG_SESSION_TYPE", session);
      Settings::setValue(Settings::Server::EnableClipboard, false);
      Settings::setValue(Settings::Server::XdpRestoreToken, {});
      Settings::setValue(Settings::Client::XdpRestoreToken, {});
    });
    qputenv("XDG_SESSION_TYPE", "wayland");
    Settings::setValue(Settings::Core::CoreMode, Settings::Client);
    Settings::setValue(Settings::Server::EnableClipboard, true);
    Settings::setValue(Settings::Client::XdpRestoreToken, "test-client");
    Settings::setValue(Settings::Server::XdpRestoreToken, "test-server");
    Window window(GTK_APPLICATION(m_app));
    auto *root = ADW_APPLICATION_WINDOW(gtk_application_get_active_window(GTK_APPLICATION(m_app)));
    for (bool save : {false, true}) {
      g_action_group_activate_action(G_ACTION_GROUP(m_app), "preferences", nullptr);
      auto *dialog = GTK_WIDGET(adw_application_window_get_visible_dialog(root));
      auto *retry = find(dialog, ADW_TYPE_SWITCH_ROW, "Ask for desktop permissions again");
      QVERIFY(retry && !active(retry));
      adw_switch_row_set_active(ADW_SWITCH_ROW(retry), true);
      QVERIFY(clickButton(dialog, save ? "Save" : "Cancel"));
      QVERIFY(waitUntil([&] { return !adw_application_window_get_visible_dialog(root); }));
      QCOMPARE(Settings::value(Settings::Client::XdpRestoreToken).toString(), save ? "" : "test-client");
      QCOMPARE(Settings::value(Settings::Server::XdpRestoreToken).toString(), "test-server");
      QVERIFY(Settings::value(Settings::Server::EnableClipboard).toBool());
    }
    window.quit();
    QVERIFY(waitUntil([&] { return !gtk_application_get_windows(GTK_APPLICATION(m_app)); }));
  }

  void keyboardCheck()
  {
    if (!m_app)
      QSKIP("No GTK display");
    Window window(GTK_APPLICATION(m_app));
    auto *root = ADW_APPLICATION_WINDOW(gtk_application_get_active_window(GTK_APPLICATION(m_app)));
    g_action_group_activate_action(G_ACTION_GROUP(m_app), "keyboard-check", nullptr);
    auto *dialog = adw_application_window_get_visible_dialog(root);
    QVERIFY(dialog);
    auto *view = GTK_WIDGET(dialog);
    g_autoptr(GListModel) controllers = gtk_widget_observe_controllers(view);
    bool tested = false;
    for (guint i = 0; i < g_list_model_get_n_items(controllers); ++i) {
      g_autoptr(GObject) controller = G_OBJECT(g_list_model_get_item(controllers, i));
      if (!GTK_IS_EVENT_CONTROLLER_KEY(controller) ||
          gtk_event_controller_get_propagation_phase(GTK_EVENT_CONTROLLER(controller)) != GTK_PHASE_CAPTURE)
        continue;
      auto press = [&](guint key, guint mask) {
        gboolean handled = false;
        g_signal_emit_by_name(controller, "key-pressed", key, 0u, mask, &handled);
        return handled;
      };
      if (!press(GDK_KEY_v, 0))
        continue;
      QVERIFY(find(view, GTK_TYPE_LABEL, "V without Ctrl"));
      QVERIFY(press(GDK_KEY_Control_R, 0));
      QVERIFY(find(view, GTK_TYPE_LABEL, "Right Ctrl pressed"));
      QVERIFY(press(GDK_KEY_A, GDK_CONTROL_MASK | GDK_LOCK_MASK));
      QVERIFY(find(view, GTK_TYPE_LABEL, "Ctrl+A"));
      QVERIFY(press(GDK_KEY_v, GDK_CONTROL_MASK | GDK_ALT_MASK));
      QVERIFY(find(view, GTK_TYPE_LABEL, "Ctrl+Alt+V"));
      g_signal_emit_by_name(controller, "key-released", GDK_KEY_Control_R, 0u, 0u);
      QVERIFY(find(view, GTK_TYPE_LABEL, "Right Ctrl released"));
      QVERIFY(!press(GDK_KEY_b, 0));
      QVERIFY(find(view, GTK_TYPE_LABEL, "Ctrl+Alt+V"));
      tested = true;
      break;
    }
    QVERIFY(tested);
    adw_dialog_force_close(dialog);
    window.quit();
    QVERIFY(waitUntil([&] { return !gtk_application_get_windows(GTK_APPLICATION(m_app)); }));
  }

  void firewallExport()
  {
    using deskflow::lan::Policy;
    const auto server = Policy::parse("enp3s0 192.168.50.2 24800\naccept 192.168.50.3\n");
    const auto client = Policy::parse("enp2s0 192.168.50.3 24800\nconnect 192.168.50.2\n");
    QVERIFY(server && client);
    QFile serverExample(QFINDTESTDATA("../../../../deploy/linux/deskflow.nft.example"));
    QFile clientExample(QFINDTESTDATA("../../../../deploy/linux/deskflow-client.nft.example"));
    QVERIFY(serverExample.open(QIODevice::ReadOnly));
    QVERIFY(clientExample.open(QIODevice::ReadOnly));
    QCOMPARE(firewallRules(*server), serverExample.readAll());
    QCOMPARE(firewallRules(*client), clientExample.readAll());

    auto mixed = Policy::parse("wlan0 fd00::2 34567\nconnect fd00::3\nconnect fd00::4\naccept fd00::5\n");
    QVERIFY(mixed);
    const auto rules = firewallRules(*mixed);
    QVERIFY(rules.contains("ip6 saddr fd00::2 ip6 daddr { fd00::3, fd00::4 } tcp dport 34567"));
    QVERIFY(rules.contains("ip6 saddr { fd00::5 } ip6 daddr fd00::2 tcp dport 34567"));
    QCOMPARE(rules.count("ct direction reply ct state established"), 2);
    mixed->device = "wlan*";
    QVERIFY(firewallRules(*mixed).isEmpty());
    mixed->device = "wlan0";
    mixed->outgoing[0] = "fd00::3\naccept fd00::6";
    QVERIFY(firewallRules(*mixed).isEmpty());
  }

  void setup_data()
  {
    QTest::addColumn<bool>("server");
    QTest::newRow("server") << true;
    QTest::newRow("client") << false;
  }

  void setup()
  {
    if (!m_app)
      QSKIP("No GTK display");
    QFETCH(bool, server);
    using namespace deskflow::lan;
    auto *parent = adw_application_window_new(GTK_APPLICATION(m_app));
    const auto destroy = qScopeGuard([parent] { gtk_window_destroy(GTK_WINDOW(parent)); });
    gtk_window_present(GTK_WINDOW(parent));
    QList<Interface> devices{{"lo", "127.0.0.1", "255.0.0.0"}};
    std::optional<Policy> proposed, committed;
    InstallReply reply;
    const SetupBackend backend{
        [&] { return devices; },
        [&](const Policy &policy, const QByteArray &revision, InstallReply response) {
          QVERIFY(revision.isEmpty());
          proposed = policy;
          reply = std::move(response);
        }
    };
    auto *dialog = networkSetup(true, {}, [&](const Policy &p) { committed = p; }, backend);
    adw_dialog_present(dialog, parent);
    auto *root = GTK_WIDGET(dialog);
    auto *role = find(root, ADW_TYPE_ACTION_ROW, server ? "Server" : "Client");
    QVERIFY(role);
    adw_action_row_activate(ADW_ACTION_ROW(role));
    QVERIFY(clickButton(root, "Continue"));
    QVERIFY(!clickButton(root, "Continue"));
    devices.append({"enp3s0", "192.168.5.2", "255.255.255.0"});
    devices.append({"wlan0", "fd00::2", "ffff:ffff:ffff:ffff::"});
    QVERIFY(clickButton(root, "Refresh networks"));
    auto *device = find(root, ADW_TYPE_COMBO_ROW, "Network interface");
    auto *port = find(root, ADW_TYPE_SPIN_ROW, "TCP port");
    QVERIFY(device && port);
    QCOMPARE(g_list_model_get_n_items(adw_combo_row_get_model(ADW_COMBO_ROW(device))), 2u);
    QCOMPARE(adw_spin_row_get_value(ADW_SPIN_ROW(port)), 24800.);
    if (!server) {
      adw_combo_row_set_selected(ADW_COMBO_ROW(device), 1);
      adw_spin_row_set_value(ADW_SPIN_ROW(port), 34567);
    }
    QVERIFY(clickButton(root, "Continue"));
    auto *ip = find(root, ADW_TYPE_ENTRY_ROW, "IP address");
    QVERIFY(ip);
    for (const auto *bad :
         {"", "host.local", "8.8.8.8", "192.168.5.2", "fd00::2", "192.168.5.0", "192.168.5.255", "192.168.6.3",
          "fd01::1", "192.168.5.1,192.168.5.1", "192.168.5.1:24800"}) {
      gtk_editable_set_text(GTK_EDITABLE(ip), bad);
      QVERIFY2(!clickButton(root, "Continue"), bad);
    }
    const char *peers = server ? "192.168.5.3, 192.168.5.4" : "fd00::3";
    gtk_editable_set_text(GTK_EDITABLE(ip), peers);
    QVERIFY(clickButton(root, "Continue"));
    QVERIFY(!proposed);
    QVERIFY(!adw_dialog_get_default_widget(dialog));
    QVERIFY(clickButton(root, "Back"));
    QCOMPARE(text(ip), QString::fromLatin1(peers));
    QVERIFY(clickButton(root, "Continue"));
    const auto available = devices;
    devices.clear();
    QVERIFY(clickButton(root, "Authorize…"));
    QVERIFY(!reply);
    devices = available;
    QVERIFY(clickButton(root, "Authorize…"));
    QVERIFY(reply && proposed);
    QCOMPARE(
        proposed->serialize(), server ? QByteArray("enp3s0 192.168.5.2 24800\naccept 192.168.5.3\naccept 192.168.5.4\n")
                                      : QByteArray("wlan0 fd00::2 34567\nconnect fd00::3\n")
    );
    QVERIFY(!adw_dialog_get_can_close(dialog));
    QVERIFY(!clickButton(root, "Back"));
    reply(setup::Result::Denied);
    QVERIFY(!committed);
    QVERIFY(adw_dialog_get_can_close(dialog));
    QVERIFY(clickButton(root, "Authorize…"));
    reply(setup::Result::Unavailable);
    QVERIFY(find(root, GTK_TYPE_LABEL, proposed->serialize().constData()));
    QVERIFY(clickButton(root, "Authorize…"));
    reply(setup::Result::Saved);
    QVERIFY(find(root, GTK_TYPE_LABEL, "Deskflow policy saved"));
    auto *firewall = find(root, ADW_TYPE_ACTION_ROW, "Firewall not checked");
    QVERIFY(firewall && gtk_widget_is_visible(firewall));
    QVERIFY(find(firewall, GTK_TYPE_BUTTON, "Export firewall rules"));
    QCOMPARE(
        QString::fromUtf8(adw_action_row_get_subtitle(ADW_ACTION_ROW(firewall))),
        server ? QStringLiteral("Check inbound TCP from 192.168.5.3, 192.168.5.4 to 192.168.5.2 on port 24800.")
               : QStringLiteral("Check outbound TCP from fd00::2 to fd00::3 on port 34567.")
    );
    QVERIFY(clickButton(root, "Quit Deskflow"));
    QVERIFY(waitUntil([&] { return committed.has_value(); }));
    QVERIFY(committed == proposed);
  }

  void retryGuidance()
  {
    if (!m_app)
      QSKIP("No GTK display");
    Settings::setValue(Settings::Core::CoreMode, Settings::Client);
    Settings::setValue(Settings::Client::RemoteHost, "10.0.0.10");
    Settings::setValue(Settings::Core::Port, 34567);
    QFile retry(m_temp.filePath("client-retry"));
    QFile refused(m_temp.filePath("unknown-client"));
    const auto cleanup = qScopeGuard([&] {
      retry.remove();
      refused.remove();
      Settings::setValue(Settings::Core::Port, {});
    });
    QVERIFY(retry.open(QIODevice::WriteOnly | QIODevice::NewOnly));
    retry.close();
    Window window(GTK_APPLICATION(m_app));
    auto *root = GTK_WIDGET(gtk_application_get_active_window(GTK_APPLICATION(m_app)));
    const auto *hint =
        "Retrying in 1 second. Check both firewalls for TCP port 34567 (outbound here, inbound on the server).";
    QVERIFY(clickButton(root, "Connect"));
    QVERIFY(waitUntil([&] { return find(root, GTK_TYPE_LABEL, hint); }));
    QVERIFY(clickButton(root, "Stop"));
    QVERIFY(waitUntil([&] { return find(root, GTK_TYPE_BUTTON, "Connect"); }));
    QVERIFY(!find(root, GTK_TYPE_LABEL, hint));
    QVERIFY(refused.open(QIODevice::WriteOnly | QIODevice::NewOnly));
    refused.close();
    QVERIFY(clickButton(root, "Connect"));
    QVERIFY(waitUntil([&] { return find(root, GTK_TYPE_LABEL, "Add this computer to the server’s screen layout."); }));
    QVERIFY(!find(root, GTK_TYPE_LABEL, hint));
    window.quit();
    QVERIFY(waitUntil([&] { return !gtk_application_get_windows(GTK_APPLICATION(m_app)); }));
  }

  void replaceAndCancel()
  {
    if (!m_app)
      QSKIP("No GTK display");
    using namespace deskflow::lan;
    auto *parent = adw_application_window_new(GTK_APPLICATION(m_app));
    const auto destroy = qScopeGuard([parent] { gtk_window_destroy(GTK_WINDOW(parent)); });
    gtk_window_present(GTK_WINDOW(parent));
    const auto current = Policy::parse("eth0 10.1.2.3 24500\naccept 10.1.2.4\nconnect 10.1.2.5");
    QVERIFY(current);
    bool applied = false;
    bool saved = false;
    const SetupBackend backend{
        [] { return QList<Interface>{{"eth0", "10.1.2.3", "255.255.255.0"}}; },
        [&](const Policy &changes, const QByteArray &revision, InstallReply response) {
          QCOMPARE(changes.incoming, current->incoming);
          QVERIFY(changes.outgoing.isEmpty());
          QCOMPARE(revision, current->revision());
          applied = true;
          response(setup::Result::Changed);
        }
    };
    auto *dialog = networkSetup(true, current, [&](const auto &) { saved = true; }, backend);
    adw_dialog_present(dialog, parent);
    auto *root = GTK_WIDGET(dialog);
    for (int step = 0; step < 3; ++step)
      QVERIFY(clickButton(root, "Continue"));
    QVERIFY(!clickButton(root, "Authorize…"));
    QVERIFY(!applied);
    auto *replace = find(root, ADW_TYPE_SWITCH_ROW, "Replace current policy");
    QVERIFY(replace);
    adw_switch_row_set_active(ADW_SWITCH_ROW(replace), true);
    QVERIFY(clickButton(root, "Authorize…"));
    QVERIFY(applied);
    QVERIFY(clickButton(root, "Cancel"));
    QVERIFY(waitUntil([&] { return !adw_application_window_get_visible_dialog(ADW_APPLICATION_WINDOW(parent)); }));
    QVERIFY(!saved);
  }
#endif

  void layoutRoundTrip()
  {
    ServerConfig config;
    QVERIFY(config.ensureServer());
    config.addClient("client");
    auto &computer = config.computers()[6];
    QCOMPARE(computer.name(), "client");
    computer.setAliases({"alias"});
    computer.setModifier(KeyboardModifier::Shift, static_cast<int>(KeyboardModifier::Ctrl));
    computer.setSwitchCorner(Computer::SwitchCorner::TopLeft, true);
    config.computers().swapItemsAt(6, 8);
    config.commit();
    Settings::proxy().sync();
    const ServerConfig loaded;
    QVERIFY(loaded == config);
    QString data;
    QTextStream out(&data);
    out << loaded;
    QVERIFY(data.contains("studio:\n\t\tright = client"));
    QVERIFY(data.contains("client:\n\t\tleft = studio"));
  }

  void shortcutTargets()
  {
    ServerConfig config;
    Hotkey shortcut;
    KeySequence button;
    QVERIFY(button.appendMouseButton(Qt::RightButton));
    shortcut.setKeySequence(button);
    QCOMPARE(shortcut.text(), "mousebutton(2)");
    Action action{};
    action.setType(static_cast<int>(Action::Type::switchToComputer));
    action.setSwitchComputerName("client");
    shortcut.addAction(action);
    config.hotkeys().append(shortcut);
    QVERIFY(changeShortcutTarget(config, "client", "laptop"));
    QCOMPARE(config.hotkeys().first().actions().first().switchComputerName(), "laptop");
    QVERIFY(!changeShortcutTarget(config, "laptop", {}));
  }

  void pairing()
  {
    if (!m_app)
      QSKIP("No GTK display");
    auto *parent = adw_application_window_new(GTK_APPLICATION(m_app));
    gtk_window_present(GTK_WINDOW(parent));
    const QByteArray local(32, 'a'), remote(32, 'b');
    for (bool server : {true, false}) {
      std::optional<deskflow::PeerPermissions> result;
      auto *dialog =
          pairingDialog(local, remote, server ? "" : "[host]:24800", [&](auto permissions) { result = permissions; });
      adw_dialog_present(dialog, parent);
      auto *root = GTK_WIDGET(dialog);
      auto *button = find(root, GTK_TYPE_BUTTON, "Pair");
      auto *name = find(root, ADW_TYPE_ENTRY_ROW, server ? "Exact client name" : "Server endpoint");
      auto *code = find(root, ADW_TYPE_ENTRY_ROW, "Other computer’s 20-character code");
      QVERIFY(button && name && code);
      QVERIFY(!gtk_widget_is_sensitive(button));
      QCOMPARE(bool(gtk_editable_get_editable(GTK_EDITABLE(name))), server);
      gtk_editable_set_text(GTK_EDITABLE(code), deskflow::PeerTrust::verificationCode(local).toUtf8());
      QVERIFY(!gtk_widget_is_sensitive(button));
      gtk_editable_set_text(GTK_EDITABLE(code), deskflow::PeerTrust::verificationCode(remote).toUtf8());
      if (server) {
        gtk_editable_set_text(GTK_EDITABLE(name), "bad name");
        QVERIFY(!gtk_widget_is_sensitive(button));
        gtk_editable_set_text(GTK_EDITABLE(name), "laptop");
      }
      QVERIFY(gtk_widget_is_sensitive(button));
      auto *keys =
          find(root, ADW_TYPE_SWITCH_ROW, server ? "Send keystrokes to client" : "Accept keystrokes from server");
      auto *clipboard = find(root, ADW_TYPE_SWITCH_ROW, "Allow clipboard sharing");
      QVERIFY(keys && clipboard && !active(keys) && !active(clipboard));
      adw_switch_row_set_active(ADW_SWITCH_ROW(keys), true);
      g_signal_emit_by_name(button, "clicked");
      QVERIFY(waitUntil([&] { return result.has_value(); }));
      QVERIFY(result->keyboard && !result->clipboard);
      QCOMPARE(result->identity, server ? "laptop" : "[host]:24800");
    }
    gtk_window_destroy(GTK_WINDOW(parent));
  }

  void pairingSession_data()
  {
    QTest::addColumn<bool>("server");
    QTest::newRow("pair-client") << true;
    QTest::newRow("pair-server") << false;
  }

  void pairingSession()
  {
    if (!m_app)
      QSKIP("No GTK display");
    QFETCH(bool, server);
    const QByteArray remote(32, 'b');
    const auto digest = remote.toHex().toUpper();
    const QByteArray endpoint = server ? "" : "[10.0.0.10]:24800";
    const auto name = server ? QStringLiteral("guest") : QString::fromLatin1(endpoint);
    const auto path = (server ? Settings::tlsTrustedClientsDb() : Settings::tlsTrustedServersDb()) + ".paired.json";
    QFile request(m_temp.filePath("pairing-request"));
    QVERIFY(request.open(QIODevice::WriteOnly | QIODevice::NewOnly));
    const auto message = digest + ':' + endpoint.toHex();
    QCOMPARE(request.write(message), message.size());
    request.close();
    const auto removeRequest = qScopeGuard([&] { request.remove(); });
    Settings::setValue(Settings::Core::CoreMode, server ? Settings::Server : Settings::Client);
    Settings::setValue(Settings::Client::RemoteHost, "10.0.0.10");
    Window window(GTK_APPLICATION(m_app));
    auto *root = GTK_WIDGET(gtk_application_get_active_window(GTK_APPLICATION(m_app)));
    QVERIFY(root);
    auto dialog = [root] {
      return GTK_WIDGET(adw_application_window_get_visible_dialog(ADW_APPLICATION_WINDOW(root)));
    };
    auto prompt = [&] { return find(dialog(), ADW_TYPE_ENTRY_ROW, "Other computer’s 20-character code"); };
    const auto *start = server ? "Start Sharing" : "Connect";
    QVERIFY(clickButton(root, start));
    QVERIFY(waitUntil(prompt));

    if (server) {
      // Restart the core while the first request is pending. A new session must
      // present a new prompt without approving or rate-limiting the old one.
      gtk_editable_set_text(GTK_EDITABLE(prompt()), "old session");
      QVERIFY(clickButton(root, "Restart sharing"));
      QVERIFY(waitUntil([&] { return prompt() && text(prompt()).isEmpty(); }));
    } else {
      QVERIFY(clickButton(dialog(), "Cancel"));
      QVERIFY(waitUntil([&] { return !dialog() && find(root, GTK_TYPE_BUTTON, start); }));
      QVERIFY(clickButton(root, start));
      QVERIFY(waitUntil(prompt));
    }
    QVERIFY(!QFile::exists(path));
    auto *identity = find(dialog(), ADW_TYPE_ENTRY_ROW, server ? "Exact client name" : "Server endpoint");
    QVERIFY(identity);
    if (server)
      gtk_editable_set_text(GTK_EDITABLE(identity), name.toUtf8());
    else
      QCOMPARE(text(identity), name);
    auto *clip = find(dialog(), ADW_TYPE_SWITCH_ROW, "Allow clipboard sharing");
    QVERIFY(clip);
    adw_switch_row_set_active(ADW_SWITCH_ROW(clip), true);
    gtk_editable_set_text(GTK_EDITABLE(prompt()), deskflow::PeerTrust::verificationCode(remote).toUtf8());
    QVERIFY(clickButton(dialog(), "Pair"));
    QVERIFY(waitUntil([&] { return !dialog() && find(root, GTK_TYPE_LABEL, server ? "Listening" : "Connected"); }));
    deskflow::PeerTrust db;
    QVERIFY(db.load(path));
    const auto *grant = db.lookup(digest, name);
    QVERIFY(grant && !grant->keyboard && grant->clipboard);
    QVERIFY(clickButton(root, "Stop"));
    QVERIFY(waitUntil([&] { return find(root, GTK_TYPE_BUTTON, start); }));

    g_action_group_activate_action(G_ACTION_GROUP(m_app), "identity", nullptr);
    auto *peer = find(dialog(), ADW_TYPE_ACTION_ROW, name.toUtf8());
    QVERIFY(peer);
    adw_action_row_activate(ADW_ACTION_ROW(peer));
    auto *keys = find(dialog(), ADW_TYPE_SWITCH_ROW, "Allow keyboard");
    clip = find(dialog(), ADW_TYPE_SWITCH_ROW, "Allow clipboard");
    QVERIFY(keys && clip && !active(keys) && active(clip));
    adw_switch_row_set_active(ADW_SWITCH_ROW(keys), true);
    adw_switch_row_set_active(ADW_SWITCH_ROW(clip), false);
    QVERIFY(clickButton(dialog(), "Save"));
    QVERIFY(waitUntil([&] { return find(dialog(), ADW_TYPE_ACTION_ROW, name.toUtf8()); }));
    QVERIFY(db.load(path));
    grant = db.lookup(digest, name);
    QVERIFY(grant && grant->keyboard && !grant->clipboard);
    QVERIFY(clickButton(peer, "Forget pairing"));
    QVERIFY(clickButton(dialog(), "Forget"));
    QVERIFY(waitUntil([&] { return db.load(path) && db.peers().isEmpty(); }));
    adw_dialog_force_close(ADW_DIALOG(dialog()));
    QVERIFY(waitUntil([&] { return !dialog(); }));
    window.quit();
    QVERIFY(waitUntil([&] { return !gtk_application_get_windows(GTK_APPLICATION(m_app)); }));
  }

  void lifecycle()
  {
    if (!m_app)
      QSKIP("No GTK display");
    Settings::setValue(Settings::Core::CoreMode, Settings::Server);
    Window window(GTK_APPLICATION(m_app));
    auto *root = GTK_WIDGET(gtk_application_get_active_window(GTK_APPLICATION(m_app)));
    QVERIFY(root);
    auto visible = [root] { return adw_application_window_get_visible_dialog(ADW_APPLICATION_WINDOW(root)); };
    for (auto *action : {"preferences", "identity", "log", "about", "help"}) {
      g_action_group_activate_action(G_ACTION_GROUP(m_app), action, nullptr);
      QVERIFY(visible());
      adw_dialog_force_close(visible());
      QVERIFY(waitUntil([&] { return !visible(); }));
    }
    auto click = [&](const char *title) { return clickButton(GTK_WIDGET(visible()), title); };
#ifdef Q_OS_LINUX
    Settings::setValue(Settings::Server::EnableClipboard, false);
    Settings::setValue(Settings::Core::ClipboardShortcut, QVariant());
    for (const bool save : {false, true}) {
      g_action_group_activate_action(G_ACTION_GROUP(m_app), "preferences", nullptr);
      auto *dialog = GTK_WIDGET(visible());
      auto *toggle = find(dialog, ADW_TYPE_SWITCH_ROW, "Send and receive individual items");
      auto *shortcut = find(dialog, ADW_TYPE_COMBO_ROW, "Send current clipboard");
      QVERIFY(toggle && shortcut);
      QVERIFY(!active(toggle) && !gtk_widget_get_sensitive(shortcut));
      QCOMPARE(adw_combo_row_get_selected(ADW_COMBO_ROW(shortcut)), 2u);
      adw_switch_row_set_active(ADW_SWITCH_ROW(toggle), true);
      QVERIFY(gtk_widget_get_sensitive(shortcut));
      adw_combo_row_set_selected(ADW_COMBO_ROW(shortcut), 10);
      QVERIFY(click(save ? "Save" : "Cancel"));
      QVERIFY(waitUntil([&] { return !visible(); }));
      QCOMPARE(Settings::value(Settings::Server::EnableClipboard).toBool(), save);
      QCOMPARE(Settings::value(Settings::Core::ClipboardShortcut).toString(), save ? "Ctrl+Alt+K" : "Ctrl+Alt+C");
    }
    Settings::setValue(Settings::Server::EnableClipboard, false);
#endif
    auto *layout = find(root, ADW_TYPE_ACTION_ROW, "Screen layout");
    QVERIFY(layout);
    for (bool save : {false, true}) {
      adw_action_row_activate(ADW_ACTION_ROW(layout));
      auto *editor = visible();
      QVERIFY(editor && click("Add client"));
      QVERIFY(visible() && visible() != editor);
      auto *name = find(GTK_WIDGET(visible()), ADW_TYPE_ENTRY_ROW, "Computer name");
      auto *position = find(GTK_WIDGET(visible()), ADW_TYPE_COMBO_ROW, "Position");
      QVERIFY(name && position);
      gtk_editable_set_text(GTK_EDITABLE(name), "laptop");
      adw_combo_row_set_selected(ADW_COMBO_ROW(position), 2);
      QVERIFY(click("Add"));
      QVERIFY(waitUntil([&] { return visible() == editor; }));
      QVERIFY(click(save ? "Save" : "Cancel"));
      QVERIFY(waitUntil([&] { return !visible(); }));
      QCOMPARE(ServerConfig().computerExists("laptop"), save);
    }

    auto *shortcuts = find(root, ADW_TYPE_ACTION_ROW, "Keyboard shortcuts");
    QVERIFY(shortcuts);
    adw_action_row_activate(ADW_ACTION_ROW(shortcuts));
    auto *editor = visible();
    QVERIFY(editor && click("Add Shortcut"));
    auto *record = find(GTK_WIDGET(visible()), GTK_TYPE_TOGGLE_BUTTON, "Record");
    QVERIFY(record);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(record), true);
    g_autoptr(GListModel) controllers = gtk_widget_observe_controllers(record);
    for (guint i = 0; i < g_list_model_get_n_items(controllers); ++i) {
      g_autoptr(GObject) controller = G_OBJECT(g_list_model_get_item(controllers, i));
      if (GTK_IS_EVENT_CONTROLLER_KEY(controller)) {
        gboolean handled = false;
        g_signal_emit_by_name(controller, "key-pressed", GDK_KEY_F6, 0, GDK_CONTROL_MASK, &handled);
        if (handled)
          break;
      }
    }
    QVERIFY(click("Done"));
    QVERIFY(waitUntil([&] { return visible() == editor; }));
    QVERIFY(click("Save"));
    QVERIFY(waitUntil([&] { return !visible(); }));
    const ServerConfig saved;
    QCOMPARE(saved.hotkeys().size(), 1);
    QCOMPARE(saved.hotkeys().first().keySequence().toString(), "Control+F6");

    auto *run = find(root, GTK_TYPE_BUTTON, "Start Sharing");
    QVERIFY(run);
    g_signal_emit_by_name(run, "clicked");
    QVERIFY(waitUntil([&] { return find(root, GTK_TYPE_LABEL, "Listening"); }));
    auto *restart = find(root, GTK_TYPE_BUTTON, "Restart sharing");
    QVERIFY(restart);
    g_signal_emit_by_name(restart, "clicked");
    QVERIFY(waitUntil([&] { return find(root, GTK_TYPE_LABEL, "Listening"); }));
    g_signal_emit_by_name(run, "clicked");
    QVERIFY(waitUntil([&] { return find(root, GTK_TYPE_BUTTON, "Start Sharing"); }));
    auto *client = find(root, GTK_TYPE_TOGGLE_BUTTON, "Client");
    auto *host = find(root, ADW_TYPE_ENTRY_ROW, "Server address");
    QVERIFY(client && host);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(client), true);
    gtk_editable_set_text(GTK_EDITABLE(host), "10.0.0.10");
    g_signal_emit_by_name(run, "clicked");
    QVERIFY(waitUntil([&] { return find(root, GTK_TYPE_LABEL, "Connected"); }));
    QCOMPARE(Settings::value(Settings::Client::RemoteHost).toString(), "10.0.0.10");
    window.quit();
    QVERIFY(waitUntil([&] { return !gtk_application_get_windows(GTK_APPLICATION(m_app)); }));
  }
};

QTEST_GUILESS_MAIN(GtkTests)
#include "GtkTests.moc"
