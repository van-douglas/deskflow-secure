// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Pairing.h"
#include "Window.h"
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
