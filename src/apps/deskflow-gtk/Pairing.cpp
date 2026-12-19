// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Pairing.h"
#include "Window.h"

#include "gui/PairingRequest.h"
#include "gui/TlsUtility.h"
#include "net/SecureUtils.h"
#ifdef Q_OS_LINUX
#include "net/LinuxIdentity.h"
#endif

namespace deskflow::gtk {

static void fingerprint(GtkWidget *box, const char *title, const QByteArray &digest)
{
  auto *block = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
  gtk_box_append(GTK_BOX(box), block);
  label(block, title, "heading");
  auto *hash = label(block, formatSSLFingerprintColumns(digest), "monospace");
  gtk_label_set_selectable(GTK_LABEL(hash), true);
}

static void verificationCode(GtkWidget *box, const QByteArray &digest)
{
  auto *block = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
  gtk_box_append(GTK_BOX(box), block);
  label(block, "This computer’s verification code", "heading");
  auto *code = label(block, PeerTrust::verificationCode(digest), "title-2");
  gtk_widget_add_css_class(code, "monospace");
  gtk_label_set_selectable(GTK_LABEL(code), true);
}

AdwDialog *pairingDialog(
    const QByteArray &local, const QByteArray &remote, const QString &endpoint,
    std::function<void(std::optional<PeerPermissions>)> finished
)
{
  const bool server = endpoint.isEmpty();
  Form form(server ? "Pair Client" : "Pair Server", "Pair", 570, 670);
  label(form.body, "Compare both fingerprints directly on the other computer before pairing.");
  auto *hashes = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 14);
  gtk_box_set_homogeneous(GTK_BOX(hashes), true);
  gtk_box_append(GTK_BOX(form.body), hashes);
  fingerprint(hashes, "Server fingerprint", server ? local : remote);
  fingerprint(hashes, "Client fingerprint", server ? remote : local);
  verificationCode(form.body, local);
  auto *fields = group(form.body);
  auto *name = entry(fields, server ? "Exact client name" : "Server endpoint", endpoint);
  gtk_editable_set_editable(GTK_EDITABLE(name), server);
  auto *code = entry(fields, "Other computer’s 20-character code");
  auto *permissions = group(form.body, "Permissions");
#ifdef Q_OS_LINUX
  adw_preferences_group_set_description(
      ADW_PREFERENCES_GROUP(permissions),
      "Administrator approval is required. Verify the computer and code in the system prompt."
  );
#endif
  auto *keys = toggle(permissions, server ? "Send keystrokes to client" : "Accept keystrokes from server", false);
  auto *clipboard = toggle(permissions, "Allow clipboard sharing", false);
  const auto expected = PeerTrust::verificationCode(remote);
  auto valid = [=] {
    return local.size() == 32 && !expected.isEmpty() && text(code).toUpper() == expected &&
           (server ? validName(text(name)) : text(name) == endpoint);
  };
  auto update = [=] { gtk_widget_set_sensitive(form.apply, valid()); };
  on(name, "changed", update);
  on(code, "changed", update);
  update();
  auto result = std::make_shared<std::optional<PeerPermissions>>();
  on(form.apply, "clicked", [=] {
    if (valid()) {
      *result = PeerPermissions{text(name).toStdString(), active(keys), active(clipboard)};
      adw_dialog_close(form.dialog);
    }
  });
  on(form.dialog, "closed", [finished = std::move(finished), result] { finished(*result); });
  adw_dialog_set_focus(form.dialog, server ? name : code);
  return form.dialog;
}

void Window::pair(const QString &message, quint64 generation)
{
  const bool clients = m_core.mode() == Settings::Server;
  if (m_quitting || m_pairing || m_pendingGrant || m_fingerprint.size() != 32 ||
      !m_core.isCurrentIpcSession(generation) || (clients && m_declined.isValid() && m_declined.elapsed() < 30000))
    return;
  const auto digest = message.left(64).toUpper();
  const auto endpoint = QString::fromUtf8(QByteArray::fromHex(message.mid(65).toLatin1()));
  if (clients != endpoint.isEmpty())
    return;
  PeerTrust db;
  if (!loadPairings(clients, db) || db.lookup(digest, endpoint))
    return;
  present();
  m_pairing = pairingDialog(
      m_fingerprint, QByteArray::fromHex(digest.toLatin1()), endpoint,
      [this, clients, revision = db.revision(), digest, generation](auto permissions) {
        m_pairing = nullptr;
        if (m_quitting || !m_core.isCurrentIpcSession(generation) || clients != (m_core.mode() == Settings::Server))
          return;
        if (!permissions) {
          if (clients)
            m_declined.start();
          else {
            m_stopping = true;
            m_core.stop(Settings::Desktop);
          }
          return;
        }
        m_pendingGrant = true;
        gui::changePairing(this, clients, digest, *permissions, revision, [this, clients, generation](QString error) {
          m_pendingGrant = false;
          if (m_quitting)
            return;
          if (!error.isEmpty()) {
            if (clients)
              m_declined.start();
            else if (m_core.isCurrentIpcSession(generation)) {
              m_stopping = true;
              m_core.stop(Settings::Desktop);
            }
            alert(m_window, "Pairing failed", error);
          }
#ifndef Q_OS_LINUX
          else if (!clients && m_core.isCurrentIpcSession(generation)) {
            restartIfRunning();
          }
#endif
        });
      }
  );
  adw_dialog_present(m_pairing, m_window);
}

bool Window::ensureIdentity()
{
#ifndef Q_OS_LINUX
  const auto path = Settings::value(Settings::Security::Certificate).toString();
  if (!QFile::exists(path))
    gui::TlsUtility::generateCertificate();
#endif
  m_fingerprint = gui::TlsUtility::certFingerprint();
  update();
  if (!m_fingerprint.isEmpty())
    return true;
  alert(
      m_window, "Ed25519 identity required",
#ifdef Q_OS_LINUX
      "Check that the matching Deskflow system package and identity service are installed. "
      "Replace an expired identity in Identity and Pairings."
#else
      "Unlock the system credential store and check the certificate path in Preferences. Back up an expired or legacy "
      "certificate before replacing it in Identity and Pairings."
#endif
  );
  return false;
}

void Window::showPeers(GtkWidget *body, bool clients)
{
  PeerTrust db;
  auto *list = group(body, clients ? "Paired clients" : "Paired servers");
  if (!loadPairings(clients, db)) {
    row(list, "dialog-warning-symbolic", "Cannot read pairings", "Check pairing file ownership and permissions.");
    return;
  }
  if (db.peers().isEmpty())
    row(list, nullptr, "No pairings yet");
  for (auto it = db.peers().cbegin(); it != db.peers().cend(); ++it) {
    const auto &digest = it.key();
    const auto name = QString::fromStdString(it->identity);
    auto *peer =
        row(list, "computer-symbolic", name,
            QString("Mouse%1%2").arg(it->keyboard ? ", keyboard" : "", it->clipboard ? ", clipboard" : ""));
    auto *forget = iconButton("user-trash-symbolic", "Forget pairing");
    adw_action_row_add_suffix(ADW_ACTION_ROW(peer), forget);
    on(forget, "clicked", [=, this] {
      PeerTrust saved;
      if (!loadPairings(clients, saved) || !saved.lookup(digest, name)) {
        alert(m_window, "Pairing changed", "Reopen Identity and Pairings to review access.");
        return;
      }
      confirm(
          m_window, "Forget " + name + "?", "This computer will need to pair again. Active connections will restart.",
          "Forget",
          [=, this] {
            auto hold = std::shared_ptr<GtkWidget>(GTK_WIDGET(g_object_ref(peer)), g_object_unref);
            gui::changePairing(this, clients, digest, {}, saved.revision(), [=, this](QString error) {
              if (m_quitting)
                return;
              if (!error.isEmpty()) {
                alert(m_window, "Cannot forget pairing", error);
                return;
              }
              if (gtk_widget_get_root(hold.get()))
                adw_preferences_group_remove(ADW_PREFERENCES_GROUP(list), hold.get());
              if (clients)
                m_declined.start();
              restartIfRunning();
            });
          },
          true
      );
    });
    gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(peer), true);
    on(peer, "activated", [=, this] {
      PeerTrust saved;
      if (!loadPairings(clients, saved) || !saved.lookup(digest, name)) {
        alert(m_window, "Pairing changed", "Reopen Identity and Pairings to see the current permissions.");
        return;
      }
      const auto grants = *saved.lookup(digest, name);
      Form form("Pairing Permissions", "Save", 460, 440);
      fingerprint(form.body, name.toUtf8(), QByteArray::fromHex(digest.toLatin1()));
      auto *permissions = group(form.body);
      auto *keys = toggle(permissions, "Allow keyboard", grants.keyboard);
      auto *clip = toggle(permissions, "Allow clipboard", grants.clipboard);
#ifdef Q_OS_LINUX
      label(
          form.body,
          "Adding permissions requires administrator approval. Removing permissions takes effect without a prompt.",
          "dim-label"
      );
#endif
      on(form.apply, "clicked", [=, this] {
        const PeerPermissions updated{grants.identity, active(keys), active(clip)};
        adw_dialog_close(form.dialog);
        if (updated.keyboard == grants.keyboard && updated.clipboard == grants.clipboard)
          return;
        auto hold = std::shared_ptr<GtkWidget>(GTK_WIDGET(g_object_ref(peer)), g_object_unref);
        gui::changePairing(this, clients, digest, updated, saved.revision(), [=, this](QString error) {
          if (m_quitting)
            return;
          if (!error.isEmpty()) {
            alert(m_window, "Cannot save permissions", error);
            return;
          }
          if (gtk_widget_get_root(hold.get()))
            setSubtitle(
                hold.get(),
                QString("Mouse%1%2").arg(updated.keyboard ? ", keyboard" : "", updated.clipboard ? ", clipboard" : "")
            );
          restartIfRunning();
        });
      });
      adw_dialog_present(form.dialog, m_window);
    });
  }
}

void Window::identity()
{
  Form form("Identity and Pairings", nullptr, 500, 630);
  if (!m_fingerprint.isEmpty()) {
    verificationCode(form.body, m_fingerprint);
    fingerprint(form.body, "This computer’s SHA-256 fingerprint", m_fingerprint);
  }
#ifdef Q_OS_LINUX
  // Even a missing fingerprint can indicate an expired key. Never replace silently.
  constexpr bool exists = true;
  label(
      form.body,
      "The system identity service keeps the private key. Starting a sharing session requires administrator approval.",
      "dim-label"
  );
#else
  const bool exists = QFile::exists(Settings::value(Settings::Security::Certificate).toString());
#endif
  auto *generate = gtk_button_new_with_label(exists ? "Replace Certificate…" : "Create Certificate");
  gtk_widget_set_halign(generate, GTK_ALIGN_CENTER);
  gtk_widget_set_sensitive(generate, !busy() && Settings::isWritable());
  gtk_box_append(GTK_BOX(form.body), generate);
  on(generate, "clicked", [=, this] {
#ifdef Q_OS_LINUX
    auto create = [this, form, previous = m_fingerprint] {
      adw_dialog_close(form.dialog);
      deskflow::identity::replace(this, previous, [this](bool success) {
        if (m_quitting)
          return;
        refreshSettings();
        if (!success)
          alert(
              m_window, "Cannot replace identity",
              "Check the identity service and administrator approval, then review the current fingerprint."
          );
      });
    };
#else
    auto create = [this, form] {
      if (!gui::TlsUtility::generateCertificate()) {
        alert(
            m_window, "Cannot create certificate", "Unlock the system credential store and check the certificate path."
        );
        return;
      }
      refreshSettings();
      adw_dialog_close(form.dialog);
    };
#endif
    if (exists)
      confirm(
          m_window, "Replace this certificate?", "Other computers must forget this identity and pair again.", "Replace",
          create, true
      );
    else
      create();
  });
#ifdef Q_OS_LINUX
  label(
      form.body, "Pairings are managed by the system. Pair computers from older versions again to authorize access.",
      "dim-label"
  );
#endif
  showPeers(form.body, true);
  showPeers(form.body, false);
  adw_dialog_present(form.dialog, m_window);
}

} // namespace deskflow::gtk
