// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "PairingRequest.h"
#include "common/NetworkSetupProtocol.h"
#include <QDBusConnection>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>

namespace deskflow::gui {

static QString pairingError(const QDBusError &error)
{
  const auto name = error.name();
  if (name == "org.deskflow.NetworkSetup1.Denied")
    return "Administrator approval was canceled or denied.";
  if (name == "org.deskflow.NetworkSetup1.Invalid")
    return "Check the computer name and forget any previous pairing for this name or certificate.";
  if (name == "org.deskflow.NetworkSetup1.Changed")
    return "Pairings changed. Reopen Identity and Pairings and review the current permissions.";
  if (name == "org.deskflow.NetworkSetup1.WriteFailed")
    return "Ask an administrator to check ownership, permissions and ACL support in /etc/deskflow.";
  if (error.type() == QDBusError::ServiceUnknown || error.type() == QDBusError::UnknownMethod)
    return "Install the matching Deskflow system package to enable administrator-managed pairings.";
  return "Could not confirm the change. Check the setup service and Polkit, then review the saved pairings.";
}

void changePairing(
    QObject *context, bool clients, const QString &digest, const PeerPermissions &grant, const QByteArray &revision,
    std::function<void(QString)> done
)
{
  using namespace lan::setup;
  auto request = QDBusMessage::createMethodCall(service, path, service, pairingMethod);
  request.setInteractiveAuthorizationAllowed(true);
  request << clients << digest << QString::fromStdString(grant.identity) << grant.keyboard << grant.clipboard
          << QString::fromLatin1(revision);
  auto *watcher = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(request, 120000), context);
  QObject::connect(watcher, &QDBusPendingCallWatcher::finished, context, [=, done = std::move(done)](auto *call) {
    const QDBusPendingReply<> reply = *call;
    call->deleteLater();
    if (reply.isError())
      return done(pairingError(reply.error()));
    PeerTrust db;
    if (loadPairings(clients, db)) {
      const auto *saved = db.lookup(digest, {});
      if (grant.identity.empty() ? !saved
                                 : (saved && saved->identity == grant.identity && saved->keyboard == grant.keyboard &&
                                    saved->clipboard == grant.clipboard))
        return done({});
    }
    done("Could not verify the updated system pairing. Review access before sharing.");
  });
}

} // namespace deskflow::gui
