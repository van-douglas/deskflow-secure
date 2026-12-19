// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "LinuxIdentity.h"
#include "IdentityProvider.h"
#include "SecureUtils.h"
#include "common/IdentityProtocol.h"
#include "common/NetworkSetupProtocol.h"
#include <QDBusConnection>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusReply>
#include <QDBusUnixFileDescriptor>
#include <QScopeGuard>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/socket.h>

namespace deskflow::identity {
namespace {
using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;

struct Session
{
  Certificate cert{nullptr, X509_free};
  QDBusUnixFileDescriptor channel;
};
Session session;

QDBusMessage request(const char *method)
{
  auto message = QDBusMessage::createMethodCall(lan::setup::service, lan::setup::path, lan::setup::service, method);
  message.setInteractiveAuthorizationAllowed(true);
  return message;
}

Certificate fetch(const QDBusConnection &bus)
{
  QDBusReply<QByteArray> result = bus.call(request(get), QDBus::Block, 5000);
  Certificate cert(nullptr, X509_free);
  if (!result.isValid())
    return cert;
  const auto der = result.value();
  if (der.isEmpty() || der.size() > 4096)
    return cert;
  auto *begin = reinterpret_cast<const unsigned char *>(der.constData());
  auto *cursor = begin;
  cert.reset(d2i_X509(nullptr, &cursor, der.size()));
  if (!validIdentity(cert.get()) || cursor != begin + der.size())
    cert.reset();
  return cert;
}
} // namespace

QByteArray fingerprint()
{
  const auto cert = fetch(QDBusConnection::systemBus());
  return cert ? sslCertFingerprint(cert.get(), QCryptographicHash::Sha256).data : QByteArray{};
}

void replace(QObject *context, const QByteArray &previous, std::function<void(bool)> done)
{
  auto call = request(rotate);
  call << previous;
  auto *watcher = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(call, 120000), context);
  QObject::connect(
      watcher, &QDBusPendingCallWatcher::finished, context, [previous, done = std::move(done)](auto *call) {
        const QDBusPendingReply<> reply = *call;
        call->deleteLater();
        const auto current = reply.isValid() ? fingerprint() : QByteArray();
        done(!current.isEmpty() && current != previous);
      }
  );
}

QString start(bool server)
{
  const auto name = QStringLiteral("deskflow-core-approval");
  const auto disconnect = qScopeGuard([&] { QDBusConnection::disconnectFromBus(name); });
  const auto bus = QDBusConnection::connectToBus(QDBusConnection::SystemBus, name);
  auto cert = fetch(bus);
  if (!cert)
    return "Deskflow identity unavailable. Install the matching system package and check the identity service.";
  auto call = request(open);
  call << server << sslCertFingerprint(cert.get(), QCryptographicHash::Sha256).data;
  const QDBusReply<QDBusUnixFileDescriptor> result = bus.call(call, QDBus::Block, 120000);
  if (!result.isValid() || !result.value().isValid())
    return "Identity approval failed. Run the installed Deskflow core and check Polkit and the network policy.";
  const auto fd = result.value().fileDescriptor();
  const timeval timeout{2, 0};
  int type;
  socklen_t size = sizeof(type);
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) || type != SOCK_SEQPACKET ||
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)))
    return "Invalid identity service connection.";
  session = {std::move(cert), result.value()};
  return {};
}

bool available()
{
  pollfd channel{session.channel.fileDescriptor(), 0, 0};
  return channel.fd >= 0 && poll(&channel, 1, 0) == 0;
}

} // namespace deskflow::identity

bool deskflow::loadLocalCertificate(SSL_CTX *context, const QString &)
{
  using namespace identity;
  return available() && attach(context, session.cert.get(), session.channel.fileDescriptor());
}
