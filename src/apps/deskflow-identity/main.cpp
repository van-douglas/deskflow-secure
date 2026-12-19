// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "common/IdentityProtocol.h"
#include "common/LinuxNetworkPrivate.h"
#include "net/SecureUtils.h"

#include <QFile>
#include <QScopeGuard>
#include <algorithm>
#include <cstring>
#include <gio/gio.h>
#include <glib-unix.h>
#include <memory>
#include <openssl/ssl.h>
#include <poll.h>
#include <pwd.h>
#include <set>
#include <sys/file.h>
#include <sys/pidfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using namespace deskflow;

constexpr auto xml = R"xml(
<node>
  <interface name="org.deskflow.Identity1">
    <method name="Certificate"><arg type="u" direction="in"/><arg type="ay" direction="out"/></method>
    <method name="Replace"><arg type="u" direction="in"/><arg type="ay" direction="in"/></method>
    <method name="Session">
      <arg type="u" direction="in"/><arg type="u" direction="in"/><arg type="b" direction="in"/>
      <arg type="ay" direction="in"/><arg type="h" direction="out"/>
    </method>
  </interface>
</node>)xml";

using Credential = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
constexpr auto directory = "/var/lib/deskflow-identity";

Credential load(uid_t uid, bool replace)
{
  Credential ctx(nullptr, SSL_CTX_free);
  const auto path = QStringLiteral("%1/%2.pem").arg(directory).arg(uid);
  struct stat info{};
  if (lstat(QFile::encodeName(path).constData(), &info) == 0) {
    if (!S_ISREG(info.st_mode) || info.st_uid != geteuid() || info.st_nlink != 1 || (info.st_mode & 0077))
      return ctx;
  } else if (errno != ENOENT) {
    return ctx;
  } else {
    replace = true;
  }
  if (replace) {
    try {
      generatePemSelfSignedCert(path, KeyStorage::OwnerOnlyFile);
    } catch (const std::exception &) {
      return ctx;
    }
  }
  QFile file(path);
  ctx.reset(SSL_CTX_new(TLS_method()));
  if (!ctx || !file.open(QIODevice::ReadOnly) || !loadPemCertificate(ctx.get(), file))
    ctx.reset();
  return ctx;
}

QByteArray certificate(SSL_CTX *ctx)
{
  unsigned char *data = nullptr;
  const int size = i2d_X509(SSL_CTX_get0_certificate(ctx), &data);
  const auto free = qScopeGuard([&] { OPENSSL_free(data); });
  return size > 0 ? QByteArray(reinterpret_cast<char *>(data), size) : QByteArray();
}

struct Session
{
  uid_t uid;
  pid_t pid;
  bool server;
  int fd;
  int process;
  Credential credential;
  ~Session()
  {
    close(fd);
    close(process);
  }
};
std::set<Session *> sessions;

// RFC 8446 section 4.4.3. The role is fixed at authorization. Only the two
// transcript hash lengths used by the configured TLS 1.3 suites are allowed.
bool certificateVerify(const unsigned char *message, size_t length, bool server)
{
  const char *context = server ? "TLS 1.3, server CertificateVerify" : "TLS 1.3, client CertificateVerify";
  const size_t prefix = 64 + strlen(context) + 1;
  return (length == prefix + 32 || length == prefix + 48) &&
         std::all_of(message, message + 64, [](unsigned char c) { return c == 0x20; }) &&
         memcmp(message + 64, context, prefix - 64) == 0;
}

gboolean sign(int fd, GIOCondition condition, gpointer data)
{
  auto &session = *static_cast<Session *>(data);
  pollfd process{session.process, POLLIN, 0};
  if (condition != G_IO_IN || poll(&process, 1, 0) != 0)
    return G_SOURCE_REMOVE;
  unsigned char message[160];
  iovec buf{message, sizeof(message)};
  alignas(cmsghdr) char control[CMSG_SPACE(sizeof(ucred))]{};
  msghdr request{};
  request.msg_iov = &buf;
  request.msg_iovlen = 1;
  request.msg_control = control;
  request.msg_controllen = sizeof(control);
  const auto length = recvmsg(fd, &request, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
  if (length < 0)
    return G_SOURCE_REMOVE;
  // recvmsg installs descriptors even on malformed requests. Close any
  // supplied descriptors before rejecting the entire packet.
  for (auto *item = CMSG_FIRSTHDR(&request); item; item = CMSG_NXTHDR(&request, item)) {
    if (item->cmsg_level == SOL_SOCKET && item->cmsg_type == SCM_RIGHTS) {
      const size_t count = (item->cmsg_len - CMSG_LEN(0)) / sizeof(int);
      for (size_t i = 0; i < count; ++i) {
        int received;
        memcpy(&received, CMSG_DATA(item) + i * sizeof(int), sizeof(int));
        close(received);
      }
    }
  }
  auto *credentials = CMSG_FIRSTHDR(&request);
  if (!length || (request.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || !credentials ||
      credentials->cmsg_level != SOL_SOCKET || credentials->cmsg_type != SCM_CREDENTIALS ||
      credentials->cmsg_len != CMSG_LEN(sizeof(ucred)) || CMSG_NXTHDR(&request, credentials))
    return G_SOURCE_REMOVE;
  ucred sender{};
  memcpy(&sender, CMSG_DATA(credentials), sizeof(sender));
  if (sender.uid != session.uid || sender.pid != session.pid || !certificateVerify(message, length, session.server) ||
      poll(&process, 1, 0) != 0 || !validIdentity(SSL_CTX_get0_certificate(session.credential.get())))
    return G_SOURCE_REMOVE;
  unsigned char signature[64];
  size_t size = sizeof(signature);
  auto *ctx = EVP_MD_CTX_new();
  const auto release = qScopeGuard([ctx] { EVP_MD_CTX_free(ctx); });
  auto *key = SSL_CTX_get0_privatekey(session.credential.get());
  if (!ctx || EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, key) != 1 ||
      EVP_DigestSign(ctx, signature, &size, message, length) != 1 || size != sizeof(signature) ||
      send(fd, signature, size, MSG_DONTWAIT | MSG_NOSIGNAL) != static_cast<ssize_t>(size))
    return G_SOURCE_REMOVE;
  return G_SOURCE_CONTINUE;
}

bool startSession(GDBusMethodInvocation *request, uid_t uid, pid_t pid, bool server, Credential credential)
{
  int pair[2];
  if (pid <= 0 || sessions.size() >= 64 || socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
    return false;
  const auto closePeer = qScopeGuard([&] { close(pair[1]); });
  std::unique_ptr<Session> session(new Session{uid, pid, server, pair[0], pidfd_open(pid, 0), std::move(credential)});
  const int enabled = 1;
  if (session->process < 0 || setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)))
    return false;
  g_autoptr(GUnixFDList) fds = g_unix_fd_list_new();
  if (g_unix_fd_list_append(fds, pair[1], nullptr) != 0)
    return false;
  auto *active = session.release();
  sessions.insert(active);
  g_unix_fd_add_full(
      G_PRIORITY_DEFAULT, pair[0], GIOCondition(G_IO_IN | G_IO_HUP | G_IO_ERR), sign, active, [](gpointer p) {
        auto *finished = static_cast<Session *>(p);
        sessions.erase(finished);
        delete finished;
      }
  );
  g_dbus_method_invocation_return_value_with_unix_fd_list(request, g_variant_new("(h)", 0), fds);
  return true;
}

bool trusted(GDBusConnection *bus, const char *sender)
{
  if (!sender || !g_dbus_is_unique_name(sender))
    return false;
  g_autoptr(GVariant) credentials = g_dbus_connection_call_sync(
      bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionUnixUser",
      g_variant_new("(s)", sender), G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE, 3000, nullptr, nullptr
  );
  guint32 uid;
  if (!credentials)
    return false;
  g_variant_get(credentials, "(u)", &uid);
  return uid == 0;
}

void handle(
    GDBusConnection *bus, const char *sender, const char *, const char *, const char *method, GVariant *args,
    GDBusMethodInvocation *request, gpointer
)
{
  const auto deny = [&] {
    g_dbus_method_invocation_return_dbus_error(request, "org.deskflow.Identity1.Denied", "Identity unavailable");
  };
  if (g_variant_get_size(args) > 128 || !trusted(bus, sender))
    return deny();
  guint32 uid;
  g_variant_get_child(args, 0, "u", &uid);
  if (uid == static_cast<uid_t>(-1))
    return deny();
  auto key = load(uid, false);
  const auto der = key ? certificate(key.get()) : QByteArray();
  if (g_str_equal(method, "Certificate")) {
    if (der.isEmpty())
      return deny();
    return g_dbus_method_invocation_return_value(
        request, g_variant_new("(@ay)", g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, der.constData(), der.size(), 1))
    );
  }
  const bool replace = g_str_equal(method, "Replace");
  g_autoptr(GVariant) digest = g_variant_get_child_value(args, replace ? 1 : 3);
  gsize n;
  const auto *bytes = static_cast<const char *>(g_variant_get_fixed_array(digest, &n, 1));
  const auto expected = der.isEmpty() ? QByteArray() : QCryptographicHash::hash(der, QCryptographicHash::Sha256);
  if (n != static_cast<size_t>(expected.size()) || (n && memcmp(bytes, expected.constData(), n)))
    return deny();
  if (replace) {
    if (!load(uid, true))
      return deny();
    for (auto *session : sessions)
      if (session->uid == uid)
        shutdown(session->fd, SHUT_RDWR);
    return g_dbus_method_invocation_return_value(request, nullptr);
  }
  guint32 pid;
  gboolean server;
  g_variant_get_child(args, 1, "u", &pid);
  g_variant_get_child(args, 2, "b", &server);
  if (der.isEmpty() || !startSession(request, uid, static_cast<pid_t>(pid), server, std::move(key)))
    deny();
}
} // namespace

int main()
{
  umask(0077);
  const auto *account = getpwnam("deskflow-id");
  if (!account || !geteuid() || geteuid() != account->pw_uid || !deskflow::lan::detail::confine())
    return 1;
  const int state = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat info{};
  if (state < 0 || fstat(state, &info) || info.st_uid != geteuid() || (info.st_mode & 0077) ||
      flock(state, LOCK_EX | LOCK_NB))
    return 1;
  g_autoptr(GDBusConnection) bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, nullptr, nullptr);
  g_autoptr(GDBusNodeInfo) node = g_dbus_node_info_new_for_xml(xml, nullptr);
  GDBusInterfaceVTable handlers{};
  handlers.method_call = handle;
  if (!bus || !node ||
      !g_dbus_connection_register_object(
          bus, identity::path, node->interfaces[0], &handlers, nullptr, nullptr, nullptr
      ))
    return 1;
  g_autoptr(GMainLoop) loop = g_main_loop_new(nullptr, false);
  const auto owner = g_bus_own_name_on_connection(
      bus, identity::service, G_BUS_NAME_OWNER_FLAGS_DO_NOT_QUEUE, nullptr,
      [](GDBusConnection *, const char *, gpointer l) { g_main_loop_quit(static_cast<GMainLoop *>(l)); }, loop, nullptr
  );
  // A process inheriting a duplicate channel must not keep the original
  // process's credential alive after exit.
  g_timeout_add_seconds(
      1,
      [](gpointer) -> gboolean {
        for (auto *session : sessions) {
          pollfd process{session->process, POLLIN, 0};
          if (poll(&process, 1, 0) != 0)
            shutdown(session->fd, SHUT_RDWR);
        }
        return G_SOURCE_CONTINUE;
      },
      nullptr
  );
  g_main_loop_run(loop);
  g_bus_unown_name(owner);
  close(state);
  return 0;
}
