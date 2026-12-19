// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "CoreVerifier.h"
#include "PolicyFile.h"
#include "common/IdentityProtocol.h"
#include "common/LinuxNetworkPrivate.h"
#include <fcntl.h>
#include <poll.h>
#include <sys/pidfd.h>

#include <functional>
#include <memory>
#include <polkit/polkit.h>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using namespace deskflow::lan;
using namespace deskflow::lan::setup;

constexpr auto xml = R"xml(
<node>
  <interface name="org.deskflow.NetworkSetup1">
    <method name="Install">
      <arg type="s" name="policy" direction="in"/>
      <arg type="s" name="previousRevision" direction="in"/>
    </method>
    <method name="ChangePairing">
      <arg type="b" name="clients" direction="in"/>
      <arg type="s" name="fingerprint" direction="in"/>
      <arg type="s" name="identity" direction="in"/>
      <arg type="b" name="keyboard" direction="in"/>
      <arg type="b" name="clipboard" direction="in"/>
      <arg type="s" name="previousRevision" direction="in"/>
    </method>
    <method name="GetIdentity"><arg type="ay" direction="out"/></method>
    <method name="RotateIdentity"><arg type="ay" direction="in"/></method>
    <method name="OpenIdentity">
      <arg type="b" direction="in"/><arg type="ay" direction="in"/><arg type="h" direction="out"/>
    </method>
  </interface>
</node>)xml";

std::optional<guint32> credential(GDBusConnection *bus, const char *sender, const char *query)
{
  if (!sender || !g_dbus_is_unique_name(sender))
    return {};
  g_autoptr(GVariant) response = g_dbus_connection_call_sync(
      bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", query, g_variant_new("(s)", sender),
      G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE, 5000, nullptr, nullptr
  );
  if (!response)
    return {};
  guint32 value;
  g_variant_get(response, "(u)", &value);
  return value;
}

std::optional<uid_t> senderUid(GDBusConnection *bus, const char *sender)
{
  return credential(bus, sender, "GetConnectionUnixUser");
}

// Never block the service on a password prompt. Reductions and revocations
// must still run, including while a grant for the same user is pending.
std::set<uid_t> pending;

void reply(GDBusMethodInvocation *request, Result result)
{
  if (result == Result::Saved) {
    g_dbus_method_invocation_return_value(request, nullptr);
    return;
  }
  const char *error = "org.deskflow.NetworkSetup1.WriteFailed";
  if (result == Result::Denied)
    error = "org.deskflow.NetworkSetup1.Denied";
  else if (result == Result::Invalid)
    error = "org.deskflow.NetworkSetup1.Invalid";
  else if (result == Result::Changed)
    error = "org.deskflow.NetworkSetup1.Changed";
  else if (result == Result::Unavailable)
    error = "org.deskflow.NetworkSetup1.Unavailable";
  g_dbus_method_invocation_return_dbus_error(request, error, "Deskflow could not complete this request.");
}

struct Approval
{
  GDBusMethodInvocation *request;
  uid_t uid;
  std::function<void()> commit;
};

void authorized(GObject *source, GAsyncResult *result, gpointer data)
{
  std::unique_ptr<Approval> approval(static_cast<Approval *>(data));
  pending.erase(approval->uid);
  auto *request = approval->request;
  g_autoptr(PolkitAuthorizationResult) decision =
      polkit_authority_check_authorization_finish(POLKIT_AUTHORITY(source), result, nullptr);
  const auto sender = g_dbus_method_invocation_get_sender(request);
  if (!decision || !polkit_authorization_result_get_is_authorized(decision) ||
      senderUid(g_dbus_method_invocation_get_connection(request), sender) != approval->uid)
    return reply(request, Result::Denied);
  approval->commit();
}

void authorize(
    GDBusMethodInvocation *request, uid_t uid, const char *id, const QString &prompt, std::function<void()> commit
)
{
  if (pending.size() >= 32 || pending.contains(uid))
    return reply(request, Result::Unavailable);
  g_autoptr(PolkitAuthority) authority = polkit_authority_get_sync(nullptr, nullptr);
  if (!authority)
    return reply(request, Result::Unavailable);
  const auto sender = g_dbus_method_invocation_get_sender(request);
  g_autoptr(PolkitSubject) subject = polkit_system_bus_name_new(sender);
  g_autoptr(PolkitDetails) details = polkit_details_new();
  polkit_details_insert(details, "polkit.message", prompt.toUtf8().constData());
  pending.insert(uid);
  polkit_authority_check_authorization(
      authority, subject, id, details, POLKIT_CHECK_AUTHORIZATION_FLAGS_ALLOW_USER_INTERACTION, nullptr, authorized,
      new Approval{request, uid, std::move(commit)}
  );
}

// The signer trusts only the system broker. Account and process IDs always
// come from the bus, never from a message supplied by a desktop application.
void forward(GDBusMethodInvocation *request, const char *operation, GVariant *args, const GVariantType *type)
{
  namespace id = deskflow::identity;
  g_autoptr(GUnixFDList) fds = nullptr;
  g_autoptr(GVariant) result = g_dbus_connection_call_with_unix_fd_list_sync(
      g_dbus_method_invocation_get_connection(request), id::service, id::path, id::service, operation, args, type,
      G_DBUS_CALL_FLAGS_NONE, 5000, nullptr, &fds, nullptr, nullptr
  );
  if (!result)
    return reply(request, Result::Unavailable);
  const int count = fds ? g_unix_fd_list_get_length(fds) : 0;
  if (g_str_equal(operation, "Session")) {
    gint32 handle;
    g_variant_get(result, "(h)", &handle);
    if (count != 1 || handle != 0)
      return reply(request, Result::Unavailable);
  } else if (count)
    return reply(request, Result::Unavailable);
  g_dbus_method_invocation_return_value_with_unix_fd_list(request, result, fds);
}

std::optional<Policy> network(uid_t uid)
{
  const int dir = open("/etc/deskflow", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (dir < 0)
    return {};
  auto policy = Policy::readAt(dir, uid);
  close(dir);
  return policy;
}

GVariant *bytes(const QByteArray &data)
{
  return g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, data.constData(), data.size(), 1);
}

void authorizeIdentity(CoreVerifier *verifier, GDBusMethodInvocation *request, uid_t uid, GVariant *args, bool rotate)
{
  namespace id = deskflow::identity;
  g_autoptr(GVariant) value = g_variant_get_child_value(args, rotate ? 0 : 1);
  gsize n;
  const auto *data = static_cast<const char *>(g_variant_get_fixed_array(value, &n, 1));
  if (n != 32 && !(rotate && !n))
    return reply(request, Result::Invalid);
  const QByteArray digest(data, n);
  if (rotate) {
    const auto prompt =
        QStringLiteral(
            "Replace the Deskflow identity for user %1?\n"
            "All active sharing sessions will end. Other computers must forget the old identity and pair again."
        )
            .arg(uid);
    return authorize(request, uid, id::authorizeRotation, prompt, [=] {
      forward(request, "Replace", g_variant_new("(u@ay)", uid, bytes(digest)), G_VARIANT_TYPE_UNIT);
    });
  }
  auto *bus = g_dbus_method_invocation_get_connection(request);
  const auto *sender = g_dbus_method_invocation_get_sender(request);
  const auto pid = credential(bus, sender, "GetConnectionUnixProcessID");
  if (!pid || !*pid)
    return reply(request, Result::Denied);
  const auto process = std::shared_ptr<int>(new int(pidfd_open(*pid, 0)), [](int *p) {
    if (*p >= 0)
      close(*p);
    delete p;
  });
  gboolean server;
  g_variant_get_child(args, 0, "b", &server);
  const auto policy = network(uid);
  if (*process < 0 || !verifier->installed(*pid) || !policy || (server ? policy->incoming : policy->outgoing).isEmpty())
    return reply(request, Result::Denied);
  const auto prompt =
      QStringLiteral(
          "Allow Deskflow to sign TLS handshakes as a %1 for user %2?\n"
          "Only approve a session you started. Approval lasts until this core exits.\n"
          "%3 on %4, TCP port %5\n%6 %7"
      )
          .arg(server ? "server" : "client")
          .arg(uid)
          .arg(policy->address, QString::fromLatin1(policy->device))
          .arg(policy->port)
          .arg(server ? "Accept from" : "Connect to", (server ? policy->incoming : policy->outgoing).join(", "));
  authorize(request, uid, id::authorizeUse, prompt, [=] {
    pollfd alive{*process, POLLIN, 0};
    if (credential(bus, sender, "GetConnectionUnixProcessID") != pid || !verifier->installed(*pid) ||
        network(uid) != policy || poll(&alive, 1, 0) != 0)
      return reply(request, Result::Denied);
    forward(request, "Session", g_variant_new("(uub@ay)", uid, *pid, server, bytes(digest)), G_VARIANT_TYPE("(h)"));
  });
}

void handle(
    GDBusConnection *bus, const char *sender, const char *, const char *, const char *name, GVariant *args,
    GDBusMethodInvocation *request, gpointer verifier
)
{
  if (g_variant_get_size(args) > 8192 + 128)
    return reply(request, Result::Invalid);
  const auto account = senderUid(bus, sender);
  if (!account || *account == static_cast<uid_t>(-1))
    return reply(request, Result::Denied);
  const uid_t uid = *account;
  if (g_str_equal(name, deskflow::identity::get))
    return forward(request, "Certificate", g_variant_new("(u)", uid), G_VARIANT_TYPE("(ay)"));
  if (g_str_equal(name, deskflow::identity::rotate) || g_str_equal(name, deskflow::identity::open))
    return authorizeIdentity(
        static_cast<CoreVerifier *>(verifier), request, uid, args, g_str_equal(name, deskflow::identity::rotate)
    );
  if (g_str_equal(name, pairingMethod)) {
    const char *digest, *identity, *revision;
    gboolean clients, keyboard, clipboard;
    g_variant_get(args, "(b&s&sbb&s)", &clients, &digest, &identity, &keyboard, &clipboard, &revision);
    const PairingChange change{
        bool(clients), QString::fromUtf8(digest), {identity, bool(keyboard), bool(clipboard)}, revision
    };
    deskflow::PeerTrust updated;
    QString prompt;
    const auto result = change.prepare(uid, updated, prompt);
    if (result == Result::Saved)
      return reply(request, change.commit(uid, updated));
    if (result != Result::NeedsApproval)
      return reply(request, result);
    return authorize(request, uid, pairingAction, prompt, [=] { reply(request, change.commit(uid, updated)); });
  }
  if (!g_str_equal(name, method))
    return reply(request, Result::Invalid);
  const char *data, *revision;
  g_variant_get(args, "(&s&s)", &data, &revision);
  const QByteArray expected(revision);
  const auto policy = validate(data);
  if (!policy || (!expected.isEmpty() && expected.size() != 64))
    return reply(request, Result::Invalid);
  const auto prompt = QStringLiteral("Authorize Deskflow network access for user %1?\n%2 on %3, TCP port %4\n%5 %6\n%7")
                          .arg(uid)
                          .arg(policy->address, QString::fromLatin1(policy->device))
                          .arg(policy->port)
                          .arg(
                              policy->incoming.isEmpty() ? "Connect to" : "Accept from",
                              (policy->incoming + policy->outgoing).join(", "),
                              expected.isEmpty() ? "Create a new policy." : "Replace all previous network permissions."
                          );
  authorize(request, uid, action, prompt, [=] { reply(request, install(uid, *policy, expected)); });
}
} // namespace

int main()
{
  // System-bus activation only. Do not install this executable setuid.
  if (getuid() != 0 || geteuid() != 0)
    return 1;
  CoreVerifier verifier;
  if (!deskflow::lan::detail::confine())
    return 1;
  umask(0022);
  g_autoptr(GDBusConnection) bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, nullptr, nullptr);
  g_autoptr(GDBusNodeInfo) node = g_dbus_node_info_new_for_xml(xml, nullptr);
  GDBusInterfaceVTable handlers{};
  handlers.method_call = handle;
  if (!bus || !node ||
      !g_dbus_connection_register_object(bus, path, node->interfaces[0], &handlers, &verifier, nullptr, nullptr))
    return 1;
  g_autoptr(GMainLoop) loop = g_main_loop_new(nullptr, false);
  const auto owner = g_bus_own_name_on_connection(
      bus, service, G_BUS_NAME_OWNER_FLAGS_DO_NOT_QUEUE, nullptr,
      [](GDBusConnection *, const char *, gpointer l) { g_main_loop_quit(static_cast<GMainLoop *>(l)); }, loop, nullptr
  );
  // Keep outstanding D-Bus invocations alive until Polkit returns.
  g_timeout_add_seconds(
      30,
      [](gpointer l) -> gboolean {
        if (!pending.empty())
          return G_SOURCE_CONTINUE;
        g_main_loop_quit(static_cast<GMainLoop *>(l));
        return G_SOURCE_REMOVE;
      },
      loop
  );
  g_main_loop_run(loop);
  g_dbus_connection_flush_sync(bus, nullptr, nullptr);
  g_bus_unown_name(owner);
  return 0;
}
