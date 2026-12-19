// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "PolicyFile.h"
#include "common/LinuxNetworkPrivate.h"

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
  </interface>
</node>)xml";

std::optional<uid_t> senderUid(GDBusConnection *bus, const char *sender)
{
  if (!sender || !g_dbus_is_unique_name(sender))
    return {};
  g_autoptr(GVariant) response = g_dbus_connection_call_sync(
      bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionUnixUser",
      g_variant_new("(s)", sender), G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE, 5000, nullptr, nullptr
  );
  if (!response)
    return {};
  guint32 uid;
  g_variant_get(response, "(u)", &uid);
  return uid;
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
  g_dbus_method_invocation_return_dbus_error(request, error, "Network policy was not installed.");
}

struct Approval
{
  GDBusMethodInvocation *request;
  uid_t uid;
  std::function<Result()> commit;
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
  reply(request, approval->commit());
}

void authorize(
    GDBusMethodInvocation *request, uid_t uid, const char *id, const QString &prompt, std::function<Result()> commit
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

void handle(
    GDBusConnection *bus, const char *sender, const char *, const char *, const char *name, GVariant *args,
    GDBusMethodInvocation *request, gpointer
)
{
  if (g_variant_get_size(args) > 8192 + 128)
    return reply(request, Result::Invalid);
  const auto account = senderUid(bus, sender);
  if (!account || *account == static_cast<uid_t>(-1))
    return reply(request, Result::Denied);
  const uid_t uid = *account;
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
    return authorize(request, uid, pairingAction, prompt, [=] { return change.commit(uid, updated); });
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
  authorize(request, uid, action, prompt, [=] { return install(uid, *policy, expected); });
}
} // namespace

int main()
{
  // System-bus activation only. Do not install this executable setuid.
  if (getuid() != 0 || geteuid() != 0 || !deskflow::lan::detail::confine())
    return 1;
  umask(0022);
  g_autoptr(GDBusConnection) bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, nullptr, nullptr);
  g_autoptr(GDBusNodeInfo) node = g_dbus_node_info_new_for_xml(xml, nullptr);
  GDBusInterfaceVTable handlers{};
  handlers.method_call = handle;
  if (!bus || !node ||
      !g_dbus_connection_register_object(bus, path, node->interfaces[0], &handlers, nullptr, nullptr, nullptr))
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
