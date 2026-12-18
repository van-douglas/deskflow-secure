// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "PolicyFile.h"
#include "common/LinuxNetworkPrivate.h"

#include <polkit/polkit.h>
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

Result authorize(GDBusConnection *bus, const char *sender, GVariant *args)
{
  if (g_variant_get_size(args) > 8192 + 128)
    return Result::Invalid;
  const char *data, *revision;
  g_variant_get(args, "(&s&s)", &data, &revision);
  const QByteArray expected(revision);
  const auto policy = validate(data);
  if (!policy || (!expected.isEmpty() && expected.size() != 64))
    return Result::Invalid;
  const auto uid = senderUid(bus, sender);
  if (!uid)
    return Result::Denied;

  g_autoptr(PolkitAuthority) authority = polkit_authority_get_sync(nullptr, nullptr);
  if (!authority)
    return Result::Unavailable;
  g_autoptr(PolkitSubject) subject = polkit_system_bus_name_new(sender);
  g_autoptr(PolkitDetails) details = polkit_details_new();
  const auto prompt = QStringLiteral("Authorize Deskflow network access for user %1?\n%2 on %3, TCP port %4\n%5 %6\n%7")
                          .arg(*uid)
                          .arg(policy->address, QString::fromLatin1(policy->device))
                          .arg(policy->port)
                          .arg(
                              policy->incoming.isEmpty() ? "Connect to" : "Accept from",
                              (policy->incoming + policy->outgoing).join(", "),
                              expected.isEmpty() ? "Create a new policy." : "Replace all previous network permissions."
                          );
  polkit_details_insert(details, "polkit.message", prompt.toUtf8().constData());
  g_autoptr(PolkitAuthorizationResult) decision = polkit_authority_check_authorization_sync(
      authority, subject, action, details, POLKIT_CHECK_AUTHORIZATION_FLAGS_ALLOW_USER_INTERACTION, nullptr, nullptr
  );
  // Check the same unique connection after the user has finished authenticating.
  if (!decision || !polkit_authorization_result_get_is_authorized(decision) || senderUid(bus, sender) != uid)
    return Result::Denied;
  return install(*uid, *policy, expected);
}

void handle(
    GDBusConnection *bus, const char *sender, const char *, const char *, const char *name, GVariant *args,
    GDBusMethodInvocation *request, gpointer
)
{
  const auto result = g_str_equal(name, method) ? authorize(bus, sender, args) : Result::Invalid;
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
  // Single-threaded dispatch serializes requests. The timeout runs only between calls.
  g_timeout_add_seconds(
      30,
      [](gpointer l) -> gboolean {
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
