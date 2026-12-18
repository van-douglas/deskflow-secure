// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "NetworkSetup.h"

#include <QSaveFile>
#include <memory>

namespace deskflow::gtk {

static QString firewallGuidance(const lan::Policy &policy, bool server)
{
  const auto &peers = server ? policy.incoming : policy.outgoing;
  if (peers.isEmpty())
    return {};
  if (server)
    return QString("Check inbound TCP from %1 to %2 on port %3.")
        .arg(peers.join(", "), policy.address)
        .arg(policy.port);
  return QString("Check outbound TCP from %1 to %2 on port %3.").arg(policy.address, peers.join(", ")).arg(policy.port);
}

// Export only a restrictive layer. A return still leaves the packet subject
// to the administrator's other base chains, including any default deny policy.
QByteArray firewallRules(const lan::Policy &p)
{
  // A manually installed policy can contain a wider range of interface names.
  // Never interpolate arbitrary text into a file an administrator may load.
  if (!lan::setup::supported(p.device) || lan::Policy::parse(p.serialize()) != p)
    return {};
  const auto port = QByteArray::number(p.port);
  const auto table = "inet deskflow_" + port;
  const QByteArray family = p.family() == AF_INET ? "ip " : "ip6 ";
  const auto local = p.address.toLatin1();
  QByteArray rules = "# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers\n"
                     "# SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception\n"
                     "# Deskflow reserves this TCP port across the host. Review before loading.\n"
                     "destroy table " +
                     table + "\ntable " + table + " {\n";
  for (bool input : {true, false}) {
    const QByteArray hook = input ? "input" : "output";
    rules += "    chain " + hook + " {\n        type filter hook " + hook + " priority -10; policy accept;\n";
    auto addPeers = [&](const QStringList &peers, bool original) {
      if (peers.isEmpty())
        return;
      const auto remote = "{ " + peers.join(", ").toLatin1() + " }";
      rules += QByteArray(input ? "        iifname " : "        oifname ") + "\"" + p.device + "\" ";
      rules += family + "saddr " + (input ? remote : local) + " " + family + "daddr " + (input ? local : remote);
      if (original)
        rules += " tcp dport " + port + " tcp sport != " + port +
                 " ct direction original ct state { new, established } return\n";
      else
        rules += " tcp sport " + port + " tcp dport != " + port + " ct direction reply ct state established return\n";
    };
    // An inbound connection has its original packets in input and its replies in output.
    addPeers(p.incoming, input);
    addPeers(p.outgoing, !input);
    rules += "        tcp dport " + port + " drop\n        tcp sport " + port + " drop\n    }\n";
  }
  return rules + "}\n";
}

static void exportFirewall(GtkWidget *button, const lan::Policy &policy)
{
  auto *window = GTK_WINDOW(gtk_widget_get_root(button));
  g_autoptr(GtkFileDialog) dialog = gtk_file_dialog_new();
  gtk_file_dialog_set_title(dialog, "Export nftables rules for administrator review");
  gtk_file_dialog_set_initial_name(dialog, QString("deskflow-%1.nft").arg(policy.port).toUtf8());
  struct Request
  {
    GtkWidget *button;
    lan::Policy policy;
    ~Request()
    {
      g_object_unref(button);
    }
  };
  auto finish = +[](GObject *source, GAsyncResult *result, gpointer data) {
    std::unique_ptr<Request> request(static_cast<Request *>(data));
    g_autoptr(GError) error = nullptr;
    g_autoptr(GFile) file = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(source), result, &error);
    auto *parent = GTK_WIDGET(gtk_widget_get_root(request->button));
    if (!parent || g_error_matches(error, GTK_DIALOG_ERROR, GTK_DIALOG_ERROR_DISMISSED))
      return;
    g_autofree char *path = file ? g_file_get_path(file) : nullptr;
    if (!path || lan::Policy::load() != request->policy) {
      alert(parent, "Cannot export firewall rules", "Check the current policy and choose a local file.");
      return;
    }
    const auto rules = firewallRules(request->policy);
    QSaveFile output(QString::fromUtf8(path));
    if (rules.isEmpty() || !output.open(QIODevice::WriteOnly) ||
        !output.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner) ||
        output.write(rules) != rules.size() || !output.commit()) {
      alert(parent, "Cannot save firewall rules", "Check the file location and permissions.");
      return;
    }
    alert(
        parent, "Firewall rules exported",
        "Your firewall is unchanged. Ask an administrator to review and load the file. It restricts this TCP port "
        "for all applications on this computer."
    );
  };
  gtk_file_dialog_save(dialog, window, nullptr, finish, new Request{GTK_WIDGET(g_object_ref(button)), policy});
}

void addFirewallRow(GtkWidget *section, const lan::Policy &policy, bool server)
{
  auto *firewall = row(section, "security-high-symbolic", "Firewall not checked", firewallGuidance(policy, server));
  adw_action_row_set_subtitle_selectable(ADW_ACTION_ROW(firewall), true);
  if (!firewallRules(policy).isEmpty()) {
    auto *save = iconButton("document-save-symbolic", "Export firewall rules");
    adw_action_row_add_suffix(ADW_ACTION_ROW(firewall), save);
    on(save, "clicked", [save, policy] { exportFirewall(save, policy); });
  }
}

} // namespace deskflow::gtk
