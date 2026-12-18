// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "NetworkSetup.h"

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <algorithm>
#include <memory>

namespace deskflow::gtk {
using lan::setup::Result;

void requestInstall(const lan::Policy &policy, const QByteArray &revision, InstallReply reply)
{
  using namespace lan::setup;
  auto message = QDBusMessage::createMethodCall(service, path, service, method);
  message.setInteractiveAuthorizationAllowed(true);
  message << QString::fromLatin1(policy.serialize()) << QString::fromLatin1(revision);
  auto *watcher = new QDBusPendingCallWatcher(
      QDBusConnection::systemBus().asyncCall(message, 120000), QCoreApplication::instance()
  );
  QObject::connect(
      watcher, &QDBusPendingCallWatcher::finished, watcher, [policy, reply = std::move(reply)](auto *call) {
        const QDBusPendingReply<> response = *call;
        call->deleteLater();
        if (!response.isError()) {
          // Never proceed on the strength of a bus reply alone.
          reply(lan::Policy::load() == policy ? Result::Saved : Result::WriteFailed);
          return;
        }
        const auto error = response.error().name();
        if (error == "org.deskflow.NetworkSetup1.Denied")
          reply(Result::Denied);
        else if (error == "org.deskflow.NetworkSetup1.Invalid")
          reply(Result::Invalid);
        else if (error == "org.deskflow.NetworkSetup1.Changed")
          reply(Result::Changed);
        else if (error == "org.deskflow.NetworkSetup1.WriteFailed")
          reply(Result::WriteFailed);
        else
          reply(Result::Unavailable);
      }
  );
}

namespace {

class Wizard : public std::enable_shared_from_this<Wizard>
{
public:
  Wizard(bool server, std::optional<lan::Policy> current, SetupBackend backend)
      : m_current(std::move(current)),
        m_backend(std::move(backend))
  {
    adw_dialog_set_title(dialog, "Network Setup");
    adw_dialog_set_content_width(dialog, 490);
    adw_dialog_set_content_height(dialog, 550);
    auto *view = ADW_TOOLBAR_VIEW(adw_toolbar_view_new());
    auto *header = ADW_HEADER_BAR(adw_header_bar_new());
    adw_header_bar_set_show_start_title_buttons(header, false);
    adw_header_bar_set_show_end_title_buttons(header, false);
    adw_header_bar_pack_start(header, m_cancel);
    adw_header_bar_set_title_widget(header, GTK_WIDGET(m_title));
    adw_toolbar_view_add_top_bar(view, GTK_WIDGET(header));
    adw_dialog_set_child(dialog, GTK_WIDGET(view));

    auto *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_box_append(GTK_BOX(content), GTK_WIDGET(m_progress));
    gtk_stack_set_vhomogeneous(m_stack, false);
    gtk_stack_set_hhomogeneous(m_stack, false);
    gtk_stack_set_transition_type(m_stack, GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_widget_set_vexpand(GTK_WIDGET(m_stack), true);
    gtk_box_append(GTK_BOX(content), GTK_WIDGET(m_stack));
    adw_toolbar_view_set_content(view, content);

    auto *footer = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    margins(footer, 16);
    gtk_box_append(GTK_BOX(footer), m_back);
    gtk_widget_set_hexpand(m_spinner, true);
    gtk_widget_set_halign(m_spinner, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(footer), m_spinner);
    gtk_widget_add_css_class(m_next, "suggested-action");
    gtk_box_append(GTK_BOX(footer), m_next);
    adw_toolbar_view_add_bottom_bar(view, footer);
    on(m_cancel, "clicked", [this] { adw_dialog_close(dialog); });
    on(m_back, "clicked", [this] { show(m_step - 1); });
    on(m_next, "clicked", [this] { advance(); });

    auto *roles = group(page(
        "input-keyboard-symbolic", "How will you use this computer?",
        "Set up both computers on the same trusted local network."
    ));
    m_server = role(roles, "Server", "Share this keyboard and mouse with another computer.");
    auto *client = role(roles, "Client", "Control this computer from the server.");
    gtk_check_button_set_group(client, m_server);
    gtk_check_button_set_active(server ? m_server : client, true);

    auto *network = page(
        "network-wired-symbolic", "Choose your network",
        "Select the connection that both computers use. Deskflow only lists active private addresses."
    );
    auto *local = group(network);
    m_device = choice(local, "Network interface", {}, 0);
    auto *refresh = iconButton("view-refresh-symbolic", "Refresh networks");
    adw_action_row_add_suffix(ADW_ACTION_ROW(m_device), refresh);
    on(refresh, "clicked", [this] { refreshNetworks(); });
    m_local = row(local, nullptr, "This computer’s address");
    adw_action_row_set_subtitle_selectable(ADW_ACTION_ROW(m_local), true);
    m_missing = label(network, "No eligible network found. Connect to your LAN and refresh the list.", "dim-label");
    auto *advanced = group(network, nullptr, "Keep the same TCP port on both computers.");
    m_port = number(advanced, "TCP port", m_current ? m_current->port : 24800, 1024, 65535);
    on<GParamSpec *>(m_device, "notify::selected", [this](auto *) { updateDevice(); });

    auto *remote = page("computer-symbolic", "Add the other computer");
    m_hint = label(remote, {});
    m_peers = entry(group(remote), "IP address");
    m_validation = label(remote, {}, "error");
    label(remote, "Separate additional IP addresses with commas.", "dim-label");
    m_share = row(group(remote), "network-wired-symbolic", "Give this address to the other computer");
    adw_action_row_set_subtitle_selectable(ADW_ACTION_ROW(m_share), true);
    on(m_peers, "changed", [this] { checkPeers(); });
    on(m_peers, "entry-activated", [this] {
      if (m_step == Peers && gtk_widget_is_sensitive(m_next))
        advance();
    });

    auto *review = page(
        "security-high-symbolic", "Review network access",
        "Approve only computers you trust. You’ll choose keyboard and clipboard permissions when pairing."
    );
    auto *summary = group(review);
    m_summary = row(summary, nullptr, "This computer");
    m_access = row(summary, nullptr, "Allowed connections");
    if (m_current) {
      auto *previous = group(review, "Current policy", "Saving replaces all of these network rules for your account.");
      row(previous, nullptr, QString::fromLatin1(m_current->device),
          QString("%1  ·  TCP %2").arg(m_current->address).arg(m_current->port));
      if (!m_current->incoming.isEmpty())
        row(previous, nullptr, "Accept from", m_current->incoming.join(", "));
      if (!m_current->outgoing.isEmpty())
        row(previous, nullptr, "Connect to", m_current->outgoing.join(", "));
      m_replace = toggle(previous, "Replace current policy", false);
      on<GParamSpec *>(m_replace, "notify::active", [this](auto *) {
        if (m_step == Review)
          gtk_widget_set_sensitive(m_next, active(m_replace));
      });
    }
    m_info = label(
        review, "Administrator approval saves Deskflow’s policy. Deskflow does not check or change your firewall.",
        "dim-label"
    );
    m_error = label(review, {}, "error");
    m_manual = label(review, {}, "monospace");
    gtk_label_set_selectable(GTK_LABEL(m_manual), true);

    auto *done = page(
        "object-select-symbolic", "Deskflow policy saved",
        "Quit Deskflow, then reopen it from your applications menu to load the new policy."
    );
    m_details = group(done);
    m_result = row(m_details, "network-wired-symbolic", {});
    adw_action_row_set_subtitle_selectable(ADW_ACTION_ROW(m_result), true);
    m_guidance = label(done, {});
    label(done, "Verify the pairing codes on both computers before granting permissions.", "dim-label");
    show(Role);
  }

  AdwDialog *dialog = adw_dialog_new();
  bool closed = false;
  std::optional<lan::Policy> saved;

private:
  enum Step
  {
    Role,
    Network,
    Peers,
    Review,
    Done
  };

  GtkWidget *page(const char *icon, const char *heading, const char *description = nullptr)
  {
    auto *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    auto *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 16);
    margins(body, 22);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), body);
    gtk_stack_add_child(m_stack, scroll);
    m_pages.append(scroll);
    auto *image = gtk_image_new_from_icon_name(icon);
    gtk_image_set_pixel_size(GTK_IMAGE(image), 44);
    gtk_widget_add_css_class(image, "accent");
    gtk_box_append(GTK_BOX(body), image);
    label(body, heading, "title-2");
    if (description)
      label(body, description);
    return body;
  }

  static GtkCheckButton *role(GtkWidget *section, const char *name, const char *hint)
  {
    auto *widget = row(section, nullptr, name, hint);
    auto *button = gtk_check_button_new();
    gtk_widget_set_valign(button, GTK_ALIGN_CENTER);
    adw_action_row_add_prefix(ADW_ACTION_ROW(widget), button);
    adw_action_row_set_activatable_widget(ADW_ACTION_ROW(widget), button);
    return GTK_CHECK_BUTTON(button);
  }

  bool server() const
  {
    return gtk_check_button_get_active(m_server);
  }

  void refreshNetworks()
  {
    auto previous = m_networks.value(selected(m_device));
    if (previous.device.isEmpty() && m_current) {
      previous.device = m_current->device;
      previous.address = m_current->address;
    }
    m_networks = m_backend.networks();
    m_networks.removeIf([](const auto &item) { return !lan::setup::supported(item.device); });
    auto *model = gtk_string_list_new(nullptr);
    guint index = 0;
    for (int i = 0; i < m_networks.size(); ++i) {
      const auto &item = m_networks.at(i);
      const auto name = QString::fromLatin1(item.device);
      gtk_string_list_append(model, QString("%1  ·  %2").arg(name, item.address).toUtf8());
      if (item.device == previous.device && item.address == previous.address)
        index = i;
    }
    if (m_networks.isEmpty())
      gtk_string_list_append(model, "No available network");
    adw_combo_row_set_model(ADW_COMBO_ROW(m_device), G_LIST_MODEL(model));
    g_object_unref(model);
    if (!m_networks.isEmpty())
      adw_combo_row_set_selected(ADW_COMBO_ROW(m_device), index);
    updateDevice();
  }

  void updateDevice()
  {
    const int i = selected(m_device);
    const bool available = i >= 0 && i < m_networks.size();
    gtk_widget_set_visible(m_local, available);
    gtk_widget_set_visible(m_missing, !available);
    if (available)
      setSubtitle(m_local, m_networks.at(i).address);
    if (m_step == Network)
      gtk_widget_set_sensitive(m_next, available);
  }

  QString validatePeers()
  {
    m_proposal.reset();
    const int i = selected(m_device);
    if (i < 0 || i >= m_networks.size())
      return "Go back and choose an active network.";
    const auto &local = m_networks.at(i);
    const auto value = text(m_peers).trimmed();
    if (value.isEmpty())
      return {};
    if (!lan::validHosts(value))
      return "Use up to 32 private IP addresses without names, ports or prefixes.";
    lan::Policy policy{
        local.device, local.address, static_cast<quint16>(adw_spin_row_get_value(ADW_SPIN_ROW(m_port))), {}, {}
    };
    auto &peers = server() ? policy.incoming : policy.outgoing;
    for (const auto &part : value.split(',')) {
      const auto ip = part.trimmed();
      if (peers.contains(ip))
        return "Enter each address just once.";
      if (ip == local.address)
        return "That’s this computer’s address. Enter the other computer’s address.";
      if (!local.contains(ip))
        return "Use an address on the same local network as " + local.address + ".";
      peers.append(ip);
    }
    m_proposal = lan::Policy::parse(policy.serialize());
    if (!m_proposal)
      return "Check the addresses and network selection.";
    return {};
  }

  void checkPeers()
  {
    if (m_step != Peers)
      return;
    const auto message = validatePeers();
    gtk_label_set_text(GTK_LABEL(m_validation), message.toUtf8());
    gtk_widget_set_visible(m_validation, !message.isEmpty());
    gtk_widget_set_sensitive(m_next, m_proposal.has_value());
  }

  void show(int step)
  {
    if (m_step == Peers)
      (server() ? m_clients : m_servers) = text(m_peers);
    m_step = step;
    // Finishing the address entry must never also submit an authorization.
    adw_dialog_set_default_widget(dialog, step == Review ? nullptr : m_next);
    gtk_stack_set_visible_child(m_stack, m_pages.at(step));
    const auto progress = step == Done ? QString() : QString("Step %1 of 4").arg(step + 1);
    adw_window_title_set_subtitle(m_title, progress.toUtf8());
    gtk_progress_bar_set_fraction(m_progress, std::min(1., (step + 1) / 4.));
    gtk_widget_set_visible(m_back, step != Role && step != Done);
    gtk_widget_set_visible(m_cancel, step != Done);
    gtk_widget_set_sensitive(m_next, true);
    gtk_button_set_label(
        GTK_BUTTON(m_next), step == Review ? "Authorize…"
                            : step == Done ? "Quit Deskflow"
                                           : "Continue"
    );
    if (step == Network)
      refreshNetworks();
    if (step == Peers) {
      const auto hint = server() ? "Enter the client’s address from Network Setup on the other computer."
                                 : "Enter the server’s address from Network Setup on the other computer.";
      setSubtitle(m_share, m_networks.at(selected(m_device)).address);
      gtk_label_set_text(GTK_LABEL(m_hint), hint);
      gtk_editable_set_text(GTK_EDITABLE(m_peers), (server() ? m_clients : m_servers).toUtf8());
      checkPeers();
      adw_dialog_set_focus(dialog, m_peers);
    }
    if (step == Review && m_proposal) {
      gtk_widget_set_visible(m_info, true);
      const auto &p = *m_proposal;
      setSubtitle(
          m_summary, QString("%1 on %2  ·  %3  ·  TCP %4")
                         .arg(server() ? "Server" : "Client", QString::fromLatin1(p.device), p.address)
                         .arg(p.port)
      );
      setSubtitle(
          m_access, QString(server() ? "Accept from %1" : "Connect to %1").arg((p.incoming + p.outgoing).join(", "))
      );
      if (m_replace) {
        adw_switch_row_set_active(ADW_SWITCH_ROW(m_replace), false);
        gtk_widget_set_sensitive(m_next, false);
      }
      gtk_widget_set_visible(m_error, false);
      gtk_widget_set_visible(m_manual, false);
    }
  }

  void advance()
  {
    if (m_pending || !gtk_widget_is_sensitive(m_next))
      return;
    if (m_step == Done) {
      adw_dialog_close(dialog);
      return;
    }
    if (m_step == Peers) {
      checkPeers();
      if (!m_proposal)
        return;
    }
    if (m_step != Review) {
      show(m_step + 1);
      return;
    }
    if (!m_proposal || (m_replace && !active(m_replace)))
      return;
    const auto &p = *m_proposal;
    const auto local = m_networks.value(selected(m_device));
    if (local.device != p.device || local.address != p.address || !m_backend.networks().contains(local)) {
      complete(Result::Invalid);
      return;
    }
    setPending(true);
    m_backend.install(p, m_current ? m_current->revision() : QByteArray{}, [weak = weak_from_this()](Result result) {
      if (auto wizard = weak.lock(); wizard && !wizard->closed)
        wizard->complete(result);
    });
  }

  void setPending(bool pending)
  {
    m_pending = pending;
    adw_dialog_set_can_close(dialog, !pending);
    for (auto *widget : {m_cancel, m_back, m_next, GTK_WIDGET(m_stack)})
      gtk_widget_set_sensitive(widget, !pending);
    gtk_spinner_set_spinning(GTK_SPINNER(m_spinner), pending);
    gtk_button_set_label(GTK_BUTTON(m_next), pending ? "Waiting…" : "Authorize…");
    gtk_widget_set_visible(m_info, !pending);
    gtk_widget_set_visible(m_error, false);
    gtk_widget_set_visible(m_manual, false);
  }

  void complete(Result result)
  {
    setPending(false);
    if (!m_proposal) {
      show(Network);
      return;
    }
    const auto &proposal = *m_proposal;
    if (result == Result::Saved) {
      saved = proposal;
      gtk_label_set_text(
          GTK_LABEL(m_guidance),
          server() ? "Next, add the client’s exact computer name in Screen layout and choose Start Sharing."
                   : "Start sharing on the server, then choose Connect here. Deskflow will fill in the server address."
      );
      setSubtitle(m_result, server() ? proposal.address : proposal.outgoing.join(", "));
      addFirewallRow(m_details, proposal, server());
      adw_preferences_row_set_title(
          ADW_PREFERENCES_ROW(m_result), server() ? "Server address for your client" : "Approved server address"
      );
      show(Done);
      return;
    }
    QString message;
    switch (result) {
    case Result::Denied:
      message = "Approval was canceled or denied. You can try again or cancel setup.";
      break;
    case Result::Invalid:
      message = "The network or address is no longer valid. Go back and refresh the network list.";
      break;
    case Result::Changed:
      message = "The policy has changed or is protected. Reopen Deskflow to review it before trying again.";
      break;
    case Result::WriteFailed:
      message = "Could not confirm a private policy file. Ask your administrator to check permissions and filesystem "
                "ACL support.";
      break;
    default:
      message = "The network setup service is unavailable. Check that the system package and Polkit are installed. An "
                "administrator can also install these rules at " +
                lan::Policy::path();
      gtk_label_set_text(GTK_LABEL(m_manual), QString::fromLatin1(proposal.serialize()).toUtf8());
      gtk_widget_set_visible(m_manual, true);
      break;
    }
    gtk_label_set_text(GTK_LABEL(m_error), message.toUtf8());
    gtk_widget_set_visible(m_error, true);
    gtk_widget_set_visible(m_info, false);
  }

  std::optional<lan::Policy> m_current, m_proposal;
  SetupBackend m_backend;
  QList<lan::Interface> m_networks;
  QString m_clients = m_current ? m_current->incoming.join(", ") : QString{};
  QString m_servers = m_current ? m_current->outgoing.join(", ") : QString{};
  int m_step = Role;
  bool m_pending = false;
  AdwWindowTitle *m_title = ADW_WINDOW_TITLE(adw_window_title_new("Network Setup", ""));
  GtkProgressBar *m_progress = GTK_PROGRESS_BAR(gtk_progress_bar_new());
  GtkStack *m_stack = GTK_STACK(gtk_stack_new());
  QList<GtkWidget *> m_pages;
  GtkWidget *m_cancel = gtk_button_new_with_label("Cancel");
  GtkWidget *m_back = gtk_button_new_with_label("Back");
  GtkWidget *m_spinner = gtk_spinner_new();
  GtkWidget *m_next = gtk_button_new_with_label("Continue");
  GtkCheckButton *m_server;
  GtkWidget *m_device, *m_local, *m_missing, *m_port, *m_hint, *m_peers, *m_validation, *m_share;
  GtkWidget *m_summary, *m_access, *m_replace = nullptr, *m_info, *m_error, *m_manual;
  GtkWidget *m_details, *m_guidance, *m_result;
};

} // namespace

AdwDialog *networkSetup(
    bool server, std::optional<lan::Policy> current, std::function<void(const lan::Policy &)> finish,
    SetupBackend backend
)
{
  auto wizard = std::make_shared<Wizard>(server, std::move(current), std::move(backend));
  on(wizard->dialog, "closed", [wizard, finish = std::move(finish)] {
    wizard->closed = true;
    if (wizard->saved)
      finish(*wizard->saved);
  });
  return wizard->dialog;
}

} // namespace deskflow::gtk
