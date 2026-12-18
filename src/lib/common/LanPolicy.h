// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include <QStringList>
#include <netinet/in.h>
#include <optional>

namespace deskflow::lan {

struct Interface
{
  QByteArray device;
  QString address;
  QString mask;

  bool contains(const QString &peer) const;
  bool operator==(const Interface &) const = default;
};

// Uses only the kernel's local interface list. No address probes or DNS.
QList<Interface> interfaces();

// A single administrator-approved local endpoint. Peer addresses are canonical
// numeric literals. The first line defines the interface, address and TCP port.
struct Policy
{
  QByteArray device;
  QString address;
  quint16 port = 0;
  QStringList incoming;
  QStringList outgoing;

  static QString path();
  static std::optional<Policy> load();
  static std::optional<Policy> readAt(int directory, uid_t uid);
  static QByteArray fileName(uid_t uid);
  QByteArray serialize() const;
  QByteArray revision() const;
  static std::optional<Policy> parse(const QByteArray &data);
  bool operator==(const Policy &) const = default;
  bool onLink() const;
  bool permits(bool server, const QString &hosts) const;
  int family() const;
};

QString numericAddress(const sockaddr *address);
quint16 portOf(const sockaddr *address);
sockaddr_storage endpoint(const QString &address, quint16 port);
bool validHosts(const QString &hosts);

} // namespace deskflow::lan
