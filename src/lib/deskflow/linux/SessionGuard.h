// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
#pragma once

#include <QDBusObjectPath>
#include <QTimer>
#include <QVariantMap>

namespace deskflow::desktop {
// Lives on the input worker's Qt thread, independently of display events.
class SessionGuard final : public QObject
{
  Q_OBJECT
public:
  bool start();

private Q_SLOTS:
  void stop();
  void active(bool active);
  void changed(const QString &interface, const QVariantMap &properties, const QStringList &invalidated);
  void removed(const QString &id, const QDBusObjectPath &path);

private:
  QDBusObjectPath m_session;
  QTimer m_watch;
  bool m_stopped = false;
};
} // namespace deskflow::desktop
