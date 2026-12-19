// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "SessionGuard.h"
#include "Protocol.h"
#include <QDBusConnectionInterface>
#include <QDBusReply>
#include <QDBusServiceWatcher>
#include <QDebug>

namespace deskflow::desktop {
namespace {
const QString login = QStringLiteral("org.freedesktop.login1");
const QString manager = login + ".Manager";
const QString session = login + ".Session";
const QString path = QStringLiteral("/org/freedesktop/login1");
const QString properties = QStringLiteral("org.freedesktop.DBus.Properties");

QDBusMessage query(
    const QDBusConnection &bus, const QString &service, const QString &object, const QString &interface,
    const QString &method, const QVariantList &arguments = {}
)
{
  auto request = QDBusMessage::createMethodCall(service, object, interface, method);
  request.setAutoStartService(false);
  request.setArguments(arguments);
  return bus.call(request, QDBus::Block, 1500);
}
} // namespace

bool SessionGuard::start()
{
  auto system = QDBusConnection::systemBus();
  auto desktop = QDBusConnection::sessionBus();
  if (!system.isConnected() || !desktop.isConnected())
    return false;

  auto *watcher = new QDBusServiceWatcher(login, system, QDBusServiceWatcher::WatchForOwnerChange, this);
  connect(watcher, &QDBusServiceWatcher::serviceOwnerChanged, this, &SessionGuard::stop);
  if (!system.connect(login, path, manager, "PrepareForSleep", this, SLOT(active(bool))) ||
      !system.connect(login, path, manager, "PrepareForShutdown", this, SLOT(active(bool))) ||
      !system.connect(login, path, manager, "SessionRemoved", this, SLOT(removed(QString, QDBusObjectPath))))
    return false;

  // Desktop launchers may start applications in a per-user service
  // outside the session scope. Let logind resolve their graphical session.
  QDBusReply<QDBusObjectPath> resolved = query(system, login, path, manager, "GetSessionByPID", {uint(0)});
  if (!resolved.isValid())
    resolved = query(system, login, path, manager, "GetSession", {QStringLiteral("auto")});
  if (!resolved.isValid())
    return false;
  m_session = resolved.value();
  if (!system.connect(login, m_session.path(), session, "Lock", this, SLOT(stop())) ||
      !system.connect(
          login, m_session.path(), properties, "PropertiesChanged", this,
          SLOT(changed(QString, QVariantMap, QStringList))
      ))
    return false;

  // Subscribe before checking current state to cover a lock during startup.
  const QDBusReply<QVariantMap> state = query(system, login, m_session.path(), properties, "GetAll", {session});
  if (!state.isValid() || !state.value().value("Active").toBool() || state.value().value("LockedHint", true).toBool() ||
      state.value().value("State").toString() == "closing")
    return false;

  for (const auto &service : {QStringLiteral("org.gnome.ScreenSaver"), QStringLiteral("org.freedesktop.ScreenSaver")}) {
    if (!desktop.connect(service, {}, service, "ActiveChanged", this, SLOT(active(bool))))
      return false;
    if (!desktop.interface()->isServiceRegistered(service).value())
      continue;
    for (const auto &object : {"/" + QString(service).replace('.', '/'), QStringLiteral("/ScreenSaver")}) {
      const QDBusReply<bool> locked = query(desktop, service, object, service, "GetActive");
      if (locked.isValid()) {
        if (locked.value())
          return false;
        break;
      }
    }
  }

  connect(&m_watch, &QTimer::timeout, this, [this, system, desktop] {
    if (!system.isConnected() || !desktop.isConnected())
      stop();
  });
  m_watch.start(250);
  return true;
}

void SessionGuard::changed(const QString &interface, const QVariantMap &values, const QStringList &invalidated)
{
  if (interface == session && (values.value("LockedHint").toBool() || !values.value("Active", true).toBool() ||
                               values.value("State").toString() == "closing" || invalidated.contains("LockedHint") ||
                               invalidated.contains("Active")))
    stop();
}

void SessionGuard::removed(const QString &, const QDBusObjectPath &object)
{
  if (object == m_session)
    stop();
}

void SessionGuard::active(bool active)
{
  if (active)
    stop();
}

void SessionGuard::stop()
{
  if (std::exchange(m_stopped, true))
    return;
  // Interrupt both workers even if one is blocked on a display or a pipe.
  input().requests.stop();
  input().events.stop();
  portal().requests.stop();
  qWarning("Sharing stopped because the desktop session locked, suspended or ended.");
}
} // namespace deskflow::desktop
