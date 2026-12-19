/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Chris Rizzitello <sithlord48@gmail.com>
 * SPDX-FileCopyrightText: (C) 2012 - 2016, 2025 - 2026 Synergy App Ltd
 * SPDX-FileCopyrightText: (C) 2002 Chris Schoeneman
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "CoreArgParser.h"

#include "arch/Arch.h"
#include "base/EventQueue.h"
#include "base/Log.h"
#include "common/Constants.h"
#include "common/ExitCodes.h"
#ifdef Q_OS_LINUX
#include "common/LinuxNetwork.h"
#include "common/LinuxNetworkPrivate.h"
#include "deskflow/linux/Desktop.h"
#include <QScopeGuard>
#include "common/PlatformInfo.h"
#include "common/Settings.h"
#include "net/LinuxIdentity.h"
#include <QTimer>
#include <gio/gio.h>
#endif

#include "deskflow/ClientApp.h"
#include "deskflow/ServerApp.h"
#include "deskflow/ipc/CoreIpcServer.h"

#if defined(Q_OS_WIN)
#include "arch/win32/ArchMiscWindows.h"
#endif

#ifdef QT_WIDGETS_LIB
#include <QApplication>
using CoreApplication = QApplication;
#else
#include <QCoreApplication>
using CoreApplication = QCoreApplication;
#endif
#include <QFileInfo>
#include <QSharedMemory>
#include <QTextStream>
#include <QThread>

void qtMessageHandler(QtMsgType type, const QMessageLogContext &context, const QString &message)
{
  const auto utf8 = message.toUtf8();
  switch (type) {
  case QtDebugMsg:
    CLOG->print(context.file, context.line, CLOG_TAG_DEBUG "%s", utf8.constData());
    break;
  case QtInfoMsg:
    CLOG->print(context.file, context.line, CLOG_TAG_INFO "%s", utf8.constData());
    break;
  case QtWarningMsg:
    CLOG->print(context.file, context.line, CLOG_TAG_WARN "%s", utf8.constData());
    break;
  case QtCriticalMsg:
    CLOG->print(context.file, context.line, CLOG_TAG_ERR "%s", utf8.constData());
    break;
  case QtFatalMsg:
    CLOG->print(context.file, context.line, CLOG_TAG_CRIT "%s", utf8.constData());
    break;
  }
  if (type == QtFatalMsg) {
    abort();
  }
}

void showHelp(const CoreArgParser &parser)
{
  QTextStream(stdout) << parser.helpText();
}

App *createApp(const CoreArgParser &parser, EventQueue &events, const QString &processName)
{
  if (parser.serverMode()) {
    return new ServerApp(&events, processName);
  } else if (parser.clientMode()) {
    return new ClientApp(&events, processName);
  }
  return nullptr;
}

int main(int argc, char **argv)
{
#ifdef Q_OS_LINUX
  namespace desktop = deskflow::desktop;
  auto role = desktop::Role::Core;
  // libportal uses GLib's shared session bus. Keep the registered connection
  // alive so libportal uses the same D-Bus peer when opening a session.
  g_autoptr(GDBusConnection) portalBus = nullptr;
  if (!deskflow::lan::metadataOnly(argc, argv)) {
    role = desktop::prepare();
    if (role == desktop::Role::Failure)
      return s_exitFailed;
    std::function<void()> registerPortal;
    if (role == desktop::Role::Input && deskflow::platform::isWayland() && !deskflow::platform::isSandboxed()) {
      registerPortal = [&portalBus] {
        g_autoptr(GError) error = nullptr;
        portalBus = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &error);
        if (portalBus) {
          GVariantBuilder options;
          g_variant_builder_init(&options, G_VARIANT_TYPE_VARDICT);
          g_autoptr(GVariant) reply = g_dbus_connection_call_sync(
              portalBus, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
              "org.freedesktop.host.portal.Registry", "Register", g_variant_new("(sa{sv})", kRevFqdnName, &options),
              G_VARIANT_TYPE_UNIT, G_DBUS_CALL_FLAGS_NONE, 3000, nullptr, &error
          );
        }
        if (error)
          fprintf(stderr, "Could not register Deskflow with the desktop portal: %s\n", error->message);
      };
    }
    if (!(role == desktop::Role::Core ? deskflow::lan::initialize(true)
                                      : deskflow::lan::detail::confine(nullptr, registerPortal))) {
      fputs("Deskflow requires Linux network isolation (Landlock ABI 4 and seccomp).\n", stderr);
      return s_exitFailed;
    }
  }
#endif
#if defined(Q_OS_WIN)
  ArchMiscWindows::setInstanceWin32(GetModuleHandle(nullptr));
#endif

  QCoreApplication::setApplicationName(QStringLiteral("%1 Core").arg(kAppName));
  CoreApplication app(argc, argv);

  Arch arch;
  arch.init();

  Log log;
  qInstallMessageHandler(qtMessageHandler);

  CoreArgParser parser(QCoreApplication::arguments());

  // Print any parser errors
  if (!parser.errorText().isEmpty()) {
    QTextStream(stdout) << parser.errorText() << "\n";
  }

  if (parser.help()) {
    showHelp(parser);
    return s_exitSuccess;
  }

  if (parser.version()) {
    QTextStream(stdout) << parser.versionText();
    return s_exitSuccess;
  }

#ifdef Q_OS_LINUX
  if (role != desktop::Role::Core) {
    parser.parse();
    try {
      return desktop::runWorker(role, parser.serverMode());
    } catch (const std::exception &error) {
      fprintf(stderr, "Deskflow desktop worker failed: %s\n", error.what());
      return s_exitFailed;
    }
  }
  const auto cleanupWorkers = qScopeGuard([] { desktop::finish(); });
#endif

  // Before we check any more args we need to check for a duplicate process.
  // Create a shared memory segment with a unique key
  // This is to prevent a new instance from running if one is already running
  QSharedMemory sharedMemory(kCoreBinName);

  // Attempt to attach first and detach in order to clean up stale shm chunks
  // This can happen if the previous instance was killed or crashed
  if (sharedMemory.attach())
    sharedMemory.detach();

  if (!sharedMemory.create(1) && parser.singleInstanceOnly()) {
    LOG_WARN("an instance of deskflow core is already running");
    return s_exitDuplicate;
  }

  parser.parse();

#ifdef Q_OS_LINUX
  const auto hosts = Settings::value(Settings::Client::RemoteHost).toString();
  const auto denied = deskflow::lan::checkAccess(parser.serverMode(), hosts);
  if (!denied.isEmpty()) {
    QTextStream(stderr) << denied << '\n';
    return s_exitFailed;
  }
  if (!desktop::restrictFiles(role)) {
    fputs("Deskflow could not isolate core file access.\n", stderr);
    return s_exitFailed;
  }
  const auto identityError = deskflow::identity::start(parser.serverMode());
  if (!identityError.isEmpty()) {
    QTextStream(stderr) << identityError << '\n';
    return s_exitIdentity;
  }
  // The administrator prompt can outlast a network or policy change.
  const auto changed = deskflow::lan::checkAccess(parser.serverMode(), hosts);
  if (!changed.isEmpty()) {
    QTextStream(stderr) << changed << '\n';
    return s_exitFailed;
  }
#endif

  EventQueue events;
  const auto processName = QFileInfo(argv[0]).fileName();

  App *coreApp = createApp(parser, events, processName);

  const auto ipcServer = new deskflow::core::ipc::CoreIpcServer(&app); // NOSONAR - Qt managed
  QObject::connect(
      ipcServer, &deskflow::core::ipc::IpcServer::stopProcessRequested, coreApp, &App::quit, Qt::DirectConnection
  );
  if (!ipcServer->listen()) {
    delete coreApp;
    return s_exitFailed;
  }

#ifdef Q_OS_LINUX
  if (!desktop::restrictCalls(role) || !desktop::start(parser.serverMode())) {
    fputs("Deskflow desktop isolation failed. Check the input and clipboard workers.\n", stderr);
    delete coreApp;
    return s_exitFailed;
  }
#endif
  QThread coreThread;
  QObject::connect(&coreThread, &QThread::finished, &app, &QCoreApplication::quit);
  coreApp->run(coreThread);

#ifdef Q_OS_LINUX
  // Request a clean stop even for an idle, already paired session if the
  // policy is revoked, the network changes or the helper disappears.
  QTimer policyTimer;
  bool revoked = false;
  QTimer workerTimer;
  QObject::connect(&workerTimer, &QTimer::timeout, &app, [&] {
    if (!desktop::healthy()) {
      workerTimer.stop();
      policyTimer.stop();
      revoked = true;
      QTextStream(stderr) << "Desktop access ended. Sharing stopped.\n";
      coreApp->quit();
    }
  });
  workerTimer.start(50);
  QObject::connect(&policyTimer, &QTimer::timeout, &app, [&] {
    const auto error = deskflow::identity::available()
                           ? deskflow::lan::checkAccess(parser.serverMode(), hosts)
                           : QStringLiteral("Identity service disconnected or the certificate was replaced.");
    if (!error.isEmpty()) {
      policyTimer.stop();
      revoked = true;
      QTextStream(stderr) << error << '\n';
      coreApp->quit();
    }
  });
  policyTimer.start(1000);
#endif

  int exitCode = QCoreApplication::exec();
  coreThread.wait();

  if (exitCode == s_exitSuccess) {
    exitCode = coreApp->getExitCode();
  }
  delete coreApp;
#ifdef Q_OS_LINUX
  if (revoked || !desktop::healthy())
    return s_exitFailed; // Do not automatically restart a revoked session.
#endif

  LOG_DEBUG("core exited, code: %d", exitCode);
  return exitCode;
}
