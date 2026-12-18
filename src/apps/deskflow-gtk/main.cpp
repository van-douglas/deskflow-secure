// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "Window.h"

#include "common/ExitCodes.h"
#ifdef Q_OS_LINUX
#include "common/LinuxNetwork.h"
#endif

#include "common/UrlConstants.h"
#include "common/VersionInfo.h"
#include "gui/Diagnostic.h"

#include <QAbstractEventDispatcher>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QSharedMemory>
#include <QTextStream>
#include <memory>

using deskflow::gtk::Window;

int main(int argc, char **argv)
{
#ifdef Q_OS_LINUX
  if (!deskflow::lan::metadataOnly(argc, argv) && !deskflow::lan::initialize(false)) {
    fputs("Deskflow requires Linux network isolation (Landlock ABI 4 and seccomp).\n", stderr);
    return s_exitFailed;
  }
#endif
  QCoreApplication backend(argc, argv);
  QCoreApplication::setApplicationName(kAppName);
  QCoreApplication::setApplicationVersion(kVersion);
  QCoreApplication::setOrganizationName(kAppName);
  QCoreApplication::setOrganizationDomain(kOrgDomain);

  QCommandLineParser parser;
  parser.setApplicationDescription(kAppDescription);
  parser.addOption({{"h", "help"}, "Show command line options"});
  parser.addVersionOption();
  parser.addOption({"reset", "Reset all settings"});
  if (!parser.parse(QCoreApplication::arguments()) || !parser.positionalArguments().isEmpty()) {
    QTextStream(stderr) << parser.errorText() << "\nUse --help for more information.\n";
    return s_exitArgs;
  }
  if (parser.isSet("help")) {
    QTextStream(stdout) << parser.helpText();
    return s_exitSuccess;
  }
  if (parser.isSet("version")) {
    QTextStream(stdout) << kAppName << " " << kDisplayVersion << " (GTK 4)\n" << kCopyright << '\n';
    return s_exitSuccess;
  }

  // GApplication handles activation via D-Bus. Also honour the original GUI's
  // instance guard when switching builds or running without a session bus.
  g_set_application_name(kAppName);
  g_autoptr(AdwApplication) app = adw_application_new(kRevFqdnName, G_APPLICATION_DEFAULT_FLAGS);
  QSharedMemory guard(QStringLiteral("%1-gui").arg(kAppId));
  bool duplicate = false;
  std::unique_ptr<Window> window;
  deskflow::gtk::on(app, "activate", [&] {
    if (window) {
      window->present();
      return;
    }
    if (guard.attach())
      guard.detach();
    if (!guard.create(1)) {
      duplicate = true;
      qWarning("Another Deskflow interface is already running.");
      return;
    }
    if (parser.isSet("reset"))
      deskflow::gui::diagnostic::clearSettings(false);
    window = std::make_unique<Window>(GTK_APPLICATION(app));
  });

  // Qt Core normally attaches timers, local sockets and child processes to
  // GLib's default context. Support Qt builds without the GLib dispatcher too.
  guint fallback = 0;
  if (!QAbstractEventDispatcher::instance()->inherits("QEventDispatcherGlib")) {
    fallback = g_timeout_add(
        25,
        [](gpointer) -> gboolean {
          QCoreApplication::processEvents();
          return G_SOURCE_CONTINUE;
        },
        nullptr
    );
  }
  const int result = g_application_run(G_APPLICATION(app), 1, argv);
  if (fallback)
    g_source_remove(fallback);
  return duplicate ? s_exitDuplicate : result;
}
