/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2024 - 2025 Deskflow Developers
 * SPDX-FileCopyrightText: (C) 2024, 2026 Synergy App Ltd
 * SPDX-FileCopyrightText: (C) 2022 Red Hat, Inc.
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "platform/PortalRemoteDesktop.h"

#include "base/Log.h"
#include "base/SensitiveData.h"
#include "base/TMethodJob.h"
#include "common/Settings.h"
#include <cstring>

#ifdef HAVE_LIBPORTAL_CLIPBOARD
#include "platform/PortalClipboard.h"
#endif

namespace deskflow {

namespace {
void clearRestoreToken(char *&token)
{
  if (token) {
    wipeBytes(token, std::strlen(token));
    g_clear_pointer(&token, g_free);
  }
}
} // namespace

PortalRemoteDesktop::PortalRemoteDesktop(EiComputer *computer, IEventQueue *events)
    : m_computer{computer},
      m_events{events},
      m_portal{xdp_portal_new()}
{
  m_glibMainLoop = g_main_loop_new(nullptr, true);

  auto tMethodJob = new TMethodJob<PortalRemoteDesktop>(this, &PortalRemoteDesktop::glibThread);
  m_glibThread = new Thread(tMethodJob);

  reconnect(0);
}

PortalRemoteDesktop::~PortalRemoteDesktop()
{
  if (g_main_loop_is_running(m_glibMainLoop))
    g_main_loop_quit(m_glibMainLoop);

  if (m_glibThread != nullptr) {
    m_glibThread->cancel();
    m_glibThread->wait();
    delete m_glibThread;
    m_glibThread = nullptr;

    g_main_loop_unref(m_glibMainLoop);
    m_glibMainLoop = nullptr;
  }

  if (m_sessionSignalId)
    g_signal_handler_disconnect(m_session, m_sessionSignalId);
  if (m_selectionTransferSignalId)
    g_signal_handler_disconnect(m_session, m_selectionTransferSignalId);
  if (m_selectionOwnerChangedSignalId)
    g_signal_handler_disconnect(m_session, m_selectionOwnerChangedSignalId);
  if (m_session)
    g_object_unref(m_session);
  g_object_unref(m_portal);

  clearRestoreToken(m_sessionRestoreToken);
}

gboolean PortalRemoteDesktop::timeoutHandler() const
{
  return true; // keep re-triggering
}

void PortalRemoteDesktop::reconnect(unsigned int timeout)
{
  auto initCallback = [](gpointer data) { return static_cast<PortalRemoteDesktop *>(data)->initSession(); };

  if (timeout > 0)
    g_timeout_add(timeout, initCallback, this);
  else
    g_idle_add(initCallback, this);
}

void PortalRemoteDesktop::handleSessionClosed(XdpSession *session)
{
#ifdef Q_OS_LINUX
  LOG_WARN("Remote desktop session closed. Stopping sharing.");
  m_events->addEvent(Event(EventTypes::Quit));
  return;
#endif
  LOG_ERR("portal remote desktop session was closed, reconnecting");
  g_signal_handler_disconnect(session, m_sessionSignalId);
  m_sessionSignalId = 0;
  m_events->addEvent(Event(EventTypes::EISessionClosed, m_computer->getEventTarget()));

  // gcc warning "Suspicious usage of 'sizeof(A*)'" can be ignored
  g_clear_object(&m_session);

  reconnect(1000);
}

void PortalRemoteDesktop::handleSessionStarted(GObject *object, GAsyncResult *res)
{
  g_autoptr(GError) error = nullptr;
  auto session = XDP_SESSION(object);
  if (!xdp_session_start_finish(session, res, &error)) {
    LOG_ERR("failed to start portal remote desktop session, quitting: %s", error->message);
    g_main_loop_quit(m_glibMainLoop);
    m_events->addEvent(Event(EventTypes::Quit));
    return;
  }

#ifdef HAVE_LIBPORTAL_CLIPBOARD
  if (m_computer->clipboardAllowed() && !xdp_session_is_clipboard_enabled(session))
    LOG_WARN("Clipboard permission unavailable. Continuing with input only.");
#endif

  clearRestoreToken(m_sessionRestoreToken);
  m_sessionRestoreToken = xdp_session_get_restore_token(session);
  if (m_sessionRestoreToken) {
    Settings::setValue(Settings::Client::XdpRestoreToken, QString(m_sessionRestoreToken));
    clearRestoreToken(m_sessionRestoreToken);
  }

  // ConnectToEIS requires version 2 of the xdg-desktop-portal (and the same
  // version in the impl.portal), i.e. you'll need an updated compositor on
  // top of everything...
  auto fd = -1;
  fd = xdp_session_connect_to_eis(session, &error);
  if (fd < 0) {
    g_main_loop_quit(m_glibMainLoop);
    m_events->addEvent(Event(EventTypes::Quit));
    return;
  }

  // Socket ownership is transferred to the EiComputer
  m_events->addEvent(
      Event(EventTypes::EIConnected, m_computer->getEventTarget(), EiComputer::EiConnectInfo::alloc(fd))
  );
}

void PortalRemoteDesktop::handleInitSession(GObject *object, GAsyncResult *res)
{
  LOG_DEBUG("portal remote desktop session initialized");
  g_autoptr(GError) error = nullptr;

  auto session = xdp_portal_create_remote_desktop_session_finish(XDP_PORTAL(object), res, &error);
  if (!session) {
    LOG_ERR("failed to initialize remote desktop session: %s", error->message);
    // This was the first attempt to connect to the RD portal - quit if that
    // fails.
    if (m_sessionIteration == 0) {
      g_main_loop_quit(m_glibMainLoop);
      m_events->addEvent(Event(EventTypes::Quit));
    } else {
      this->reconnect(1000);
    }
    return;
  }

  m_session = session;
  ++m_sessionIteration;

  // FIXME: the lambda trick doesn't work here for unknown reasons, we need
  // the static function
  m_sessionSignalId = g_signal_connect(G_OBJECT(session), "closed", G_CALLBACK(handleSessionClosedCallback), this);

#ifdef HAVE_LIBPORTAL_CLIPBOARD
  if (m_computer->clipboardAllowed()) {
    PortalClipboard::requestAccess(session);
    m_selectionTransferSignalId =
        g_signal_connect(G_OBJECT(session), "selection-transfer", G_CALLBACK(selectionTransferCallback), this);
    m_selectionOwnerChangedSignalId =
        g_signal_connect(G_OBJECT(session), "selection-owner-changed", G_CALLBACK(selectionOwnerChangedCallback), this);
  }
#endif

  LOG_DEBUG("portal remote desktop session starting");
  xdp_session_start(
      session,
      nullptr, // parent
      nullptr, // cancellable
      [](GObject *obj, GAsyncResult *res, gpointer data) {
        static_cast<PortalRemoteDesktop *>(data)->handleSessionStarted(obj, res);
      },
      this
  );
}

gboolean PortalRemoteDesktop::initSession()
{
  if (auto sessionToken = Settings::value(Settings::Client::XdpRestoreToken).toByteArray(); !sessionToken.isEmpty()) {
    clearRestoreToken(m_sessionRestoreToken);
    m_sessionRestoreToken = g_strdup(sessionToken.data());
  }

  LOG_DEBUG("setting up remote desktop session");
  xdp_portal_create_remote_desktop_session_full(
      m_portal,
      static_cast<XdpDeviceType>(XDP_DEVICE_POINTER | (m_computer->keyboardAllowed() ? XDP_DEVICE_KEYBOARD : 0)),
      XDP_OUTPUT_NONE, XDP_REMOTE_DESKTOP_FLAG_NONE, XDP_CURSOR_MODE_HIDDEN, XDP_PERSIST_MODE_PERSISTENT,
      m_sessionRestoreToken,
      nullptr, // cancellable
      [](GObject *obj, GAsyncResult *res, gpointer data) {
        static_cast<PortalRemoteDesktop *>(data)->handleInitSession(obj, res);
      },
      this
  );

  return false; // don't reschedule
}

void PortalRemoteDesktop::glibThread(const void *)
{
  auto context = g_main_loop_get_context(m_glibMainLoop);

  while (g_main_loop_is_running(m_glibMainLoop)) {
    Thread::testCancel();
    g_main_context_iteration(context, true);
  }
}

bool PortalRemoteDesktop::sendClipboard() const
{
#ifdef HAVE_LIBPORTAL_CLIPBOARD
  if (m_computer->clipboardAllowed() && m_session && xdp_session_is_clipboard_enabled(m_session) &&
      !xdp_session_is_selection_owned_by_session(m_session))
    return PortalClipboard::readSelectionIntoCache(
        m_computer->getClipboardCache(), m_session, xdp_session_get_selection_mime_types(m_session),
        m_computer->maximumClipboardSize() * 1024LL
    );
#endif
  return false;
}

void PortalRemoteDesktop::claimClipboard() const
{
#ifdef HAVE_LIBPORTAL_CLIPBOARD
  if (!m_session || xdp_session_get_session_state(m_session) != XDP_SESSION_ACTIVE) {
    LOG_WARN("Clipboard item unavailable. Finish approving the remote desktop session and send the item again.");
    return;
  }
  if (!xdp_session_is_clipboard_enabled(m_session)) {
    LOG_WARN("Clipboard item blocked. The remote desktop session has no clipboard permission.");
    return;
  }
  PortalClipboard::claimOwnership(m_computer->getClipboardCache(), m_session);
#endif
}

void PortalRemoteDesktop::handleSelectionTransfer(XdpSession *session, const char *mimeType, uint32_t serial) const
{
#ifdef HAVE_LIBPORTAL_CLIPBOARD
  PortalClipboard::serveSelectionTransfer(m_computer->getClipboardCache(), session, mimeType, serial);
#else
  (void)session;
  (void)mimeType;
  (void)serial;
#endif
}

void PortalRemoteDesktop::handleSelectionOwnerChanged(XdpSession *session, char **mimeTypes, gboolean isOwner) const
{
#ifdef HAVE_LIBPORTAL_CLIPBOARD
#ifdef Q_OS_LINUX
  // A session notification is not a send gesture. Never import a local
  // selection here, even if its formats match those of a received item.
  (void)session;
  (void)mimeTypes;
  if (isOwner)
    LOG_INFO("The desktop portal confirmed Deskflow owns the clipboard");
#else
  if (isOwner) {
    LOG_DEBUG("portal remote desktop selection owner changed, we own it, ignoring");
    return;
  }

  const qint64 maxBytes = static_cast<qint64>(m_computer->maximumClipboardSize()) * 1024;
  if (PortalClipboard::readSelectionIntoCache(m_computer->getClipboardCache(), session, mimeTypes, maxBytes))
    m_computer->sendClipboardEvent(EventTypes::ClipboardGrabbed, kClipboardClipboard);
#endif
#else
  (void)session;
  (void)mimeTypes;
  (void)isOwner;
#endif
}

} // namespace deskflow
