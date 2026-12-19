/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Synergy App Ltd
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#pragma once

#include "deskflow/IClipboard.h"

#include <QByteArray>

#include <libportal/portal.h>

#include <chrono>
#include <mutex>
#include <utility>

namespace deskflow {

class EiClipboard;

class PortalClipboard
{
public:
#ifdef Q_OS_LINUX
  // The portal binds selection requests to the input session. Only pass
  // pipe descriptors and format identifiers through that process.
  enum class Action
  {
    Clear,
    Import,
    Commit,
    Formats,
    Export
  };
  static inline int (*transfer)(Action, int, int) = nullptr;
#endif
  /// Finish requesting clipboard integration before the portal starts the session.
  static void requestAccess(XdpSession *session);

  struct SupportedMime
  {
    const char *mime;
    IClipboard::Format format;
  };

  // Listed in preference order: richer formats first.
  static constexpr SupportedMime kSupportedMimes[] = {
      {"image/png", IClipboard::Format::Bitmap},
      {"text/plain;charset=utf-8", IClipboard::Format::Text},
      {"text/plain", IClipboard::Format::Text},
  };

  static constexpr int kReadTimeoutMs = 200;
  static constexpr int kWriteTimeoutMs = 200;
  static constexpr qint64 kChunkBytes = 64 * 1024;

  static QByteArray formatMimeTypes(const char *const *mimeTypes);
  static const SupportedMime *findSupportedMime(const char *mime);
  static const SupportedMime *pickSupportedMime(const char *const *available);
#ifdef Q_OS_LINUX
  // Portal notifications run on GLib's thread. The input thread authorizes
  // one offer and consumes it only when the server actually leaves.
  class PendingSend
  {
    using Clock = std::chrono::steady_clock;

  public:
    struct Offer
    {
      const SupportedMime *type;
      uint64_t revision;
    };

    void changed(const char *const *types, bool ours);
    void cancel();
    bool arm(Clock::time_point now = Clock::now());
    Offer take(Clock::time_point now = Clock::now());
    bool current(const Offer &offer) const;

  private:
    mutable std::mutex m_mutex;
    // Only a pointer into kSupportedMimes. Never keep portal-owned strings
    // or read clipboard bytes while the pointer is on the server.
    const SupportedMime *m_type = nullptr;
    uint64_t m_revision = 0;
    Clock::time_point m_deadline{};
  };
  static bool sendPending(XdpSession *session, PendingSend &send);
#endif
  static QByteArray encodeFormat(IClipboard::Format format, const QByteArray &data);
  static QByteArray decodeFormat(IClipboard::Format format, const QByteArray &bytes);
#ifndef Q_OS_LINUX
  static QByteArray readSelectionBytes(XdpSession *session, const char *mime, qint64 maxBytes);
#endif

  /// Advertise the cache's formats to the portal selection.
  static void claimOwnership(EiClipboard *cache, XdpSession *session);

  /// Respond to a selection-transfer signal by writing the cache's bytes for
  /// \p mime to the portal-provided fd. Always calls write_done.
  static void serveSelectionTransfer(EiClipboard *cache, XdpSession *session, const char *mime, uint32_t serial);

  /// On Linux, read one supported format for this gesture.
  /// Returns true if any data was deposited.
  static bool
  readSelectionIntoCache(EiClipboard *cache, XdpSession *session, const char *const *mimeTypes, qint64 maxBytes);

private:
  static QByteArray dibToBmp(const QByteArray &dib);
  static QByteArray bmpToDib(const QByteArray &bmp);
};

} // namespace deskflow
