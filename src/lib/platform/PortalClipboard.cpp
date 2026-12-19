/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Synergy App Ltd
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "platform/PortalClipboard.h"

#include "base/Log.h"
#include "platform/EiClipboard.h"

#include <condition_variable>
#include <cstring>
#include <memory>
#include <poll.h>
#include <unistd.h>

#include <QBuffer>
#include <QByteArrayList>
#include <QDataStream>
#include <QFile>
#include <QImage>
#include <QList>
#include <QPair>
#include <QScopeGuard>
#include <QSet>
#include <QVarLengthArray>
#include <QtEndian>

namespace deskflow {

static constexpr int kBmpSignatureSize = 2;
static constexpr quint32 kBmpFileHeaderSize = 14;
static constexpr quint32 kMinDibHeaderSize = 12;

QByteArray PortalClipboard::formatMimeTypes(const char *const *mimeTypes)
{
  if (!mimeTypes || !mimeTypes[0])
    return QByteArrayLiteral("(none)");

  QByteArrayList parts;
  for (int i = 0; mimeTypes[i]; ++i)
    parts.append(mimeTypes[i]);
  return parts.join(", ");
}

const PortalClipboard::SupportedMime *PortalClipboard::findSupportedMime(const char *mime)
{
  if (!mime)
    return nullptr;

  for (const auto &entry : kSupportedMimes) {
    if (g_strcmp0(mime, entry.mime) == 0)
      return &entry;
  }

  return nullptr;
}

const PortalClipboard::SupportedMime *PortalClipboard::pickSupportedMime(const char *const *available)
{
  if (!available)
    return nullptr;

  for (const auto &entry : kSupportedMimes) {
    if (g_strv_contains(available, entry.mime))
      return &entry;
  }

  return nullptr;
}

QByteArray PortalClipboard::dibToBmp(const QByteArray &dib)
{
  if (dib.size() < static_cast<qint64>(sizeof(quint32)))
    return {};

  quint32 headerSize;
  std::memcpy(&headerSize, dib.constData(), sizeof(headerSize));
  headerSize = qFromLittleEndian(headerSize);
  if (headerSize < kMinDibHeaderSize || headerSize > static_cast<quint32>(dib.size()))
    return {};

  const auto fileSize = static_cast<quint32>(kBmpFileHeaderSize + dib.size());
  const quint32 pixelOffset = kBmpFileHeaderSize + headerSize;

  QByteArray bmp;
  QDataStream ds(&bmp, QIODevice::WriteOnly);
  ds.setByteOrder(QDataStream::LittleEndian);
  ds.writeRawData("BM", kBmpSignatureSize);
  ds << fileSize;
  ds << quint32(0);
  ds << pixelOffset;
  ds.writeRawData(dib.constData(), static_cast<int>(dib.size()));
  return bmp;
}

QByteArray PortalClipboard::bmpToDib(const QByteArray &bmp)
{
  if (bmp.size() < kBmpFileHeaderSize)
    return {};

  return bmp.mid(kBmpFileHeaderSize);
}

QByteArray PortalClipboard::encodeFormat(IClipboard::Format format, const QByteArray &data)
{
  if (data.isEmpty())
    return {};

  if (format == IClipboard::Format::Bitmap) {
    const auto bmpFile = dibToBmp(data);
    if (bmpFile.isEmpty()) {
      LOG_WARN("clipboard bitmap data is malformed");
      return {};
    }

    QImage image;
    if (!image.loadFromData(bmpFile, "BMP")) {
      LOG_WARN("failed to decode clipboard bitmap");
      return {};
    }

    QByteArray png;
    QBuffer buf(&png);
    buf.open(QIODevice::WriteOnly);
    if (!image.save(&buf, "PNG")) {
      LOG_WARN("failed to encode clipboard image as png");
      return {};
    }

    return png;
  }
  return data;
}

QByteArray PortalClipboard::decodeFormat(IClipboard::Format format, const QByteArray &bytes)
{
  if (bytes.isEmpty())
    return {};

  if (format == IClipboard::Format::Bitmap) {
    QImage image;
    if (!image.loadFromData(bytes, "PNG")) {
      LOG_WARN("failed to decode clipboard png");
      return {};
    }

    QByteArray bmp;
    QBuffer buf(&bmp);
    buf.open(QIODevice::WriteOnly);
    if (!image.save(&buf, "BMP")) {
      LOG_WARN("failed to encode clipboard image as bmp");
      return {};
    }

    return bmpToDib(bmp);
  }
  return bytes;
}

void PortalClipboard::requestAccess(XdpSession *session)
{
#ifdef Q_OS_LINUX
  // libportal 0.11 sends RequestClipboard without waiting for a reply.
  // The portal dispatches methods concurrently, so Start can reach GNOME
  // first and the consent dialog then lacks its clipboard switch.
  g_autoptr(GDBusConnection) bus = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, nullptr);
  if (!bus) {
    LOG_WARN("Cannot request clipboard permission without a session bus");
    return;
  }
  struct Request
  {
    std::mutex mutex;
    std::condition_variable reply;
    guint32 serial = 0;
    GDBusMessageType result = G_DBUS_MESSAGE_TYPE_INVALID;
  };
  using Pending = std::shared_ptr<Request>;
  auto pending = std::make_shared<Request>();
  // Only the input worker starts a session. Ask for a reply to its one
  // outgoing request without reading session handles or message bodies.
  // GDBus runs filters on its I/O thread and can release them asynchronously.
  const auto filter = g_dbus_connection_add_filter(
      bus,
      [](GDBusConnection *, GDBusMessage *message, gboolean incoming, gpointer data) -> GDBusMessage * {
        auto &request = **static_cast<Pending *>(data);
        const auto type = g_dbus_message_get_message_type(message);
        if (!incoming && type == G_DBUS_MESSAGE_TYPE_METHOD_CALL &&
            g_strcmp0(g_dbus_message_get_destination(message), "org.freedesktop.portal.Desktop") == 0 &&
            g_strcmp0(g_dbus_message_get_path(message), "/org/freedesktop/portal/desktop") == 0 &&
            g_strcmp0(g_dbus_message_get_interface(message), "org.freedesktop.portal.Clipboard") == 0 &&
            g_strcmp0(g_dbus_message_get_member(message), "RequestClipboard") == 0) {
          std::scoped_lock lock(request.mutex);
          if (request.serial)
            return message;
          request.serial = g_dbus_message_get_serial(message);
          const auto flags = g_dbus_message_get_flags(message);
          if (flags & G_DBUS_MESSAGE_FLAGS_NO_REPLY_EXPECTED) {
            if (auto *copy = g_dbus_message_copy(message, nullptr)) {
              g_dbus_message_set_flags(copy, GDBusMessageFlags(flags & ~G_DBUS_MESSAGE_FLAGS_NO_REPLY_EXPECTED));
              g_object_unref(message);
              return copy;
            }
          }
        } else if (incoming && (type == G_DBUS_MESSAGE_TYPE_METHOD_RETURN || type == G_DBUS_MESSAGE_TYPE_ERROR)) {
          std::scoped_lock lock(request.mutex);
          if (request.serial && g_dbus_message_get_reply_serial(message) == request.serial) {
            request.result = type;
            request.reply.notify_one();
          }
        }
        return message;
      },
      new Pending(pending), [](gpointer data) { delete static_cast<Pending *>(data); }
  );
  const auto remove = qScopeGuard([&] { g_dbus_connection_remove_filter(bus, filter); });
  xdp_session_request_clipboard(session);
  // This only orders session setup. The portal grant returned by Start
  // remains mandatory, even after a successful RequestClipboard reply.
  std::unique_lock lock(pending->mutex);
  if (!pending->reply.wait_for(lock, std::chrono::seconds(2), [&] {
        return pending->result != G_DBUS_MESSAGE_TYPE_INVALID;
      }))
    LOG_WARN("Timed out waiting for the desktop to process the clipboard request");
  else if (pending->result == G_DBUS_MESSAGE_TYPE_ERROR)
    LOG_WARN("The desktop portal rejected the clipboard request");
#else
  xdp_session_request_clipboard(session);
#endif
}

#ifdef Q_OS_LINUX
namespace {
const PortalClipboard::SupportedMime *shareableType(const char *const *types)
{
  if (!types || g_strv_contains(types, "x-kde-passwordManagerHint") ||
      g_strv_contains(types, "application/x-kde-passwordManagerHint"))
    return nullptr;
  return PortalClipboard::pickSupportedMime(types);
}
} // namespace

void PortalClipboard::PendingSend::changed(const char *const *types, bool ours)
{
  std::scoped_lock lock(m_mutex);
  ++m_revision;
  m_deadline = {};
  m_type = ours ? nullptr : shareableType(types);
}

void PortalClipboard::PendingSend::cancel()
{
  std::scoped_lock lock(m_mutex);
  ++m_revision;
  m_deadline = {};
}

bool PortalClipboard::PendingSend::arm(Clock::time_point now)
{
  std::scoped_lock lock(m_mutex);
  if (!m_type)
    return false;
  m_deadline = now + std::chrono::seconds(10);
  return true;
}

PortalClipboard::PendingSend::Offer PortalClipboard::PendingSend::take(Clock::time_point now)
{
  std::scoped_lock lock(m_mutex);
  const auto deadline = std::exchange(m_deadline, {});
  return {now < deadline ? m_type : nullptr, m_revision};
}

bool PortalClipboard::PendingSend::current(const Offer &offer) const
{
  std::scoped_lock lock(m_mutex);
  return offer.type && offer.revision == m_revision;
}

bool PortalClipboard::sendPending(XdpSession *session, PendingSend &send)
{
  const auto offer = send.take();
  if (!offer.type || !session || !transfer || !xdp_session_is_clipboard_enabled(session) ||
      xdp_session_is_selection_owned_by_session(session) || !transfer(Action::Clear, 0, -1) || !send.current(offer))
    return false;

  // A change during the pipe read must also invalidate the authorization.
  // The clipboard worker publishes a sealed snapshot only on Commit.
  const int fd = xdp_session_selection_read(session, offer.type->mime);
  if (fd < 0) {
    LOG_WARN("Clipboard send failed. The desktop portal did not allow a read.");
    return false;
  }
  if (!transfer(Action::Import, static_cast<int>(offer.type->format), fd)) {
    LOG_WARN("Clipboard send failed. The clipboard worker could not import the item.");
    return false;
  }
  if (!send.current(offer)) {
    transfer(Action::Clear, 0, -1);
    LOG_WARN("Clipboard send canceled because the selection or permissions changed");
    return false;
  }
  if (!transfer(Action::Commit, 0, -1)) {
    LOG_WARN("Clipboard send failed. The clipboard worker could not release the item.");
    return false;
  }
  return true;
}

void PortalClipboard::claimOwnership(EiClipboard *, XdpSession *session)
{
  if (!transfer || !session)
    return;
  const int formats = transfer(Action::Formats, 0, -1);
  QVarLengthArray<const char *, std::size(kSupportedMimes) + 1> types;
  for (const auto &entry : kSupportedMimes)
    if (formats & (1 << static_cast<int>(entry.format)))
      types.append(entry.mime);
  if (types.isEmpty()) {
    LOG_WARN("Clipboard item expired or unavailable before the desktop could offer it");
    return;
  }
  types.append(nullptr);
  LOG_INFO("Requesting clipboard ownership from the desktop portal");
  xdp_session_set_selection(session, types.data());
}

void PortalClipboard::serveSelectionTransfer(EiClipboard *, XdpSession *session, const char *mime, uint32_t serial)
{
  if (!session)
    return;
  bool success = false;
  if (const auto *requested = findSupportedMime(mime); transfer && requested) {
    const auto format = static_cast<int>(requested->format);
    if (transfer(Action::Formats, 0, -1) & (1 << format)) {
      const int fd = xdp_session_selection_write(session, serial);
      success = fd >= 0 && transfer(Action::Export, format, fd);
    }
  }
  xdp_session_selection_write_done(session, serial, success);
  if (!success)
    LOG_WARN("Could not supply the requested clipboard item. Send a fresh item and paste within one minute.");
}

bool PortalClipboard::readSelectionIntoCache(
    EiClipboard *, XdpSession *session, const char *const *mimeTypes, qint64 maxBytes
)
{
  if (!transfer || !session || !transfer(Action::Clear, 0, -1) || maxBytes <= 0)
    return false;

  // One read per gesture. Never retry against a later selection or
  // assemble multiple representations from potentially different owners.
  if (const auto *entry = shareableType(mimeTypes)) {
    const int fd = xdp_session_selection_read(session, entry->mime);
    return fd >= 0 && transfer(Action::Import, static_cast<int>(entry->format), fd) && transfer(Action::Commit, 0, -1);
  }
  return false;
}
#else
QByteArray PortalClipboard::readSelectionBytes(XdpSession *session, const char *mime, qint64 maxBytes)
{
  const int fd = xdp_session_selection_read(session, mime);
  if (fd < 0) {
    LOG_ERR("failed to read clipboard selection: invalid fd");
    return {};
  }

  QFile pipe;
  if (!pipe.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
    LOG_WARN("failed to wrap clipboard pipe");
    ::close(fd);
    return {};
  }

  QByteArray contents;
  contents.reserve(std::min<qint64>(maxBytes, kChunkBytes));
  while (contents.size() < maxBytes) {
    pollfd pfd{fd, POLLIN, 0};
    if (poll(&pfd, 1, kReadTimeoutMs) <= 0)
      break;

    const auto chunk = pipe.read(std::min<qint64>(kChunkBytes, maxBytes - contents.size()));
    if (chunk.isEmpty())
      break;

    contents.append(chunk);
  }
  return contents;
}

void PortalClipboard::claimOwnership(EiClipboard *cache, XdpSession *session)
{
  if (!cache || !session)
    return;

  cache->open(0);
  QVarLengthArray<const char *, std::size(kSupportedMimes) + 1> mimeTypes;
  for (const auto &entry : kSupportedMimes) {
    if (cache->has(entry.format))
      mimeTypes.append(entry.mime);
  }
  cache->close();

  if (mimeTypes.isEmpty()) {
    LOG_DEBUG("clipboard cache empty, nothing to claim");
    return;
  }
  mimeTypes.append(nullptr);

  LOG_DEBUG("claiming clipboard, mimes: %s", formatMimeTypes(mimeTypes.data()).constData());
  xdp_session_set_selection(session, mimeTypes.data());
}

void PortalClipboard::serveSelectionTransfer(EiClipboard *cache, XdpSession *session, const char *mime, uint32_t serial)
{
  LOG_DEBUG("clipboard selection transfer requested, mime: %s, serial: %u", mime, serial);

  const auto *requested = findSupportedMime(mime);
  if (!requested || !cache) {
    LOG_DEBUG("rejecting clipboard selection, unsupported mime: %s", mime);
    xdp_session_selection_write_done(session, serial, false);
    return;
  }

  cache->open(0);
  QByteArray raw;
  const bool hasFormat = cache->has(requested->format);
  if (hasFormat)
    raw = QByteArray::fromStdString(cache->get(requested->format));
  cache->close();

  const auto data = encodeFormat(requested->format, raw);
  if (data.isEmpty()) {
    LOG_DEBUG("clipboard has no data for mime: %s", mime);
    xdp_session_selection_write_done(session, serial, false);
    return;
  }

  const int fd = xdp_session_selection_write(session, serial);
  if (fd < 0) {
    LOG_WARN("failed to open clipboard selection write fd");
    xdp_session_selection_write_done(session, serial, false);
    return;
  }

  QFile pipe;
  if (!pipe.open(fd, QIODevice::WriteOnly, QFileDevice::AutoCloseHandle)) {
    LOG_WARN("failed to wrap clipboard pipe");
    ::close(fd);
    xdp_session_selection_write_done(session, serial, false);
    return;
  }

  const char *buf = data.constData();
  qint64 total = data.size();
  qint64 written = 0;
  while (written < total) {
    pollfd pfd{fd, POLLOUT, 0};
    if (poll(&pfd, 1, kWriteTimeoutMs) <= 0) {
      LOG_ERR("timed out writing clipboard selection");
      xdp_session_selection_write_done(session, serial, false);
      return;
    }

    qint64 n = pipe.write(buf + written, total - written);
    if (n <= 0) {
      LOG_ERR("clipboard pipe write returned %lld", static_cast<long long>(n));
      xdp_session_selection_write_done(session, serial, false);
      return;
    }
    written += n;
  }

  xdp_session_selection_write_done(session, serial, true);
  LOG_DEBUG("clipboard selection transfer complete, bytes: %lld", static_cast<long long>(written));
}

bool PortalClipboard::readSelectionIntoCache(
    EiClipboard *cache, XdpSession *session, const char *const *mimeTypes, qint64 maxBytes
)
{
  if (!cache || !session || !mimeTypes || !mimeTypes[0])
    return false;

  if (g_strv_contains(mimeTypes, "x-kde-passwordManagerHint") ||
      g_strv_contains(mimeTypes, "application/x-kde-passwordManagerHint")) {
    cache->open(0);
    cache->empty();
    cache->close();
    return false;
  }

  if (!pickSupportedMime(mimeTypes)) {
    LOG_DEBUG("clipboard no supported mime types: %s", formatMimeTypes(mimeTypes).constData());
    return false;
  }

  QList<QPair<IClipboard::Format, QByteArray>> reads;
  QSet<IClipboard::Format> seen;
  for (const auto &entry : kSupportedMimes) {
    if (seen.contains(entry.format))
      continue;
    if (!g_strv_contains(mimeTypes, entry.mime))
      continue;

    auto bytes = readSelectionBytes(session, entry.mime, maxBytes);
    if (bytes.isEmpty()) {
      LOG_DEBUG("clipboard read returned no data for mime: %s", entry.mime);
      continue;
    }

    if (entry.format != IClipboard::Format::Bitmap) {
      while (bytes.endsWith('\0'))
        bytes.chop(1);
      bytes.replace("\r\n", "\n");
    }

    auto data = decodeFormat(entry.format, bytes);
    if (data.isEmpty())
      continue;

    reads.append({entry.format, std::move(data)});
    seen.insert(entry.format);
  }

  if (reads.isEmpty()) {
    LOG_DEBUG("clipboard read produced no data, leaving existing clipboard intact");
    return false;
  }

  cache->open(0);
  cache->empty();
  for (const auto &[format, data] : reads)
    cache->add(format, data.toStdString());
  cache->close();

  LOG_DEBUG("clipboard read local selection, formats: %lld", static_cast<long long>(reads.size()));
  return true;
}

#endif
} // namespace deskflow
