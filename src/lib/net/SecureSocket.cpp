/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Deskflow Developers
 * SPDX-FileCopyrightText: (C) 2015 - 2016 Synergy App Ltd
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "SecureSocket.h"
#include "SecureUtils.h"

#include "arch/ArchException.h"
#include "base/IEventQueue.h"
#include "base/Log.h"
#include "common/Settings.h"
#include "deskflow/ipc/CoreIpc.h"
#include "mt/Lock.h"
#include "net/NetworkAddress.h"
#include "net/PeerTrust.h"
#include "net/TCPSocket.h"
#include "net/TSocketMultiplexerMethodJob.h"
#include <QScopeGuard>
#include <net/SslLogger.h>

#include <cstdlib>
#include <cstring>
#include <iterator>
#include <memory>
#include <openssl/err.h>
#include <openssl/ssl.h>
#ifdef Q_OS_LINUX
#include <sys/socket.h>
#endif

//
// SecureSocket
//
static const std::size_t s_maxInputBufferSize = 1024 * 1024;

struct Ssl
{
  SSL_CTX *m_context = nullptr;
  SSL *m_ssl = nullptr;
};

SecureSocket::SecureSocket(
    IEventQueue *events, SocketMultiplexer *socketMultiplexer, IArchNetwork::AddressFamily family
)
    : TCPSocket(events, socketMultiplexer, family)
{
  // do nothing
}

SecureSocket::SecureSocket(IEventQueue *events, SocketMultiplexer *socketMultiplexer, ArchSocket socket)
    : TCPSocket(events, socketMultiplexer, socket, DeferPolling{})
{
  // do nothing
}

SecureSocket::~SecureSocket()
{
  freeSSL();
  OPENSSL_clear_free(m_writeStaticBuffer, m_writeStaticBufferSize);
}

void SecureSocket::close()
{
  freeSSL();
  TCPSocket::close();
}

void SecureSocket::connect(const NetworkAddress &addr)
{
  getEvents()->addHandler(EventTypes::DataSocketConnected, getEventTarget(), [this](const auto &e) {
    handleTCPConnected(e);
  });
  m_endpoint = QStringLiteral("[%1]:%2").arg(QString::fromStdString(addr.getHostname()).toLower()).arg(addr.getPort());
  TCPSocket::connect(addr);
}

void SecureSocket::write(const void *buffer, uint32_t n)
{
  // Never queue application bytes for a peer whose identity is still unknown.
  if (!isSecureReady()) {
    sendEvent(EventTypes::StreamOutputError);
    return;
  }
  TCPSocket::write(buffer, n);
}

ISocketMultiplexerJob *SecureSocket::newJob()
{
  // Until the pin check succeeds, only startHandshake and its continuations
  // may poll a connected socket. TCP connection establishment still needs a job.
  if (isConnected() && !isSecureReady())
    return nullptr;
  auto *job = TCPSocket::newJob();
#ifdef Q_OS_LINUX
  if (job && isSecureReady())
    job->checkWhileIdle = true;
#endif
  return job;
}

void SecureSocket::secureConnect()
{
  startHandshake(false);
}

void SecureSocket::secureAccept()
{
  startHandshake(true);
}

void SecureSocket::startHandshake(bool server)
{
  ISocketMultiplexerJob *job;
  {
    Lock lock(&getMutex());
    if (!getSocket() || !isConnected() || isSecureReady() || isFatal()) {
      LOG_DEBUG("disregarding stale connect event");
      return;
    }
    const auto method = server ? &SecureSocket::serviceAccept : &SecureSocket::serviceConnect;
    job = new TSocketMultiplexerMethodJob<SecureSocket>(this, method, getSocket(), isReadable(), isWritable());
  }
  setJob(job);
}

TCPSocket::JobResult SecureSocket::doRead()
{
  using enum JobResult;
  uint8_t buffer[4096];
  const auto wipe = qScopeGuard([&] { OPENSSL_cleanse(buffer, sizeof(buffer)); });
  static const auto bufferSize = std::size(buffer);
  memset(buffer, 0, bufferSize);
  int bytesRead = 0;
  int status = 0;

  if (isSecureReady()) {
    status = secureRead(buffer, bufferSize, bytesRead);
    if (status < 0) {
      return Break;
    } else if (status == 0) {
      return New;
    }
  } else {
    return Retry;
  }

  if (bytesRead > 0) {
    bool wasEmpty = (m_inputBuffer.getSize() == 0);

    // slurp up as much as possible
    do {
      m_inputBuffer.write(buffer, bytesRead);

      if (m_inputBuffer.getSize() > s_maxInputBufferSize) {
        break;
      }

      status = secureRead(buffer, bufferSize, bytesRead);
      if (status < 0) {
        return Break;
      }
    } while (bytesRead > 0 || status > 0);

    // send input ready if input buffer was empty
    if (wasEmpty) {
      sendEvent(EventTypes::StreamInputReady);
    }
  } else {
    // remote write end of stream hungup.  our input side
    // has therefore shutdown but don't flush our buffer
    // since there's still data to be read.
    sendEvent(EventTypes::StreamInputShutdown);
    if (!isWritable() && m_inputBuffer.getSize() == 0) {
      sendEvent(EventTypes::SocketDisconnected);
      setConnected(false);
    }
    setReadable(false);
    return New;
  }

  return Retry;
}

TCPSocket::JobResult SecureSocket::doWrite()
{
  using enum JobResult;

  // write data
  int bufferSize = 0;
  int bytesWrote = 0;
  int status = 0;

  if (m_writeRetry) {
    bufferSize = m_writeRetrySize;
  } else {
    bufferSize = m_outputBuffer.getSize();
    if (bufferSize != 0) {
      if (bufferSize > m_writeStaticBufferSize) {
        auto *replacement = OPENSSL_malloc(bufferSize);
        if (!replacement) {
          disconnect();
          return Break;
        }
        OPENSSL_clear_free(m_writeStaticBuffer, m_writeStaticBufferSize);
        m_writeStaticBuffer = replacement;
        m_writeStaticBufferSize = bufferSize;
      }
      memcpy(m_writeStaticBuffer, m_outputBuffer.peek(bufferSize), bufferSize);
    }
  }

  if (bufferSize == 0) {
    return Retry;
  }

  if (isSecureReady()) {
    status = secureWrite(m_writeStaticBuffer, bufferSize, bytesWrote);
    if (status > 0) {
      OPENSSL_cleanse(m_writeStaticBuffer, bufferSize);
      m_writeRetry = false;
    } else if (status < 0) {
      return Break;
    } else if (status == 0) {
      m_writeRetry = true;
      m_writeRetrySize = bufferSize;
      return New;
    }
  } else {
    return Retry;
  }

  if (bytesWrote > 0) {
    discardWrittenData(bytesWrote);
    return New;
  }

  return Retry;
}

int SecureSocket::secureRead(void *buffer, int size, int &read)
{
  std::scoped_lock ssl_lock{ssl_mutex_};

  if (!isSecureReady() || !m_ssl || !m_ssl->m_ssl)
    return -1;
  LOG_VERBOSE("reading secure socket");
  read = SSL_read(m_ssl->m_ssl, buffer, size);
  int retry = 0;
  checkResult(read, retry);
  if (retry)
    return 0;
  return isFatal() ? -1 : read;
}

int SecureSocket::secureWrite(const void *buffer, int size, int &wrote)
{
  std::scoped_lock ssl_lock{ssl_mutex_};

  if (!isSecureReady() || !m_ssl || !m_ssl->m_ssl)
    return -1;
  LOG_VERBOSE("writing secure socket: %p", this);
  wrote = SSL_write(m_ssl->m_ssl, buffer, size);
  int retry = 0;
  checkResult(wrote, retry);
  if (retry)
    return 0;
  return isFatal() ? -1 : wrote;
}

bool SecureSocket::isSecureReady() const
{
  return m_secureReady;
}

void SecureSocket::initSsl(bool server)
{
  std::scoped_lock ssl_lock{ssl_mutex_};

  m_ssl = std::make_unique<Ssl>();

  initContext(server);
}

bool SecureSocket::loadCertificate(const QString &filename)
{
  std::scoped_lock ssl_lock{ssl_mutex_};

  if (!m_ssl || !m_ssl->m_context)
    return false;
  if (SSL_CTX_get0_privatekey(m_ssl->m_context)) {
    return true;
  }
  if (filename.isEmpty()) {
    SslLogger::logError("tls certificate is not specified");
    return false;
  }

  QFile file(filename);
  if (!file.open(QFile::ReadOnly)) {
    SslLogger::logError("could not open tls certificate");
    return false;
  }

  if (!deskflow::loadPemCertificate(m_ssl->m_context, file)) {
    SslLogger::logError("could not read tls certificate and private key with safe permissions");
    return false;
  }

  if (!SSL_CTX_check_private_key(m_ssl->m_context)) {
    SslLogger::logError("could not verify tls private key");
    return false;
  }

  return true;
}

void SecureSocket::initContext(bool server)
{
  SslLogger::logSecureLibInfo();
  auto *context = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
  if (!deskflow::configureTls(context)) {
    SSL_CTX_free(context);
    SslLogger::logError("TLS 1.3 with Ed25519 and X25519MLKEM768 unavailable");
    return;
  }
  m_ssl->m_context = context;
}

bool SecureSocket::createSSL()
{
  if (!m_ssl || !m_ssl->m_context)
    return false;
  if (!m_ssl->m_ssl) {
    m_ssl->m_ssl = SSL_new(m_ssl->m_context);
  }
  return m_ssl->m_ssl != nullptr;
}

void SecureSocket::freeSSL()
{
  // do this before taking ssl_mutex_: removeSocket() waits on the multiplexer
  // thread, which may itself be waiting for that same mutex.
  setJob(nullptr);

  std::scoped_lock ssl_lock{ssl_mutex_};

  const bool notify = !isFatal();
  m_secureReady = false;
  isFatal(true);
  if (m_ssl) {
    if (m_ssl->m_ssl != nullptr) {
      // Send close_notify once without waiting for a reply on this nonblocking socket.
      if (notify && SSL_is_init_finished(m_ssl->m_ssl)) {
        SSL_shutdown(m_ssl->m_ssl);
      }

      SSL_free(m_ssl->m_ssl);
      m_ssl->m_ssl = nullptr;
    }
    if (m_ssl->m_context != nullptr) {
      SSL_CTX_free(m_ssl->m_context);
      m_ssl->m_context = nullptr;
    }
    m_ssl = nullptr;
  }
}

int SecureSocket::secureAccept(int socket)
{
  std::scoped_lock ssl_lock{ssl_mutex_};

  if (!createSSL()) {
    disconnect();
    return -1;
  }

  // set connection socket to SSL state
  if (SSL_get_fd(m_ssl->m_ssl) == -1 && SSL_set_fd(m_ssl->m_ssl, socket) != 1) {
    disconnect();
    return -1;
  }
  ERR_clear_error();

  LOG_VERBOSE("accepting secure socket");
  int r = SSL_accept(m_ssl->m_ssl);

  int retry = 0;

  checkResult(r, retry);

  if (isFatal()) {
    // Never block here; this thread services every connected socket.
    // Historically a 1s sleep let any failed handshake DoS all clients.
    LOG_ERR("failed to accept secure socket");
    m_secureReady = false;
    return -1; // Fail
  }

  // If not fatal and no retry, state is good
  if (retry == 0) {
    if (!verifyCertFingerprint(true)) {
      disconnect();
      return -1; // Fail
    }
    m_secureReady = true;
    LOG_INFO("accepted secure socket");
    SslLogger::logSecureCipherInfo(m_ssl->m_ssl);
    SslLogger::logSecureConnectInfo(m_ssl->m_ssl);
    return 1;
  }

  // If not fatal and retry is set, not ready, and return retry
  if (retry > 0) {
    LOG_VERBOSE("retry accepting secure socket");
    m_secureReady = false;
    return 0;
  }

  // no good state exists here
  LOG_ERR("unexpected state attempting to accept connection");
  return -1; // Fail
}

int SecureSocket::secureConnect(int socket)
{
  if (!loadCertificate(Settings::value(Settings::Security::Certificate).toString())) {
    LOG_ERR("could not load client certificates");
    disconnect();
    return -1;
  }

  std::scoped_lock ssl_lock{ssl_mutex_};

  if (!createSSL()) {
    disconnect();
    return -1;
  }

  // attach the socket descriptor
  if (SSL_get_fd(m_ssl->m_ssl) == -1 && SSL_set_fd(m_ssl->m_ssl, socket) != 1) {
    disconnect();
    return -1;
  }
  ERR_clear_error();

  LOG_VERBOSE("connecting secure socket");

  int r = SSL_connect(m_ssl->m_ssl);

  int retry = 0;

  checkResult(r, retry);

  if (isFatal()) {
    LOG_ERR("failed to connect secure socket");
    return -1;
  }

  // If we should retry, not ready and return 0
  if (retry > 0) {
    LOG_VERBOSE("retry connect secure socket");
    m_secureReady = false;
    return 0;
  }

  if (verifyCertFingerprint(false)) {
    LOG_INFO("connected to secure socket");
    if (!showCertificate()) {
      disconnect();
      return -1; // Cert fail, error
    }
  } else {
    LOG_ERR("failed to verify server certificate fingerprint");
    disconnect();
    return -1; // Fingerprint failed, error
  }
  m_secureReady = true;
  LOG_VERBOSE("connected secure socket");
  SslLogger::logSecureCipherInfo(m_ssl->m_ssl);
  SslLogger::logSecureConnectInfo(m_ssl->m_ssl);
  return 1;
}

bool SecureSocket::showCertificate() const
{
  X509 *cert;
  char *line;

  // get the server's certificate
  cert = SSL_get_peer_certificate(m_ssl->m_ssl);
  if (cert != nullptr) {
    line = X509_NAME_oneline(X509_get_subject_name(cert), nullptr, 0);
    LOG_INFO("server tls certificate info: %s", line);
    OPENSSL_free(line);
    X509_free(cert);
  } else {
    SslLogger::logError("server has no tls certificate");
    return false;
  }

  return true;
}

void SecureSocket::checkResult(int status, int &retry)
{
  // ssl errors are a little quirky. the "want" errors are normal and
  // should result in a retry.
  switch (auto errorCode = SSL_get_error(m_ssl->m_ssl, status); errorCode) {
  case SSL_ERROR_NONE:
    retry = 0;
    // operation completed
    break;

  case SSL_ERROR_ZERO_RETURN:
    // connection closed
    isFatal(true);
    LOG_DEBUG("tls connection closed");
    break;

  case SSL_ERROR_WANT_READ:
    setReadable(true);
    retry++;
    LOG_VERBOSE("want to read, error=%d, attempt=%d", errorCode, retry);
    break;

  case SSL_ERROR_WANT_WRITE:
    // SSL_write() bypasses writeSocket(), so reset the poll hint ourselves.
    ARCH->resetPollWriteOnSocket(getSocket());
    setWritable(true);
    retry++;
    LOG_VERBOSE("want to write, error=%d, attempt=%d", errorCode, retry);
    break;

  case SSL_ERROR_WANT_CONNECT:
    retry++;
    LOG_VERBOSE("want to connect, error=%d, attempt=%d", errorCode, retry);
    break;

  case SSL_ERROR_WANT_ACCEPT:
    retry++;
    LOG_VERBOSE("want to accept, error=%d, attempt=%d", errorCode, retry);
    break;

  case SSL_ERROR_SYSCALL:
    LOG_ERR("tls error occurred (system call failure)");
    if (ERR_peek_error() == 0) {
      if (status == 0) {
        LOG_ERR("eof violates tls protocol");
      } else if (status == -1) {
        // underlying socket I/O reproted an error
        try {
          ARCH->throwErrorOnSocket(getSocket());
        } catch (ArchNetworkException &e) {
          LOG_ERR("%s", e.what());
        }
      }
    }

    isFatal(true);
    break;

  case SSL_ERROR_SSL:
    LOG_ERR("tls error occurred (generic failure)");
    isFatal(true);
    break;

  default:
    LOG_ERR("tls error occurred (unknown failure)");
    isFatal(true);
    break;
  }

  if (isFatal()) {
    retry = 0;
    SslLogger::logError();
    disconnect();
  }
}

void SecureSocket::disconnect()
{
  m_secureReady = false;
  using enum EventTypes;
  sendEvent(SocketDisconnected);
  sendEvent(StreamInputShutdown);
}

#ifdef Q_OS_LINUX
bool SecureSocket::checkAccess()
{
  if (m_trust.current())
    return true;
  // Discard queued data and cut off both directions before notifying the event loop.
  m_secureReady = false;
  isFatal(true);
  shutdown(getSocket()->m_fd, SHUT_RDWR);
  LOG_WARN("pairing record changed or became unreadable, disconnecting");
  return false;
}
#endif

bool SecureSocket::verifyCertFingerprint(bool clients)
{
  auto *cert = SSL_get0_peer_certificate(m_ssl->m_ssl);
  if (!cert || !SSL_is_init_finished(m_ssl->m_ssl) || SSL_get_verify_result(m_ssl->m_ssl) != X509_V_OK ||
      SSL_session_reused(m_ssl->m_ssl) || SSL_get_early_data_status(m_ssl->m_ssl) != SSL_EARLY_DATA_NOT_SENT) {
    return false;
  }
  const auto sha256 = deskflow::sslCertFingerprint(cert, QCryptographicHash::Sha256);
  const auto fingerprint = deskflow::formatSSLFingerprint(sha256.data, false);
  deskflow::PeerTrust db;
  if (!deskflow::loadPairings(clients, db)) {
    LOG_ERR("could not read paired machines");
    return false;
  }
  if (const auto *permissions = db.lookup(fingerprint, m_endpoint)) {
#ifdef Q_OS_LINUX
    m_trust = db.stamp();
    if (!m_trust.current())
      return false;
#endif
    m_permissions = *permissions;
    LOG_INFO("authenticated peer using Ed25519 and X25519MLKEM768");
    return true;
  }
  // Forward only to the authenticated GUI. Do not log pairing codes.
  ipcSendToClient("peerFingerprint", fingerprint + ":" + m_endpoint.toUtf8().toHex());
  LOG_WARN("unpaired identity or endpoint mismatch");
  return false;
}

ISocketMultiplexerJob *SecureSocket::serviceConnect(ISocketMultiplexerJob *const, bool, bool, bool)
{
  Lock lock(&getMutex());

  // reset flags so checkResult can set them based on what SSL needs
  setReadable(false);
  setWritable(false);

  int status = 0;
#if defined(Q_OS_WIN)
  status = secureConnect(static_cast<int>(getSocket()->m_socket));
#else
  status = secureConnect(getSocket()->m_fd);
#endif

  // If status < 0, error happened
  if (status < 0) {
    return nullptr;
  }

  // If status > 0, success
  if (status > 0) {
    setReadable(true);
    setWritable(true);
    sendEvent(EventTypes::DataSocketSecureConnected);
    return newJob();
  }

  // Retry case. Ensure we poll for what we need.
  // If checkResult didn't set anything, default to what we were doing.
  if (!isReadable() && !isWritable()) {
    setWritable(true);
  }

  return new TSocketMultiplexerMethodJob<SecureSocket>(
      this, &SecureSocket::serviceConnect, getSocket(), isReadable(), isWritable()
  );
}

ISocketMultiplexerJob *SecureSocket::serviceAccept(ISocketMultiplexerJob *const, bool, bool, bool)
{
  Lock lock(&getMutex());

  // reset flags so checkResult can set them based on what SSL needs
  setReadable(false);
  setWritable(false);

  int status = 0;
#if defined(Q_OS_WIN)
  status = secureAccept(static_cast<int>(getSocket()->m_socket));
#else
  status = secureAccept(getSocket()->m_fd);
#endif
  // If status < 0, error happened
  if (status < 0) {
    sendEvent(EventTypes::ClientListenerDisconnectedOnAccept);
    return nullptr;
  }

  // If status > 0, success
  if (status > 0) {
    setReadable(true);
    setWritable(true);
    sendEvent(EventTypes::ClientListenerAccepted);
    return newJob();
  }

  // Retry case. Ensure we poll for what we need.
  if (!isReadable() && !isWritable()) {
    setReadable(true);
  }

  return new TSocketMultiplexerMethodJob<SecureSocket>(
      this, &SecureSocket::serviceAccept, getSocket(), isReadable(), isWritable()
  );
}

void SecureSocket::handleTCPConnected(const Event &)
{
  secureConnect();
}
