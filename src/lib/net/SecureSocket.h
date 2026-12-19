/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Deskflow Developers
 * SPDX-FileCopyrightText: (C) 2015 - 2016 Synergy App Ltd
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#pragma once

#include "net/PeerTrust.h"
#include "net/TCPSocket.h"

#include <QString>
#include <atomic>
#include <memory>
#include <mutex>

class Event;
class IEventQueue;
class SocketMultiplexer;
class ISocketMultiplexerJob;

struct Ssl;

//! Secure socket
/*!
A secure socket using SSL.
*/
class SecureSocket : public TCPSocket
{
public:
  SecureSocket(IEventQueue *events, SocketMultiplexer *socketMultiplexer, IArchNetwork::AddressFamily family);
  SecureSocket(IEventQueue *events, SocketMultiplexer *socketMultiplexer, ArchSocket socket);
  SecureSocket(SecureSocket const &) = delete;
  SecureSocket(SecureSocket &&) = delete;
  ~SecureSocket() override;

  SecureSocket &operator=(SecureSocket const &) = delete;
  SecureSocket &operator=(SecureSocket &&) = delete;

  // ISocket overrides
  std::string verifiedPin() const override
  {
    return m_pin;
  }
  const deskflow::PeerPermissions &peerPermissions() const override
  {
    return m_permissions;
  }
  void close() override;

  // IDataSocket overrides
  void connect(const NetworkAddress &) override;
  void write(const void *buffer, uint32_t n) override;

  ISocketMultiplexerJob *newJob() override;
  bool isFatal() const override
  {
    return m_fatal;
  }
  void isFatal(bool b)
  {
    m_fatal = b;
  }
  bool isSecureReady() const;
  void secureConnect();
  void secureAccept();
  JobResult doRead() override;
  JobResult doWrite() override;
  void initSsl(bool server);
  bool loadCertificate(const QString &filename);

private:
  // SSL
  void initContext(bool server);
  void startHandshake(bool server);
  bool createSSL();
  void freeSSL();
  int secureAccept(int s);
  int secureConnect(int s);
  int secureRead(void *buffer, int size, int &read);
  int secureWrite(const void *buffer, int size, int &wrote);
  bool showCertificate() const;
  void checkResult(int n, int &retry);
  void disconnect();
  bool verifyCertFingerprint(bool clients);
#ifdef Q_OS_LINUX
  bool checkAccess() override;
  deskflow::TrustStamp m_trust;
#endif

  ISocketMultiplexerJob *serviceConnect(ISocketMultiplexerJob *const socket, bool, bool, bool);

  ISocketMultiplexerJob *serviceAccept(ISocketMultiplexerJob *const socket, bool, bool, bool);

  void handleTCPConnected(const Event &event);

private:
  // all accesses to m_ssl must be protected by this mutex. The only function that is called
  // from outside SocketMultiplexer thread is close(), so we mostly care about things accessed
  // by it.
  std::mutex ssl_mutex_;

  std::unique_ptr<Ssl> m_ssl;
  QString m_endpoint;
  std::string m_pin;
  deskflow::PeerPermissions m_permissions;
  std::atomic_bool m_secureReady{false};
  std::atomic_bool m_fatal{false};

  bool m_writeRetry = false;
  int m_writeRetrySize = 0;
  int m_writeStaticBufferSize = 0;
  void *m_writeStaticBuffer = nullptr;
};
