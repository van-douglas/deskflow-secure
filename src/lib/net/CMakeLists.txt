# SPDX-FileCopyrightText: (C) 2024 - 2025 Chris Rizzitello <sithlord48@gmail.com>
# SPDX-FileCopyrightText: (C) 2012 - 2024 Symless Ltd
# SPDX-FileCopyrightText: (C) 2009 - 2012 Nick Bolton
# SPDX-License-Identifier: MIT

# Apple has to use static libraries because "Use of the Apple-provided OpenSSL
# libraries by apps is strongly discouraged."
# https://developer.apple.com/library/archive/documentation/Security/Conceptual/cryptoservices/SecureNetworkCommunicationAPIs/SecureNetworkCommunicationAPIs.html
if(APPLE)
  set(OPENSSL_USE_STATIC_LIBS TRUE)
endif()

find_package(Qt6 ${REQUIRED_QT_VERSION} REQUIRED COMPONENTS Network)
find_package(OpenSSL ${REQUIRED_OPENSSL_VERSION} REQUIRED COMPONENTS SSL Crypto)

# Share the trust record format with the system helper without pulling
# socket, desktop or credential-store code into the privileged process.
add_library(peer-trust STATIC PeerTrust.cpp PeerTrust.h)
target_link_libraries(peer-trust PUBLIC common)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_sources(peer-trust PRIVATE LinuxTrust.cpp)
endif()

add_library(net STATIC
  Fingerprint.cpp
  Fingerprint.h
  FingerprintDatabase.cpp
  FingerprintDatabase.h
  IDataSocket.cpp
  IDataSocket.h
  IListenSocket.h
  ISocket.h
  ISocketFactory.h
  ISocketMultiplexerJob.h
  NetworkAddress.cpp
  NetworkAddress.h
  SecureListenSocket.cpp
  SecureListenSocket.h
  PairingStore.cpp
  SecureSocket.cpp
  SecureSocket.h
  SocketException.cpp
  SocketException.h
  SocketMultiplexer.cpp
  SocketMultiplexer.h
  SecureUtils.h
  SslLogger.cpp
  SslLogger.h
  TCPListenSocket.cpp
  TCPListenSocket.h
  TCPSocket.cpp
  TCPSocket.h
  TCPSocketFactory.cpp
  TCPSocketFactory.h
  TSocketMultiplexerMethodJob.h
)

target_link_libraries(
  net
  PUBLIC OpenSSL::SSL OpenSSL::Crypto Qt6::Network common peer-trust
  PRIVATE mt io)

if(WIN32)
  target_link_libraries(
    net
    PUBLIC OpenSSL::applink
    PRIVATE Crypt32 ws2_32
  )
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  # The private PEM implementation is linked only into the isolated signer
  # and synthetic test fixtures, never into the Linux desktop or core.
  # Share certificate validation without bringing the socket stack or the
  # desktop IPC client into the service that holds the key.
  add_library(tls-utils STATIC SecureUtils.cpp)
  target_link_libraries(tls-utils PUBLIC common OpenSSL::SSL OpenSSL::Crypto)
  add_library(identity-pem STATIC PemIdentity.cpp)
  target_link_libraries(identity-pem PUBLIC tls-utils)
  target_sources(net PRIVATE IdentityProvider.cpp LinuxIdentity.cpp)
  target_link_libraries(net PUBLIC tls-utils PRIVATE Qt6::DBus)
else()
  target_sources(net PRIVATE IdentityStore.cpp LocalCertificate.cpp PemIdentity.cpp SecureUtils.cpp)
endif()

if(APPLE)
  target_link_libraries(net PRIVATE "-framework Security" "-framework CoreFoundation")
elseif(WIN32)
  target_link_libraries(net PRIVATE Advapi32)
elseif(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(SECRET IMPORTED_TARGET libsecret-1)
  if(SECRET_FOUND)
    target_link_libraries(net PRIVATE PkgConfig::SECRET)
    target_compile_definitions(net PRIVATE DESKFLOW_LIBSECRET)
  else()
    message(WARNING "Install libsecret-1 for OS-backed identity storage")
  endif()
endif()
