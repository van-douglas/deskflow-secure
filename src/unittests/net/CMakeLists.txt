# SPDX-FileCopyrightText: (C) 2025 Deskflow Developers
# SPDX-License-Identifier: MIT

if(WIN32)
  set(extra_libs version)
endif()

create_test(
  NAME SecureUtilsTests
  DEPENDS net
  LIBS base arch mt io ${extra_libs}
  SOURCE SecureUtilsTests.cpp
  WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/src/lib/net"
)

create_test(
  NAME FingerprintTests
  DEPENDS net
  LIBS base arch mt io ${extra_libs}
  SOURCE FingerprintTests.cpp
  WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/src/lib/net"
)

create_test(
  NAME FingerprintDatabaseTests
  DEPENDS net
  LIBS base arch mt io ${extra_libs}
  SOURCE FingerprintDatabaseTests.cpp
  WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/src/lib/net"
)



if(UNIX)
  create_test(
    NAME SecureSocketTests
    DEPENDS net
    LIBS base arch io mt app
    SOURCE SecureSocketTests.cpp
    WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/src/lib/net"
  )
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  create_test(
    NAME PrivateChannelTests
    DEPENDS app
    LIBS net base arch io mt platform
    SOURCE PrivateChannelTests.cpp
    WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/src/lib/net"
  )
  target_sources(SecureSocketTests PRIVATE TestPairings.cpp ${CMAKE_SOURCE_DIR}/src/lib/net/LocalCertificate.cpp)
  target_link_libraries(SecureSocketTests identity-pem)
  target_link_libraries(SecureUtilsTests identity-pem)
  create_test(
    NAME LinuxNetworkTests
    DEPENDS common
    LIBS Qt6::Network
    SOURCE LinuxNetworkTests.cpp
    WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/src/lib/net"
  )
endif()
