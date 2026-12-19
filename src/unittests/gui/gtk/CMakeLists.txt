# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: MIT

create_test(
  NAME GtkTests
  DEPENDS deskflow-gtk
  SOURCE GtkTests.cpp
  WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_sources(GtkTests PRIVATE ../../net/TestPairings.cpp ${CMAKE_SOURCE_DIR}/src/lib/gui/LocalPairings.cpp
                 ${CMAKE_SOURCE_DIR}/src/lib/gui/TlsUtility.cpp)
  target_link_libraries(GtkTests identity-pem)
endif()

# Use the real IPC server without starting input capture on a developer's desktop.
add_executable(GtkTestCore TestCore.cpp)
target_link_libraries(GtkTestCore PRIVATE app base arch io mt)
set_target_properties(GtkTestCore PROPERTIES
  OUTPUT_NAME deskflow-core
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_dependencies(GtkTests GtkTestCore)
