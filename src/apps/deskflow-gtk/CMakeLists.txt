# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: MIT

set(target deskflow)
set(CMAKE_AUTOMOC OFF)
set(CMAKE_AUTOUIC OFF)
set(CMAKE_AUTORCC OFF)

add_library(deskflow-gtk STATIC
  Window.cpp
  Widgets.cpp
  Layout.cpp
  Pairing.cpp
  Preferences.cpp
  Shortcuts.cpp
)
target_link_libraries(deskflow-gtk PUBLIC gui PkgConfig::GTK)
target_include_directories(deskflow-gtk PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(${target} main.cpp)
target_link_libraries(${target} PRIVATE deskflow-gtk)
add_dependencies(${target} deskflow-core)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_sources(deskflow-gtk PRIVATE Firewall.cpp NetworkSetup.cpp NetworkSetup.h)
  target_link_libraries(deskflow-gtk PRIVATE Qt6::DBus)
  add_dependencies(${target} deskflow-network-setup deskflow-identity)
endif()
install(TARGETS ${target} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
generate_app_man(${target} "${CMAKE_PROJECT_DESCRIPTION} \\(GTK\\)")
