# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: MIT

find_package(PkgConfig REQUIRED)
pkg_check_modules(POLKIT REQUIRED IMPORTED_TARGET polkit-gobject-1)
pkg_check_modules(ACL REQUIRED IMPORTED_TARGET libacl)

add_executable(deskflow-network-setup main.cpp PolicyFile.cpp PolicyFile.h)
target_link_libraries(deskflow-network-setup PRIVATE common peer-trust PkgConfig::POLKIT PkgConfig::ACL)
install(TARGETS deskflow-network-setup RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})

set(bus_name org.deskflow.NetworkSetup1)
configure_file(${bus_name}.service.in ${bus_name}.service @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/${bus_name}.service DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/system-services)
install(FILES ${bus_name}.conf DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/system.d)
install(FILES org.deskflow.network.policy DESTINATION ${CMAKE_INSTALL_DATADIR}/polkit-1/actions)
