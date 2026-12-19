# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: MIT

find_package(PkgConfig REQUIRED)
pkg_check_modules(GIO REQUIRED IMPORTED_TARGET gio-unix-2.0)
add_executable(deskflow-identity main.cpp)
target_link_libraries(deskflow-identity PRIVATE identity-pem PkgConfig::GIO)
install(TARGETS deskflow-identity RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})

set(bus_name org.deskflow.Identity1)
configure_file(${bus_name}.service.in ${bus_name}.service @ONLY)
configure_file(deskflow-identity.service.in deskflow-identity.service @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/${bus_name}.service DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/system-services)
install(FILES ${bus_name}.conf DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/system.d)
install(FILES deskflow-id.conf DESTINATION lib/sysusers.d)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/deskflow-identity.service DESTINATION lib/systemd/system)
