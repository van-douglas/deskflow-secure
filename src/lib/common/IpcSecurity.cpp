/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "IpcSecurity.h"

#include "common/Constants.h"

#include <QCoreApplication>
#include <QDir>

#ifdef Q_OS_WIN
#include "common/Settings.h"
#include <qt_windows.h>

#include <Aclapi.h>
#include <QScopeGuard>
#include <ShlObj.h>
#include <TlHelp32.h>
#include <winsvc.h>
#else
#include <sys/socket.h>
#include <unistd.h>
#ifdef Q_OS_FREEBSD
#include <sys/ucred.h>
#endif
#if defined(Q_OS_MACOS) || defined(Q_OS_FREEBSD)
#include <sys/un.h>
#endif
#endif

namespace deskflow::ipcSecurity {

bool validFrame(const QByteArray &frame)
{
  return !frame.isEmpty() && frame.size() < kMaxFrameBytes && !frame.contains('\n') && !frame.contains('\r') &&
         !frame.contains('\0') && frame.isValidUtf8();
}

QString endpoint(const QString &name)
{
#ifdef Q_OS_WIN
  return name;
#else
  return QStringLiteral("%1-%2").arg(name).arg(geteuid());
#endif
}

#ifdef Q_OS_WIN
namespace {

bool trustedPrincipal(PSID sid)
{
  return sid && (IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid));
}

bool protectedObject(const QString &path, bool directory)
{
  const auto native = QDir::toNativeSeparators(path).toStdWString();
  const HANDLE handle = CreateFileW(
      native.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr
  );
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }
  const auto close = qScopeGuard([handle] { CloseHandle(handle); });
  BY_HANDLE_FILE_INFORMATION info{};
  if (!GetFileInformationByHandle(handle, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
      bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != directory || (!directory && info.nNumberOfLinks != 1)) {
    return false;
  }

  PSECURITY_DESCRIPTOR descriptor = nullptr;
  PSID owner = nullptr;
  PACL acl = nullptr;
  if (GetSecurityInfo(
          handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &acl,
          nullptr, &descriptor
      ) != ERROR_SUCCESS) {
    return false;
  }
  const auto release = qScopeGuard([descriptor] { LocalFree(descriptor); });
  if (!trustedPrincipal(owner) || !acl || !IsValidAcl(acl)) {
    return false;
  }
  constexpr DWORD writeAccess = GENERIC_ALL | GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                                FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER;
  for (DWORD i = 0; i < acl->AceCount; ++i) {
    void *entry = nullptr;
    if (!GetAce(acl, i, &entry)) {
      return false;
    }
    const auto *header = static_cast<ACE_HEADER *>(entry);
    if (header->AceType == ACCESS_DENIED_ACE_TYPE) {
      continue;
    }
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
      return false;
    }
    auto *ace = static_cast<ACCESS_ALLOWED_ACE *>(entry);
    if ((ace->Mask & writeAccess) && !trustedPrincipal(&ace->SidStart)) {
      return false;
    }
  }
  return true;
}

bool installedProcess(DWORD pid, const QString &binary)
{
  const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!process) {
    return false;
  }
  wchar_t path[32768];
  DWORD size = 32768;
  const bool ok = QueryFullProcessImageNameW(process, 0, path, &size);
  CloseHandle(process);
  const auto expected = QDir(QCoreApplication::applicationDirPath()).filePath(binary);
  return ok &&
         QDir::fromNativeSeparators(QString::fromWCharArray(path, size)).compare(expected, Qt::CaseInsensitive) == 0;
}

bool serviceProcess(DWORD pid)
{
  auto manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (!manager) {
    return false;
  }
  auto service = OpenServiceW(manager, kAppNameW, SERVICE_QUERY_STATUS);
  CloseServiceHandle(manager);
  if (!service) {
    return false;
  }
  SERVICE_STATUS_PROCESS status{};
  DWORD bytes = 0;
  const bool ok =
      QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE *>(&status), sizeof(status), &bytes);
  CloseServiceHandle(service);
  return ok && status.dwProcessId == pid && status.dwCurrentState == SERVICE_RUNNING;
}

bool startedByService(DWORD pid)
{
  const auto snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snapshot == INVALID_HANDLE_VALUE) {
    return false;
  }
  const auto close = qScopeGuard([snapshot] { CloseHandle(snapshot); });
  PROCESSENTRY32W entry{};
  entry.dwSize = sizeof(entry);
  for (BOOL ok = Process32FirstW(snapshot, &entry); ok; ok = Process32NextW(snapshot, &entry)) {
    if (entry.th32ProcessID == pid) {
      return serviceProcess(entry.th32ParentProcessID);
    }
  }
  return false;
}

} // namespace

bool trustedServiceSettings(const QString &path)
{
  PWSTR root = nullptr;
  if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &root))) {
    return false;
  }
  const auto directory = QDir::fromNativeSeparators(QString::fromWCharArray(root)) + "/" + kAppName;
  CoTaskMemFree(root);
  const auto expected = directory + "/" + kAppName + ".conf";
  return QDir::fromNativeSeparators(path) == expected && expected == Settings::SystemSettingFile &&
         protectedObject(directory, true) && protectedObject(expected, false);
}

bool privilegedProcess()
{
  BYTE sid[SECURITY_MAX_SID_SIZE];
  DWORD size = sizeof(sid);
  BOOL member = FALSE;
  return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &size) &&
         CheckTokenMembership(nullptr, sid, &member) && member;
}

bool privilegedClient(qintptr descriptor)
{
  // Windows impersonates the sender of the last message read on this pipe.
  if (!ImpersonateNamedPipeClient(reinterpret_cast<HANDLE>(descriptor))) {
    return false;
  }
  const bool allowed = privilegedProcess();
  if (!RevertToSelf()) {
    qFatal("Could not restore the service security context");
  }
  return allowed;
}

bool authorizedClient(qintptr descriptor, bool daemon)
{
  const auto pipe = reinterpret_cast<HANDLE>(descriptor);
  ULONG pid = 0;
  ULONG session = 0;
  DWORD current = 0;
  if (!GetNamedPipeClientProcessId(pipe, &pid) || !GetNamedPipeClientSessionId(pipe, &session) ||
      !ProcessIdToSessionId(GetCurrentProcessId(), &current) || !session || session == 0xffffffff) {
    return false;
  }
  return session == (daemon ? WTSGetActiveConsoleSessionId() : current) &&
         installedProcess(pid, QString(kAppId) + ".exe");
}

bool authorizedServer(qintptr descriptor, bool daemon, qint64 expectedPid)
{
  ULONG pid = 0;
  if (!GetNamedPipeServerProcessId(reinterpret_cast<HANDLE>(descriptor), &pid) || !pid) {
    return false;
  }
  if (daemon) {
    return serviceProcess(pid) && installedProcess(pid, QString(kDaemonBinName) + ".exe");
  }
  DWORD session = 0;
  DWORD current = 0;
  return (expectedPid ? pid == expectedPid : startedByService(pid)) && ProcessIdToSessionId(pid, &session) &&
         ProcessIdToSessionId(GetCurrentProcessId(), &current) && session == current &&
         installedProcess(pid, kCoreBinName);
}
#else
bool authorizedServer(qintptr descriptor, bool, qint64 expectedPid)
{
  const auto fd = static_cast<int>(descriptor);
#ifdef Q_OS_LINUX
  ucred peer{};
  socklen_t size = sizeof(peer);
  return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && size == sizeof(peer) && peer.uid == geteuid() &&
         (!expectedPid || peer.pid == expectedPid);
#else
  uid_t uid;
  gid_t gid;
  if (getpeereid(fd, &uid, &gid) != 0 || uid != geteuid()) {
    return false;
  }
#if defined(Q_OS_FREEBSD)
  xucred peer{};
  socklen_t size = sizeof(peer);
  return !expectedPid || (getsockopt(fd, 0, LOCAL_PEERCRED, &peer, &size) == 0 && peer.cr_version == XUCRED_VERSION &&
                          peer.cr_pid == expectedPid);
#elif defined(LOCAL_PEERPID)
  pid_t pid = 0;
  socklen_t size = sizeof(pid);
  return !expectedPid || (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0 && pid == expectedPid);
#else
  return !expectedPid;
#endif
#endif
}

bool authorizedClient(qintptr descriptor, bool daemon)
{
  return authorizedServer(descriptor, daemon, 0);
}
#endif

} // namespace deskflow::ipcSecurity
