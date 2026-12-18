// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#ifdef DESKFLOW_LIBSECRET
#include <libsecret/secret.h>
#endif

#include "IdentityStore.h"

#ifdef Q_OS_WIN
#include <windows.h>
#include <wincred.h>
#elif defined(Q_OS_MACOS)
#include <Security/Security.h>
#endif

namespace deskflow::identityStore {

#ifdef DESKFLOW_LIBSECRET
static const SecretSchema schema = {
    "org.deskflow.Identity",
    SECRET_SCHEMA_NONE,
    {{"certificate", SECRET_SCHEMA_ATTRIBUTE_STRING}, {nullptr, SECRET_SCHEMA_ATTRIBUTE_STRING}}
};
#elif defined(Q_OS_MACOS)
static CFMutableDictionaryRef keyQuery(const QByteArray &account)
{
  auto query = CFDictionaryCreateMutable(nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  auto name = CFStringCreateWithCString(nullptr, account.constData(), kCFStringEncodingASCII);
  CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
  CFDictionarySetValue(query, kSecAttrService, CFSTR("org.deskflow.Identity"));
  CFDictionarySetValue(query, kSecAttrAccount, name);
  CFRelease(name);
  return query;
}
#endif

bool save(const QByteArray &account, const QByteArray &pem)
{
#ifdef DESKFLOW_LIBSECRET
  return secret_password_store_sync(
      &schema, SECRET_COLLECTION_DEFAULT, "Deskflow Ed25519 identity", pem.constData(), nullptr, nullptr, "certificate",
      account.constData(), nullptr
  );
#elif defined(Q_OS_WIN)
  auto target = QByteArray("Deskflow/") + account;
  CREDENTIALA credential{};
  credential.Type = CRED_TYPE_GENERIC;
  credential.TargetName = target.data();
  credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
  credential.CredentialBlobSize = static_cast<DWORD>(pem.size());
  credential.CredentialBlob = reinterpret_cast<LPBYTE>(const_cast<char *>(pem.constData()));
  return CredWriteA(&credential, 0);
#elif defined(Q_OS_MACOS)
  auto query = keyQuery(account);
  auto data = CFDataCreate(nullptr, reinterpret_cast<const UInt8 *>(pem.constData()), pem.size());
  CFDictionarySetValue(query, kSecValueData, data);
  const auto status = SecItemAdd(query, nullptr);
  CFRelease(data);
  CFRelease(query);
  return status == errSecSuccess;
#else
  Q_UNUSED(account)
  Q_UNUSED(pem)
  return false;
#endif
}

QByteArray read(const QByteArray &account)
{
  QByteArray result;
#ifdef DESKFLOW_LIBSECRET
  if (auto *secret =
          secret_password_lookup_sync(&schema, nullptr, nullptr, "certificate", account.constData(), nullptr)) {
    result = QByteArray(secret);
    secret_password_free(secret);
  }
#elif defined(Q_OS_WIN)
  PCREDENTIALA credential = nullptr;
  if (CredReadA((QByteArray("Deskflow/") + account).constData(), CRED_TYPE_GENERIC, 0, &credential)) {
    result = QByteArray(reinterpret_cast<const char *>(credential->CredentialBlob), credential->CredentialBlobSize);
    SecureZeroMemory(credential->CredentialBlob, credential->CredentialBlobSize);
    CredFree(credential);
  }
#elif defined(Q_OS_MACOS)
  auto query = keyQuery(account);
  CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
  CFTypeRef item = nullptr;
  if (SecItemCopyMatching(query, &item) == errSecSuccess) {
    auto data = static_cast<CFDataRef>(item);
    result = QByteArray(reinterpret_cast<const char *>(CFDataGetBytePtr(data)), CFDataGetLength(data));
    CFRelease(item);
  }
  CFRelease(query);
#else
  Q_UNUSED(account)
#endif
  return result;
}

} // namespace deskflow::identityStore
