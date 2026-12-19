// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "IdentityProvider.h"

#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>

#include <array>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <new>
#include <sys/socket.h>
#include <unistd.h>

namespace deskflow::identity {
namespace {

// This provider adapts EVP_DigestSign to the system signer's private channel.
// The default provider still implements key exchange and all verification.
struct Key
{
  std::array<unsigned char, 32> pub{};
  int fd = -1;
  ~Key()
  {
    if (fd >= 0)
      close(fd);
  }
};
constexpr auto channelParam = "deskflow-channel";

void *newKey(void *)
{
  return new (std::nothrow) Key;
}
void freeKey(void *p)
{
  delete static_cast<Key *>(p);
}

const OSSL_PARAM *importTypes(int)
{
  static const OSSL_PARAM types[] = {
      OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0), OSSL_PARAM_int(channelParam, nullptr),
      OSSL_PARAM_END
  };
  return types;
}

int importKey(void *data, int selection, const OSSL_PARAM params[])
{
  auto &key = *static_cast<Key *>(data);
  const auto *pub = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
  if (!pub || pub->data_type != OSSL_PARAM_OCTET_STRING || !pub->data || pub->data_size != key.pub.size() ||
      key.fd >= 0)
    return 0;
  if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
    int fd = -1;
    const auto *channel = OSSL_PARAM_locate_const(params, channelParam);
    if (!channel || !OSSL_PARAM_get_int(channel, &fd) || fd < 0 || (key.fd = fcntl(fd, F_DUPFD_CLOEXEC, 3)) < 0)
      return 0;
  }
  memcpy(key.pub.data(), pub->data, key.pub.size());
  return 1;
}

const OSSL_PARAM *exportTypes(int selection)
{
  static const OSSL_PARAM types[] = {OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0), OSSL_PARAM_END};
  return (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) ? nullptr : types;
}

int exportKey(void *data, int selection, OSSL_CALLBACK *cb, void *arg)
{
  if (!exportTypes(selection) || !(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY))
    return 0;
  auto &key = *static_cast<Key *>(data);
  OSSL_PARAM params[] = {
      OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, key.pub.data(), key.pub.size()), OSSL_PARAM_END
  };
  return cb(params, arg);
}

int hasKey(const void *data, int selection)
{
  return !(selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) || static_cast<const Key *>(data)->fd >= 0;
}

int matchKey(const void *a, const void *b, int selection)
{
  return !(selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) &&
         static_cast<const Key *>(a)->pub == static_cast<const Key *>(b)->pub;
}

const OSSL_PARAM *gettable(void *)
{
  static const OSSL_PARAM types[] = {
      OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, nullptr),
      OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, nullptr),
      OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, nullptr),
      OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, nullptr, 0),
      OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0),
      OSSL_PARAM_END
  };
  return types;
}

int getParams(void *data, OSSL_PARAM params[])
{
  const auto &pub = static_cast<Key *>(data)->pub;
  auto set = [&](const char *name, int value) {
    auto *p = OSSL_PARAM_locate(params, name);
    return !p || OSSL_PARAM_set_int(p, value);
  };
  auto *digest = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST);
  auto *key = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
  return set(OSSL_PKEY_PARAM_BITS, 256) && set(OSSL_PKEY_PARAM_SECURITY_BITS, 128) &&
         set(OSSL_PKEY_PARAM_MAX_SIZE, 64) && (!digest || OSSL_PARAM_set_utf8_string(digest, "")) &&
         (!key || OSSL_PARAM_set_octet_string(key, pub.data(), pub.size()));
}

const char *operationName(int op)
{
  return op == OSSL_OP_SIGNATURE ? "Deskflow-Ed25519" : nullptr;
}

struct SignContext
{
  Key *key = nullptr;
};
void *newSign(void *, const char *)
{
  return new (std::nothrow) SignContext;
}
void freeSign(void *ctx)
{
  delete static_cast<SignContext *>(ctx);
}
int initSign(void *ctx, const char *digest, void *data, const OSSL_PARAM *)
{
  if (!data || (digest && *digest) || static_cast<Key *>(data)->fd < 0)
    return 0;
  static_cast<SignContext *>(ctx)->key = static_cast<Key *>(data);
  return 1;
}

int sign(void *ctx, unsigned char *signature, size_t *size, size_t capacity, const unsigned char *message, size_t len)
{
  auto *key = static_cast<SignContext *>(ctx)->key;
  if (!key || !size)
    return 0;
  *size = 64;
  if (!signature)
    return 1;
  if (!message || len > 160 || capacity < *size)
    return 0;
  // All TLS contexts in one core share one ordered request/reply channel.
  static std::mutex lock;
  std::scoped_lock guard(lock);
  if (send(key->fd, message, len, MSG_NOSIGNAL) != static_cast<ssize_t>(len) ||
      recv(key->fd, signature, *size, MSG_TRUNC) != static_cast<ssize_t>(*size)) {
    shutdown(key->fd, SHUT_RDWR);
    return 0;
  }
  return 1;
}

#define OP(id, fn) {OSSL_FUNC_##id, reinterpret_cast<void (*)(void)>(fn)}
const OSSL_ALGORITHM *query(void *, int operation, int *noCache)
{
  static const OSSL_DISPATCH keys[] = {
      OP(KEYMGMT_NEW, newKey),
      OP(KEYMGMT_FREE, freeKey),
      OP(KEYMGMT_HAS, hasKey),
      OP(KEYMGMT_IMPORT, importKey),
      OP(KEYMGMT_IMPORT_TYPES, importTypes),
      OP(KEYMGMT_EXPORT, exportKey),
      OP(KEYMGMT_EXPORT_TYPES, exportTypes),
      OP(KEYMGMT_GET_PARAMS, getParams),
      OP(KEYMGMT_GETTABLE_PARAMS, gettable),
      OP(KEYMGMT_QUERY_OPERATION_NAME, operationName),
      OP(KEYMGMT_MATCH, matchKey),
      OSSL_DISPATCH_END
  };
  static const OSSL_DISPATCH signing[] = {
      OP(SIGNATURE_NEWCTX, newSign), OP(SIGNATURE_FREECTX, freeSign), OP(SIGNATURE_DIGEST_SIGN_INIT, initSign),
      OP(SIGNATURE_DIGEST_SIGN, sign), OSSL_DISPATCH_END
  };
  static const OSSL_ALGORITHM keyAlgs[] = {
      {"ED25519:1.3.101.112", "provider=deskflow", keys, "Deskflow public key"}, {nullptr, nullptr, nullptr, nullptr}
  };
  static const OSSL_ALGORITHM signAlgs[] = {
      {"Deskflow-Ed25519", "provider=deskflow", signing, "Deskflow TLS signer"}, {nullptr, nullptr, nullptr, nullptr}
  };
  *noCache = 0;
  return operation == OSSL_OP_KEYMGMT ? keyAlgs : operation == OSSL_OP_SIGNATURE ? signAlgs : nullptr;
}

int initialize(const OSSL_CORE_HANDLE *, const OSSL_DISPATCH *, const OSSL_DISPATCH **out, void **ctx)
{
  static const OSSL_DISPATCH functions[] = {OP(PROVIDER_QUERY_OPERATION, query), OSSL_DISPATCH_END};
  *out = functions;
  *ctx = nullptr;
  return 1;
}
#undef OP
} // namespace

bool attach(SSL_CTX *context, X509 *certificate, int channel)
{
  // Keep the adapter out of the default provider search used by peer
  // verification and key generation. Only the opaque key uses this context.
  static const std::unique_ptr<OSSL_LIB_CTX, decltype(&OSSL_LIB_CTX_free)> library(
      OSSL_LIB_CTX_new(), OSSL_LIB_CTX_free
  );
  static const std::unique_ptr<OSSL_PROVIDER, decltype(&OSSL_PROVIDER_unload)> loaded(
      library && OSSL_PROVIDER_add_builtin(library.get(), "deskflow", initialize) == 1
          ? OSSL_PROVIDER_try_load(library.get(), "deskflow", 1)
          : nullptr,
      OSSL_PROVIDER_unload
  );
  if (!loaded || !context || !certificate || channel < 0)
    return false;
  unsigned char pub[32];
  size_t size = sizeof(pub);
  if (EVP_PKEY_get_raw_public_key(X509_get0_pubkey(certificate), pub, &size) != 1 || size != sizeof(pub))
    return false;
  OSSL_PARAM params[] = {
      OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub, size), OSSL_PARAM_int(channelParam, &channel),
      OSSL_PARAM_END
  };
  auto *keyContext = EVP_PKEY_CTX_new_from_name(library.get(), "ED25519", "provider=deskflow");
  EVP_PKEY *key = nullptr;
  const bool ok = keyContext && EVP_PKEY_fromdata_init(keyContext) == 1 &&
                  EVP_PKEY_fromdata(keyContext, &key, EVP_PKEY_KEYPAIR, params) == 1 &&
                  SSL_CTX_use_certificate(context, certificate) == 1 && SSL_CTX_use_PrivateKey(context, key) == 1 &&
                  SSL_CTX_check_private_key(context) == 1;
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(keyContext);
  return ok;
}

} // namespace deskflow::identity
