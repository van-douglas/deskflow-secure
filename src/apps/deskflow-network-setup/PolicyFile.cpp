// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "PolicyFile.h"

#include <QScopeGuard>
#include <fcntl.h>
#include <sys/acl.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

namespace deskflow::lan::setup {
namespace {

// Leave the file owned by root. Grant only this numeric account read access,
// including on machines where the user's primary group is shared.
bool grantRead(int fd, uid_t uid)
{
  auto acl = acl_from_text("u::rw-,g::---,m::r--,o::---");
  if (!acl)
    return false;
  const auto release = qScopeGuard([&] { acl_free(acl); });
  acl_entry_t entry;
  acl_permset_t perms;
  return acl_create_entry(&acl, &entry) == 0 && acl_set_tag_type(entry, ACL_USER) == 0 &&
         acl_set_qualifier(entry, &uid) == 0 && acl_get_permset(entry, &perms) == 0 && acl_clear_perms(perms) == 0 &&
         acl_add_perm(perms, ACL_READ) == 0 && acl_set_permset(entry, perms) == 0 && acl_valid(acl) == 0 &&
         acl_set_fd(fd, acl) == 0;
}

bool matches(int dir, uid_t uid, const QByteArray &expected)
{
  struct stat info{};
  if (fstatat(dir, Policy::fileName(uid).constData(), &info, AT_SYMLINK_NOFOLLOW) != 0)
    return errno == ENOENT && expected.isEmpty();
  if (expected.isEmpty() || !S_ISREG(info.st_mode) || info.st_nlink != 1)
    return false;
  const auto current = Policy::readAt(dir, uid);
  return current && current->revision() == expected;
}

} // namespace

std::optional<Policy> validate(const QByteArray &request)
{
  const auto policy = Policy::parse(request);
  if (!policy || !supported(policy->device) || policy->serialize() != request ||
      policy->incoming.isEmpty() == policy->outgoing.isEmpty() || !policy->onLink())
    return {};
  return policy;
}

// Called only after Polkit authorizes the system bus sender. No path, group
// or target account is supplied by the caller.
Result install(uid_t uid, const Policy &policy, const QByteArray &expected)
{
  if (geteuid() != 0 || uid == static_cast<uid_t>(-1))
    return Result::Denied;
  if (mkdir("/etc/deskflow", 0755) < 0 && errno != EEXIST)
    return Result::WriteFailed;
  const int dir = open("/etc/deskflow", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (dir < 0)
    return Result::WriteFailed;
  const auto closeDir = qScopeGuard([dir] { close(dir); });
  struct stat st{};
  if (fstat(dir, &st) != 0 || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) ||
      flock(dir, LOCK_EX | LOCK_NB) != 0)
    return Result::WriteFailed;
  if (!matches(dir, uid, expected))
    return Result::Changed;

  quint64 nonce;
  if (getrandom(&nonce, sizeof(nonce), 0) != sizeof(nonce))
    return Result::WriteFailed;
  const auto temp = ".setup-" + QByteArray::number(nonce, 16);
  const int fd = openat(dir, temp.constData(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600);
  if (fd < 0)
    return Result::WriteFailed;
  const auto closeFile = qScopeGuard([fd] { close(fd); });
  auto cleanup = qScopeGuard([&] { unlinkat(dir, temp.constData(), 0); });
  const auto data = policy.serialize();
  if (write(fd, data.constData(), data.size()) != data.size() || !grantRead(fd, uid) || fsync(fd) != 0)
    return Result::WriteFailed;
  if (!policy.onLink())
    return Result::Invalid;
  if (!matches(dir, uid, expected))
    return Result::Changed;
  const auto name = Policy::fileName(uid);
  if (renameat2(dir, temp.constData(), dir, name.constData(), expected.isEmpty() ? RENAME_NOREPLACE : 0) != 0)
    return Result::WriteFailed;
  cleanup.dismiss();
  // The rename has committed. Never report a failed installation after this point.
  fsync(dir);
  return Result::Saved;
}

} // namespace deskflow::lan::setup
