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

// Only internal callers derive names, data and the target UID. Serialize
// changes and recheck the revision before publishing the replacement.
template <class Check>
static Result
replaceFile(uid_t uid, const QByteArray &name, const QByteArray &data, const QByteArray &expected, Check check)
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
  if (const auto result = check(dir); result != Result::Saved)
    return result;

  quint64 nonce;
  if (getrandom(&nonce, sizeof(nonce), 0) != sizeof(nonce))
    return Result::WriteFailed;
  const auto temp = ".setup-" + QByteArray::number(nonce, 16);
  const int fd = openat(dir, temp.constData(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600);
  if (fd < 0)
    return Result::WriteFailed;
  const auto closeFile = qScopeGuard([fd] { close(fd); });
  auto cleanup = qScopeGuard([&] { unlinkat(dir, temp.constData(), 0); });
  if (write(fd, data.constData(), data.size()) != data.size() || !grantRead(fd, uid) || fsync(fd) != 0)
    return Result::WriteFailed;
  if (const auto result = check(dir); result != Result::Saved)
    return result;
  if (renameat2(dir, temp.constData(), dir, name.constData(), expected.isEmpty() ? RENAME_NOREPLACE : 0) != 0)
    return Result::WriteFailed;
  cleanup.dismiss();
  // The rename has committed. Never report a failed installation after this point.
  fsync(dir);
  return Result::Saved;
}

// Called only after Polkit authorizes the system bus sender. No path, group
// or target account is supplied by the caller.
Result install(uid_t uid, const Policy &policy, const QByteArray &expected)
{
  return replaceFile(uid, Policy::fileName(uid), policy.serialize(), expected, [&](int dir) {
    if (!policy.onLink())
      return Result::Invalid;
    return matches(dir, uid, expected) ? Result::Saved : Result::Changed;
  });
}

Result PairingChange::prepare(uid_t uid, PeerTrust &updated, QString &prompt) const
{
  prompt.clear();
  if (!updated.readSystem(clients, uid))
    return Result::WriteFailed;
  if (updated.revision() != expected)
    return Result::Changed;

  const auto *old = updated.lookup(digest, {});
  if (grant.identity.empty()) {
    if (grant.keyboard || grant.clipboard || !updated.revoke(digest))
      return Result::Invalid;
    return Result::Saved;
  }
  const auto name = QString::fromStdString(grant.identity);
  if (!PeerTrust::validIdentity(clients, name) || (old && old->identity != grant.identity))
    return Result::Invalid;

  if (old && old->keyboard == grant.keyboard && old->clipboard == grant.clipboard)
    return Result::Invalid;
  const bool increase = !old || (grant.keyboard && !old->keyboard) || (grant.clipboard && !old->clipboard);
  updated.revoke(digest);
  if (!updated.pair(digest, grant) || updated.peers().size() > 128)
    return Result::Invalid;
  if (increase) {
    prompt = QStringLiteral(
                 "Grant Deskflow access for user %1?\n%2 %3\nVerify this code on the other computer: %4\n"
                 "Mouse: allowed   Keyboard: %5   Clipboard: %6"
    )
                 .arg(uid)
                 .arg(
                     clients ? "Client" : "Server", name,
                     PeerTrust::verificationCode(QByteArray::fromHex(digest.toLatin1())),
                     grant.keyboard ? "allowed" : "blocked", grant.clipboard ? "allowed" : "blocked"
                 );
  }
  return increase ? Result::NeedsApproval : Result::Saved;
}

Result PairingChange::commit(uid_t uid, const PeerTrust &updated) const
{
  return replaceFile(uid, PeerTrust::fileName(clients, uid), updated.serialize(), expected, [&](int) {
    PeerTrust current;
    if (!current.readSystem(clients, uid))
      return Result::WriteFailed;
    return current.revision() == expected ? Result::Saved : Result::Changed;
  });
}

} // namespace deskflow::lan::setup
