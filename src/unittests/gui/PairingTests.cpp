// SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
// SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception

#include "PairingTests.h"

#include "gui/dialogs/FingerprintDialog.h"
#include "net/PeerTrust.h"

#include <QCheckBox>
#include <QLineEdit>
#include <QPushButton>

void PairingTests::requireCodeAndIdentity()
{
  const Fingerprint local{QCryptographicHash::Sha256, QByteArray(32, 'a')};
  const Fingerprint remote{QCryptographicHash::Sha256, QByteArray(32, 'b')};
  for (auto mode : {FingerprintDialogMode::Server, FingerprintDialogMode::Client}) {
    const bool server = mode == FingerprintDialogMode::Server;
    FingerprintDialog dialog(nullptr, local, mode, remote, server ? "" : "[host]:24800");
    auto *box = dialog.findChild<QDialogButtonBox *>();
    QVERIFY(box);
    QAbstractButton *pair = nullptr;
    for (auto *button : box->buttons()) {
      if (box->buttonRole(button) == QDialogButtonBox::AcceptRole) {
        pair = button;
      }
    }
    QVERIFY(pair && !pair->isEnabled());
    auto fields = dialog.findChildren<QLineEdit *>();
    QCOMPARE(fields.size(), 2);
    auto *code = fields[0];
    auto *identity = fields[1];
    QCOMPARE(identity->isReadOnly(), !server);
    code->setText(deskflow::PeerTrust::verificationCode(local.data));
    QVERIFY(!pair->isEnabled());
    code->setText(deskflow::PeerTrust::verificationCode(remote.data));
    if (server) {
      QVERIFY(!pair->isEnabled());
      identity->setText("invalid name");
      QVERIFY(!pair->isEnabled());
      identity->setText("laptop");
    }
    QVERIFY(pair->isEnabled());
    auto grants = dialog.findChildren<QCheckBox *>();
    QCOMPARE(grants.size(), 2);
    QVERIFY(!grants[0]->isChecked() && !grants[1]->isChecked());
    grants[0]->setChecked(true);
    pair->click();
    QCOMPARE(dialog.result(), QDialog::Accepted);
    QVERIFY(dialog.permissions().keyboard && !dialog.permissions().clipboard);
    QCOMPARE(dialog.permissions().identity, server ? "laptop" : "[host]:24800");
  }
}

QTEST_MAIN(PairingTests)
