/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "FingerprintDialog.h"

#include "widgets/FingerprintPreview.h"

#include "net/PeerTrust.h"
#include <QCheckBox>
#include <QFont>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRegularExpressionValidator>
#include <QVBoxLayout>

FingerprintDialog::FingerprintDialog(
    QWidget *parent, const Fingerprint &localFingerprint, FingerprintDialogMode mode,
    const Fingerprint &remoteFingerprint, const QString &endpoint
)
    : QDialog(parent),
      m_lblHeader{new QLabel(this)},
      m_lblFooter{new QLabel(this)},
      m_buttonBox{new QDialogButtonBox(QDialogButtonBox::Help, this)}
{
  setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Maximum);
  m_lblHeader->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);

  const bool localMode = mode == FingerprintDialogMode::Local;
  const bool isServer = mode == FingerprintDialogMode::Server;

  auto layout = new QVBoxLayout();
  layout->addWidget(m_lblHeader);
  layout->addSpacerItem(new QSpacerItem(0, 10, QSizePolicy::Fixed, QSizePolicy::Fixed));
  layout->addLayout(
      localMode ? makeLocalLayout(localFingerprint) : makeCompareLayout(localFingerprint, isServer, remoteFingerprint)
  );
  auto *codeLabel = new QLabel(
      tr("This machine’s verification code  %1").arg(deskflow::PeerTrust::verificationCode(localFingerprint.data)), this
  );
  codeLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
  layout->addWidget(codeLabel);
  layout->addWidget(m_lblFooter);
  layout->addWidget(m_buttonBox);
  setLayout(layout);

  if (localMode) {
    setWindowTitle(tr("Local Fingerprints"));
    setWindowIcon(QIcon::fromTheme("fingerprint"));

    m_lblHeader->setText(tr("Local computer's fingerprint"));

    m_buttonBox->addButton(QDialogButtonBox::Ok);
    connect(m_buttonBox->button(QDialogButtonBox::Ok), &QPushButton::clicked, this, &QDialog::accept);

  } else {
    setWindowIcon(QIcon::fromTheme("question"));
    m_lblHeader->setAlignment(Qt::AlignHCenter);
    m_lblFooter->setAlignment(Qt::AlignHCenter);

    setWindowTitle(isServer ? tr("Pair client") : tr("Pair server"));
    m_lblHeader->setText(tr("Check both fingerprints directly on the other machine."));
    m_lblFooter->setText(tr("Enter the other machine’s 20-character verification code."));
    auto *code = new QLineEdit(this);
    code->setMaxLength(20);
    layout->insertWidget(layout->count() - 1, code);
    auto *identity = new QLineEdit(endpoint, this);
    identity->setReadOnly(!isServer);
    if (isServer) {
      identity->setPlaceholderText(tr("Exact Deskflow name of the client"));
      identity->setValidator(new QRegularExpressionValidator(QRegularExpression("[a-zA-Z0-9_.-]{1,255}"), identity));
    }
    layout->insertWidget(layout->count() - 1, identity);
    auto *keyboard =
        new QCheckBox(isServer ? tr("Send keystrokes to this client") : tr("Accept keystrokes from this server"), this);
    auto *clipboard = new QCheckBox(tr("Allow clipboard sharing with this machine"), this);
    layout->insertWidget(layout->count() - 1, keyboard);
    layout->insertWidget(layout->count() - 1, clipboard);

    auto *pair = m_buttonBox->addButton(tr("Pair"), QDialogButtonBox::AcceptRole);
    pair->setEnabled(false);
    const auto expected = deskflow::PeerTrust::verificationCode(remoteFingerprint.data);
    auto validate = [=] {
      pair->setEnabled(
          !expected.isEmpty() && code->text().toUpper() == expected && !identity->text().isEmpty() &&
          identity->hasAcceptableInput()
      );
    };
    connect(identity, &QLineEdit::textChanged, this, validate);
    connect(code, &QLineEdit::textChanged, this, validate);
    connect(m_buttonBox->addButton(QDialogButtonBox::Cancel), &QPushButton::clicked, this, &QDialog::reject);
    connect(pair, &QPushButton::clicked, this, [=, this] {
      m_permissions = {identity->text().toStdString(), keyboard->isChecked(), clipboard->isChecked()};
      accept();
    });
    code->setFocus();
  }

  updateModeButton(false);
  m_buttonBox->button(QDialogButtonBox::Help)->setCheckable(true);
  m_buttonBox->button(QDialogButtonBox::Help)->setIcon(QIcon());
  connect(
      m_buttonBox->button(QDialogButtonBox::Help), &QPushButton::toggled, this, &FingerprintDialog::togglePreviewMode
  );

  adjustSize();
  setFixedSize(size());
}

QLayout *FingerprintDialog::makeLocalLayout(const Fingerprint &localFingerprint)
{
  m_localPreview = new FingerprintPreview(this, localFingerprint);

  auto layout = new QVBoxLayout();
  layout->addWidget(m_localPreview, 0, Qt::AlignTop | Qt::AlignHCenter);
  return layout;
}

QLayout *FingerprintDialog::makeCompareLayout(
    const Fingerprint &localFingerprint, bool isServer, const Fingerprint &remoteFingerprint
)
{
  const auto serverText = tr("Server Fingerprint");
  const auto clientText = tr("Client Fingerprint");

  m_localPreview = new FingerprintPreview(this, localFingerprint, isServer ? serverText : clientText, false);
  m_remotePreview = new FingerprintPreview(this, remoteFingerprint, isServer ? clientText : serverText, false);

  auto fpLayout = new QHBoxLayout();
  fpLayout->setAlignment(Qt::AlignTop);
  if (isServer) {
    fpLayout->addWidget(m_localPreview, 0, Qt::AlignHCenter);
    fpLayout->addWidget(m_remotePreview, 0, Qt::AlignHCenter);
  } else {
    fpLayout->addWidget(m_remotePreview, 0, Qt::AlignHCenter);
    fpLayout->addWidget(m_localPreview, 0, Qt::AlignHCenter);
  }
  return fpLayout;
}

void FingerprintDialog::togglePreviewMode(bool hashMode)
{
  m_localPreview->toggleMode(hashMode);
  if (m_remotePreview)
    m_remotePreview->toggleMode(hashMode);
  updateModeButton(hashMode);
}

void FingerprintDialog::updateModeButton(bool hashMode) const
{
  const auto text = hashMode ? tr("Show image") : tr("Show hash");
  const auto toolTip = hashMode ? tr("Display the fingerprint as an image") : tr("Display the fingerprint as a hash");
  m_buttonBox->button(QDialogButtonBox::Help)->setText(text);
  m_buttonBox->button(QDialogButtonBox::Help)->setToolTip(toolTip);
}
