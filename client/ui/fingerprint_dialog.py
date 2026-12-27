"""
Güvenlik kodu (açık anahtar parmak izi) karşılaştırma penceresi.

Kullanıcı kendi kodunu ve karşı tarafın kodunu görür; kodları sunucudan
BAĞIMSIZ bir kanalla (yüz yüze, telefonla) karşılaştırır. Eşleşiyorsa kişiyi
"doğrulandı" olarak işaretler. Kodlar eşleşmiyorsa sunucu araya girmiş
(ortadaki adam saldırısı) olabilir.
"""

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QDialog, QDialogButtonBox, QLabel, QMessageBox, QPushButton, QVBoxLayout,
)

from ..chat_session import TRUST_CHANGED, TRUST_VERIFIED, Peer


def _code_label(code: str, color: str = "#1a1a1a") -> QLabel:
    groups = code.split()
    lines = [" ".join(groups[i:i + 8]) for i in range(0, len(groups), 8)]
    label = QLabel("<br>".join(lines))
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    label.setStyleSheet(
        f"font-family: Consolas, 'Courier New', monospace; font-size: 12pt; color: {color};"
        "background: #f7f7f7; border: 1px solid #ddd; border-radius: 4px; padding: 8px;")
    return label


class FingerprintDialog(QDialog):
    """Kabul edilirse (exec() == Accepted) kişi doğrulandı olarak işaretlenmelidir."""

    def __init__(self, parent, own_name: str, own_code: str, peer: Peer,
                 pinned_code: str | None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"Güvenlik kodu – {peer.username}")
        self.setMinimumWidth(620)
        self.peer = peer
        layout = QVBoxLayout(self)

        if peer.trust == TRUST_CHANGED:
            warning = QLabel(
                f"<b>⛔ DİKKAT:</b> Sunucunun şu an verdiği <b>{peer.username}</b> anahtarı, "
                "daha önce kaydettiğiniz anahtardan <b>farklı</b>. Kötü niyetli bir sunucu "
                "araya girmiş olabilir (ortadaki adam saldırısı). Bu yüzden mesaj gönderme "
                "engellendi.")
            warning.setWordWrap(True)
            warning.setStyleSheet("color: #922b21; background: #fdecea; padding: 8px;")
            layout.addWidget(warning)
            layout.addWidget(QLabel(f"<b>Daha önce kaydedilen</b> {peer.username} kodu:"))
            layout.addWidget(_code_label(pinned_code or "-", "#1e8449"))
            layout.addWidget(QLabel(f"<b>Sunucunun şimdi verdiği</b> {peer.username} kodu:"))
            layout.addWidget(_code_label(peer.fingerprint, "#922b21"))
        else:
            info = QLabel(
                "Mesajlarınızın gerçekten karşı tarafa gittiğinden emin olmak için aşağıdaki "
                f"kodları <b>{peer.username}</b> ile sunucudan bağımsız bir yolla (yüz yüze, "
                "telefonla) karşılaştırın. Kodlar aynıysa araya giren kimse yoktur.")
            info.setWordWrap(True)
            layout.addWidget(info)
            layout.addWidget(QLabel(f"<b>{peer.username}</b> kişisinin kodu "
                                    "(onun ekranındaki 'Sizin kodunuz' ile aynı olmalı):"))
            layout.addWidget(_code_label(peer.fingerprint))

        layout.addWidget(QLabel(f"<b>Sizin kodunuz</b> ({own_name}):"))
        layout.addWidget(_code_label(own_code))

        explain = QLabel("Kod, açık RSA anahtarınızın SHA-256 özetidir (parmak izi).")
        explain.setObjectName("hint")
        layout.addWidget(explain)

        buttons = QDialogButtonBox()
        if peer.trust == TRUST_CHANGED:
            accept = QPushButton("Karşı tarafla konuştum, yeni anahtarı kabul et")
            accept.clicked.connect(self._confirm_new_key)
            buttons.addButton(accept, QDialogButtonBox.ButtonRole.ActionRole)
        elif peer.trust != TRUST_VERIFIED:
            accept = QPushButton("✔ Kodlar eşleşiyor – doğrulandı olarak işaretle")
            accept.clicked.connect(self.accept)
            buttons.addButton(accept, QDialogButtonBox.ButtonRole.AcceptRole)
        else:
            done = QLabel("✔ Bu kişi daha önce doğrulandı.")
            done.setStyleSheet("color: #1e8449;")
            layout.addWidget(done)
        close = buttons.addButton("Kapat", QDialogButtonBox.ButtonRole.RejectRole)
        close.clicked.connect(self.reject)
        layout.addWidget(buttons)

    def _confirm_new_key(self) -> None:
        answer = QMessageBox.warning(
            self, "Yeni anahtarı kabul et",
            f"Yalnızca {self.peer.username} ile sunucudan bağımsız bir yolla konuştuysanız ve "
            "yeni kodu doğruladıysanız devam edin.\n\nYeni anahtar kabul edilsin mi?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer == QMessageBox.StandardButton.Yes:
            self.accept()
