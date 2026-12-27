"""
Giriş ve kayıt ekranı.
"""

from PyQt6.QtCore import Qt, QThreadPool, pyqtSignal
from PyQt6.QtWidgets import (
    QFormLayout, QLabel, QLineEdit, QProgressBar, QPushButton, QTabWidget,
    QVBoxLayout, QWidget,
)

from ..api_client import ApiClient
from ..chat_session import ChatSession
from .worker import describe_error, run_task

MIN_PASSWORD_LENGTH = 6


class LoginPage(QWidget):
    """Giriş başarılı olunca `logged_in` sinyali ChatSession nesnesiyle yayınlanır."""

    logged_in = pyqtSignal(object)

    def __init__(self, server_url: str) -> None:
        super().__init__()
        self.server_url = server_url
        self.pool = QThreadPool.globalInstance()

        title = QLabel("🔐 KriptoChat")
        title.setObjectName("title")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        subtitle = QLabel("Uçtan uca şifreli mesajlaşma · AES-128 + RSA-2048 + HMAC-SHA256")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        subtitle.setObjectName("subtitle")

        # --- Giriş formu ---
        self.login_user = QLineEdit()
        self.login_pass = QLineEdit()
        self.login_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.login_button = QPushButton("Giriş Yap")
        self.login_button.clicked.connect(self._login)
        self.login_pass.returnPressed.connect(self._login)
        login_form = QFormLayout()
        login_form.addRow("Kullanıcı adı:", self.login_user)
        login_form.addRow("Parola:", self.login_pass)
        login_form.addRow(self.login_button)
        login_tab = QWidget()
        login_tab.setLayout(login_form)

        # --- Kayıt formu ---
        self.reg_user = QLineEdit()
        self.reg_pass = QLineEdit()
        self.reg_pass2 = QLineEdit()
        for field in (self.reg_pass, self.reg_pass2):
            field.setEchoMode(QLineEdit.EchoMode.Password)
        self.reg_button = QPushButton("Kayıt Ol")
        self.reg_button.clicked.connect(self._register)
        reg_form = QFormLayout()
        reg_form.addRow("Kullanıcı adı:", self.reg_user)
        reg_form.addRow("Parola:", self.reg_pass)
        reg_form.addRow("Parola (tekrar):", self.reg_pass2)
        reg_form.addRow(self.reg_button)
        reg_info = QLabel("Kayıtta RSA anahtar çiftiniz bu bilgisayarda üretilir. "
                          "Parolanız sunucuya hiçbir zaman gönderilmez.")
        reg_info.setWordWrap(True)
        reg_info.setObjectName("hint")
        reg_form.addRow(reg_info)
        reg_tab = QWidget()
        reg_tab.setLayout(reg_form)

        self.tabs = QTabWidget()
        self.tabs.addTab(login_tab, "Giriş")
        self.tabs.addTab(reg_tab, "Kayıt")

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)  # belirsiz (dönen) ilerleme çubuğu
        self.progress.setVisible(False)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.status.setAlignment(Qt.AlignmentFlag.AlignCenter)

        box = QWidget()
        box.setObjectName("loginBox")
        box.setFixedWidth(460)
        box_layout = QVBoxLayout(box)
        for w in (title, subtitle, self.tabs, self.progress, self.status):
            box_layout.addWidget(w)

        outer = QVBoxLayout(self)
        outer.addStretch()
        outer.addWidget(box, alignment=Qt.AlignmentFlag.AlignCenter)
        outer.addStretch()

    # --- yardımcılar ---------------------------------------------------------

    def _set_busy(self, busy: bool, message: str = "") -> None:
        self.progress.setVisible(busy)
        self.tabs.setEnabled(not busy)
        self.status.setStyleSheet("")
        self.status.setText(message)

    def _show_error(self, message: str) -> None:
        self._set_busy(False)
        self.status.setStyleSheet("color: #c0392b;")
        self.status.setText(message)

    def reset(self, message: str = "") -> None:
        """Çıkıştan sonra formu temizler."""
        self.login_pass.clear()
        self._set_busy(False, message)
        self.tabs.setCurrentIndex(0)

    # --- işlemler ------------------------------------------------------------

    def _login(self) -> None:
        username = self.login_user.text().strip()
        password = self.login_pass.text()
        if not username or not password:
            self._show_error("Kullanıcı adı ve parola gerekli.")
            return
        self._set_busy(True, "Giriş yapılıyor… Parola özeti hesaplanıyor (PBKDF2, 10.000 tekrar).")
        run_task(self.pool, ChatSession.login, ApiClient(self.server_url), username, password,
                 on_success=self._login_ok,
                 on_error=lambda exc: self._show_error(describe_error(exc)))

    def _login_ok(self, session: ChatSession) -> None:
        self.login_pass.clear()
        self._set_busy(False)
        self.logged_in.emit(session)

    def _register(self) -> None:
        username = self.reg_user.text().strip()
        password = self.reg_pass.text()
        if not username:
            self._show_error("Kullanıcı adı gerekli.")
            return
        if len(password) < MIN_PASSWORD_LENGTH:
            self._show_error(f"Parola en az {MIN_PASSWORD_LENGTH} karakter olmalı.")
            return
        if password != self.reg_pass2.text():
            self._show_error("Parolalar eşleşmiyor.")
            return
        self._set_busy(True, "Kayıt yapılıyor… RSA-2048 anahtar çifti üretiliyor ve parola özetleniyor.")
        run_task(self.pool, ChatSession.register, ApiClient(self.server_url), username, password,
                 on_success=lambda _: self._register_ok(username),
                 on_error=lambda exc: self._show_error(describe_error(exc)))

    def _register_ok(self, username: str) -> None:
        self.reg_pass.clear()
        self.reg_pass2.clear()
        self.reg_user.clear()
        self.login_user.setText(username)
        self.tabs.setCurrentIndex(0)
        self._set_busy(False, f"'{username}' kaydedildi. Şimdi giriş yapabilirsiniz.")
        self.status.setStyleSheet("color: #1e8449;")
        self.login_pass.setFocus()
