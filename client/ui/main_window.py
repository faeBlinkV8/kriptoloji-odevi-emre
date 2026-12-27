"""
Ana pencere: giriş ekranı ile sohbet ekranı arasında geçiş yapar
(tek pencere, çıkış yapıp başka kullanıcıyla giriş).
"""

from PyQt6.QtWidgets import QMainWindow, QStackedWidget

from ..chat_session import ChatSession
from .chat_page import ChatPage
from .login_page import LoginPage

STYLE = """
QWidget { font-family: 'Segoe UI'; font-size: 10.5pt; }
QLabel#title { font-size: 22pt; font-weight: 600; }
QLabel#subtitle, QLabel#hint { color: #666; }
QLabel#convTitle { font-size: 12pt; }
QLabel#userLabel { font-size: 12pt; }
QWidget#loginBox { background: #ffffff; border: 1px solid #dcdcdc; border-radius: 8px; }
QPushButton { padding: 6px 14px; }
QListWidget::item { padding: 4px; }
"""


class MainWindow(QMainWindow):

    def __init__(self, server_url: str) -> None:
        super().__init__()
        self.setWindowTitle("KriptoChat – Uçtan Uca Şifreli Mesajlaşma")
        self.resize(1150, 720)
        self.setStyleSheet(STYLE)

        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)

        self.login_page = LoginPage(server_url)
        self.login_page.logged_in.connect(self.show_chat)
        self.stack.addWidget(self.login_page)
        self.chat_page: ChatPage | None = None
        self.statusBar().showMessage(f"Sunucu: {server_url}")

    def show_chat(self, session: ChatSession) -> None:
        self.chat_page = ChatPage(session)
        self.chat_page.logged_out.connect(self.show_login)
        self.stack.addWidget(self.chat_page)
        self.stack.setCurrentWidget(self.chat_page)
        self.setWindowTitle(f"KriptoChat – {session.username}")

    def show_login(self, message: str = "") -> None:
        if self.chat_page is not None:
            self.stack.removeWidget(self.chat_page)
            self.chat_page.deleteLater()
            self.chat_page = None
        self.login_page.reset(message)
        self.stack.setCurrentWidget(self.login_page)
        self.setWindowTitle("KriptoChat – Uçtan Uca Şifreli Mesajlaşma")

    def closeEvent(self, event) -> None:
        if self.chat_page is not None:
            self.chat_page.shutdown()
        super().closeEvent(event)
