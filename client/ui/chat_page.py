"""
Sohbet ekranı.

İki sekme:
    Sohbet      → kişi listesi + seçili kişiyle konuşma (çözülmüş mesajlar)
                  + güvenlik çubuğu: kişinin kimliği doğrulandı mı, anahtarı değişti mi
    Tüm Trafik  → sunucudaki TÜM mesajlar. Kullanıcının tarafı olmadığı
                  konuşmalar yalnızca şifreli görünür (Kriter 2 – izolasyon).

Yeni mesajlar 2 saniyede bir arka planda sorgulanır. Ağ ve şifreleme
işlemleri tek iş parçacıklı bir havuzda sırayla çalışır; böylece oturum
nesnesine aynı anda iki iş parçacığından erişilmez.
"""

from datetime import datetime

from PyQt6.QtCore import Qt, QThreadPool, QTimer, pyqtSignal
from PyQt6.QtGui import QBrush, QColor
from PyQt6.QtWidgets import (
    QAbstractItemView, QCheckBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QPushButton, QSplitter, QTableWidget,
    QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget,
)

from ..api_client import ApiError
from ..chat_session import (TRUST_CHANGED, TRUST_VERIFIED, ChatMessage, ChatSession, Peer,
                            SecurityError, TrafficEntry)
from .fingerprint_dialog import FingerprintDialog
from .worker import describe_error, run_task

POLL_INTERVAL_MS = 2000
CIPHER_PREVIEW_HEX = 64

COLOR_READABLE = QColor("#e8f8ef")   # anahtarı olan (okunabilir) satır
COLOR_LOCKED = QColor("#fdecea")     # anahtarı olmayan (yalnızca şifreli) satır
COLOR_MINE = QColor("#1f4e79")

PEER_ROLE = Qt.ItemDataRole.UserRole  # liste öğesinde kullanıcı adı saklanır
TRUST_ICONS = {TRUST_VERIFIED: "✔ ", TRUST_CHANGED: "⛔ "}

SECURITY_STYLES = {
    "ok": "color: #1e8449; background: #e8f8ef;",
    "warn": "color: #7d5a00; background: #fff6d5;",
    "danger": "color: #922b21; background: #fdecea; font-weight: 600;",
}


def _format_time(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%H:%M:%S")
    except ValueError:
        return iso


class ChatPage(QWidget):
    """Çıkış yapılınca ya da oturum düşünce `logged_out` sinyali (mesaj) yayınlanır."""

    logged_out = pyqtSignal(str)

    def __init__(self, session: ChatSession) -> None:
        super().__init__()
        self.session = session
        self.pool = QThreadPool()
        self.pool.setMaxThreadCount(1)  # oturum işlemleri sırayla çalışsın

        self.peers: dict[str, Peer] = {}
        self.current_peer: Peer | None = None
        self.security_problem: str | None = None
        self.messages: list[ChatMessage] = []
        self.last_message_id = 0
        self.last_traffic_id = 0
        self._polling = False
        self._closing = False

        self._build_ui()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(POLL_INTERVAL_MS)
        self.poll()

    # =======================================================================
    # Arayüzün kurulması
    # =======================================================================

    def _build_ui(self) -> None:
        # --- Üst çubuk ---
        user_label = QLabel(f"Giriş yapan: <b>{self.session.username}</b>")
        user_label.setObjectName("userLabel")
        info = QLabel("Mesajlar bu bilgisayarda şifrelenir; sunucu yalnızca şifreli veri görür.")
        info.setObjectName("hint")
        logout_button = QPushButton("Çıkış Yap")
        logout_button.clicked.connect(self.logout)
        top = QHBoxLayout()
        top.addWidget(user_label)
        top.addSpacing(16)
        top.addWidget(info)
        top.addStretch()
        top.addWidget(logout_button)

        # --- Sohbet sekmesi ---
        self.peer_list = QListWidget()
        self.peer_list.currentItemChanged.connect(
            lambda item, _prev: self._select_peer(item.data(PEER_ROLE) if item else ""))
        left = QVBoxLayout()
        left.addWidget(QLabel("<b>Kişiler</b>"))
        left.addWidget(self.peer_list)
        left_widget = QWidget()
        left_widget.setLayout(left)

        self.conv_title = QLabel("Sohbet etmek için soldan bir kişi seçin.")
        self.conv_title.setObjectName("convTitle")
        self.show_cipher = QCheckBox("Şifreli hallerini de göster")
        self.show_cipher.toggled.connect(self._render_messages)
        header = QHBoxLayout()
        header.addWidget(self.conv_title)
        header.addStretch()
        header.addWidget(self.show_cipher)

        self.message_list = QListWidget()
        self.message_list.setWordWrap(True)
        self.message_list.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)

        self.input = QLineEdit()
        self.input.setPlaceholderText("Mesajınızı yazın…")
        self.input.returnPressed.connect(self.send)
        self.send_button = QPushButton("Gönder")
        self.send_button.clicked.connect(self.send)
        bottom = QHBoxLayout()
        bottom.addWidget(self.input)
        bottom.addWidget(self.send_button)
        self._set_input_enabled(False)

        # Güvenlik çubuğu: kimlik doğrulama durumu + güvenlik kodu düğmesi
        self.security_label = QLabel("")
        self.security_label.setWordWrap(True)
        self.verify_button = QPushButton("🔑 Güvenlik kodu")
        self.verify_button.clicked.connect(self._open_fingerprint_dialog)
        security_bar = QHBoxLayout()
        security_bar.addWidget(self.security_label, 1)
        security_bar.addWidget(self.verify_button)
        self.security_widget = QWidget()
        self.security_widget.setLayout(security_bar)
        self.security_widget.setVisible(False)

        right = QVBoxLayout()
        right.addLayout(header)
        right.addWidget(self.security_widget)
        right.addWidget(self.message_list)
        right.addLayout(bottom)
        right_widget = QWidget()
        right_widget.setLayout(right)

        splitter = QSplitter()
        splitter.addWidget(left_widget)
        splitter.addWidget(right_widget)
        splitter.setSizes([220, 780])
        chat_tab = QWidget()
        QVBoxLayout(chat_tab).addWidget(splitter)

        # --- Tüm Trafik sekmesi ---
        traffic_info = QLabel(
            "Sunucudan geçen <b>tüm</b> mesajlar burada şifreli halleriyle listelenir. "
            "Yalnızca <b>tarafı olduğunuz</b> konuşmaların anahtarı sizde olduğu için "
            "sadece onlar çözülebilir (yeşil). Diğerleri sizin için okunamaz (kırmızı).")
        traffic_info.setWordWrap(True)
        self.traffic_table = QTableWidget(0, 6)
        self.traffic_table.setHorizontalHeaderLabels(
            ["No", "Saat", "Gönderen → Alıcı", "IV", "Şifreli metin (hex)", "Sizin gördüğünüz"])
        self.traffic_table.verticalHeader().setVisible(False)
        self.traffic_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.traffic_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        header_view = self.traffic_table.horizontalHeader()
        for col in range(4):
            header_view.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        header_view.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        header_view.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        traffic_tab = QWidget()
        traffic_layout = QVBoxLayout(traffic_tab)
        traffic_layout.addWidget(traffic_info)
        traffic_layout.addWidget(self.traffic_table)

        self.tabs = QTabWidget()
        self.tabs.addTab(chat_tab, "💬 Sohbet")
        self.tabs.addTab(traffic_tab, "🛰 Tüm Trafik")

        self.status = QLabel("")
        self.status.setObjectName("hint")

        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.tabs)
        layout.addWidget(self.status)

    def _set_input_enabled(self, enabled: bool) -> None:
        self.input.setEnabled(enabled)
        self.send_button.setEnabled(enabled)

    # =======================================================================
    # Kişi seçimi ve mesaj gösterimi
    # =======================================================================

    def _select_peer(self, username: str) -> None:
        peer = self.peers.get(username)
        if peer is None or (self.current_peer and peer.id == self.current_peer.id):
            return
        self.current_peer = peer
        self.security_problem = None
        self.messages = []
        self.last_message_id = 0
        self.conv_title.setText(f"<b>{peer.username}</b> ile konuşma  🔒 uçtan uca şifreli")
        self._render_messages()
        self._update_security_bar()
        self.input.setFocus()
        self.poll()

    # =======================================================================
    # Kimlik doğrulama (ortadaki adam saldırısına karşı)
    # =======================================================================

    def _update_security_bar(self) -> None:
        peer = self.current_peer
        if peer is None:
            self.security_widget.setVisible(False)
            return
        problem = self.session.conversation_problem(peer) or self.security_problem
        if problem:
            text, style = f"⛔ {problem} Mesaj gönderme engellendi.", "danger"
        elif peer.trust == TRUST_VERIFIED:
            text, style = "✔ Kimlik doğrulandı: güvenlik kodu karşılaştırıldı.", "ok"
        else:
            text, style = ("⚠ Kimlik henüz doğrulanmadı. Güvenlik kodunu karşı tarafla "
                           "karşılaştırın."), "warn"
        self.security_label.setText(text)
        self.security_widget.setStyleSheet(SECURITY_STYLES[style])
        self.security_widget.setVisible(True)
        self._set_input_enabled(problem is None)

    def _open_fingerprint_dialog(self) -> None:
        peer = self.current_peer
        if peer is None:
            return
        dialog = FingerprintDialog(self, self.session.username, self.session.own_fingerprint,
                                   peer, self.session.pinned_fingerprint(peer))
        if dialog.exec() == FingerprintDialog.DialogCode.Accepted:
            run_task(self.pool, self.session.mark_verified, peer,
                     on_success=lambda _: self._verified(peer),
                     on_error=lambda exc: self.status.setText("⚠ " + describe_error(exc)))

    def _verified(self, peer: Peer) -> None:
        self.security_problem = None
        self.status.setText(f"{peer.username} doğrulandı olarak işaretlendi.")
        self.poll()

    def _render_messages(self) -> None:
        self.message_list.clear()
        for m in self.messages:
            self._add_message_item(m)
        self.message_list.scrollToBottom()

    def _add_message_item(self, m: ChatMessage) -> None:
        mine = m.sender == self.session.username
        who = "Sen" if mine else m.sender
        body = m.text if m.text is not None else "⚠ Bütünlük doğrulanamadı (mesaj değiştirilmiş olabilir)"
        text = f"[{_format_time(m.created_at)}]  {who}:  {body}"
        if self.show_cipher.isChecked():
            preview = m.ciphertext_hex[:CIPHER_PREVIEW_HEX]
            more = "…" if len(m.ciphertext_hex) > CIPHER_PREVIEW_HEX else ""
            text += f"\n        🔒 şifreli: {preview}{more}"
        item = QListWidgetItem(text)
        if mine:
            item.setForeground(QBrush(COLOR_MINE))
        self.message_list.addItem(item)

    # =======================================================================
    # Arka plan sorgusu (2 saniyede bir)
    # =======================================================================

    def poll(self) -> None:
        if self._polling or self._closing:
            return
        self._polling = True
        run_task(self.pool, self._fetch_updates, self.current_peer,
                 self.last_message_id, self.last_traffic_id,
                 on_success=self._apply_updates, on_error=self._poll_failed)

    def _fetch_updates(self, peer: Peer | None, after_message: int, after_traffic: int) -> dict:
        """Arka plan iş parçacığında çalışır: ağ istekleri + şifre çözme."""
        peers = self.session.peers()  # anahtarlar sabitlenenlerle karşılaştırılır
        messages, problem = [], None
        if peer is not None:
            fresh = next((p for p in peers if p.id == peer.id), peer)
            try:
                messages = self.session.get_messages(fresh, after_message)
            except SecurityError as exc:  # konuşma anahtarı imzası doğrulanamadı
                problem = str(exc)
        return {
            "peer": peer,
            "peers": peers,
            "messages": messages,
            "problem": problem,
            "traffic": self.session.get_traffic(after_traffic),
        }

    def _apply_updates(self, result: dict) -> None:
        """Ana iş parçacığında çalışır: arayüzü günceller."""
        self._polling = False
        if self._closing:
            return
        if self.status.text().startswith("⚠"):
            self.status.setText("")  # önceki bağlantı hatası düzeldi
        self._update_peer_list(result["peers"])

        same_peer = (self.current_peer is not None and result["peer"] is not None
                     and result["peer"].id == self.current_peer.id)
        if same_peer:
            self.current_peer = next((p for p in result["peers"]
                                      if p.id == self.current_peer.id), self.current_peer)
            self.security_problem = result["problem"]
            self._update_security_bar()
        if same_peer:
            new = [m for m in result["messages"] if m.id > self.last_message_id]
            for m in new:
                self.messages.append(m)
                self._add_message_item(m)
                self.last_message_id = m.id
            if new:
                self.message_list.scrollToBottom()

        for entry in result["traffic"]:
            if entry.id > self.last_traffic_id:
                self._add_traffic_row(entry)
                self.last_traffic_id = entry.id

    def _poll_failed(self, exc: Exception) -> None:
        self._polling = False
        if self._closing:
            return
        if isinstance(exc, ApiError) and exc.status == 401:
            self._stop()
            self.logged_out.emit("Oturumun süresi doldu, lütfen tekrar giriş yapın.")
            return
        self.status.setText("⚠ " + describe_error(exc))

    def _update_peer_list(self, peers: list[Peer]) -> None:
        """Kişi listesini günceller; adın önündeki simge kimlik durumunu gösterir."""
        self.peers = {p.username: p for p in peers}
        entries = [(TRUST_ICONS.get(p.trust, "") + p.username, p.username)
                   for p in sorted(peers, key=lambda p: p.username)]
        current = [(self.peer_list.item(i).text(), self.peer_list.item(i).data(PEER_ROLE))
                   for i in range(self.peer_list.count())]
        if entries == current:
            return
        selected = self.current_peer.username if self.current_peer else None
        self.peer_list.blockSignals(True)
        self.peer_list.clear()
        for row, (label, name) in enumerate(entries):
            item = QListWidgetItem(label)
            item.setData(PEER_ROLE, name)
            self.peer_list.addItem(item)
            if name == selected:
                self.peer_list.setCurrentRow(row)
        self.peer_list.blockSignals(False)

    def _add_traffic_row(self, e: TrafficEntry) -> None:
        row = self.traffic_table.rowCount()
        self.traffic_table.insertRow(row)
        readable = e.plaintext is not None
        seen = f"🔓 {e.plaintext}" if readable else "🔒 Anahtarınız yok – yalnızca şifreli görebilirsiniz"
        cipher_preview = e.ciphertext_hex[:CIPHER_PREVIEW_HEX] + (
            "…" if len(e.ciphertext_hex) > CIPHER_PREVIEW_HEX else "")
        values = [str(e.id), _format_time(e.created_at), f"{e.sender} → {e.receiver}",
                  e.iv_hex, cipher_preview, seen]
        for col, value in enumerate(values):
            item = QTableWidgetItem(value)
            item.setBackground(COLOR_READABLE if readable else COLOR_LOCKED)
            if col == 4:
                item.setToolTip(e.ciphertext_hex)  # tam şifreli metin
            self.traffic_table.setItem(row, col, item)
        self.traffic_table.scrollToBottom()

    # =======================================================================
    # Gönderme ve çıkış
    # =======================================================================

    def send(self) -> None:
        text = self.input.text().strip()
        if not text or self.current_peer is None:
            return
        self._set_input_enabled(False)
        run_task(self.pool, self.session.send_message, self.current_peer, text,
                 on_success=self._sent, on_error=self._send_failed)

    def _sent(self, _result) -> None:
        self.input.clear()
        self._update_security_bar()
        self.input.setFocus()
        self.poll()

    def _send_failed(self, exc: Exception) -> None:
        if isinstance(exc, SecurityError):
            self.security_problem = str(exc)
        self._update_security_bar()
        self.status.setText("⚠ Mesaj gönderilemedi: " + describe_error(exc))

    def _stop(self) -> None:
        self._closing = True
        self.timer.stop()

    def logout(self) -> None:
        self._stop()
        run_task(self.pool, self.session.logout,
                 on_success=lambda _: self.logged_out.emit("Çıkış yapıldı."),
                 on_error=lambda _: self.logged_out.emit("Çıkış yapıldı."))

    def shutdown(self) -> None:
        """Pencere kapanırken: zamanlayıcıyı durdur, bekleyen işleri bitir, oturumu kapat."""
        self._stop()
        self.pool.waitForDone(3000)
        self.session.logout()
