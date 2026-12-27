"""
Uygulamanın renk teması.

Windows karanlık moddayken Qt sistem renklerini (koyu arka plan, beyaz yazı)
otomatik kullanır; bu, arayüzdeki açık renkli kutularla çakışıp bazı yazıları
görünmez hale getiriyordu. Bu yüzden sistem temasından bağımsız olarak her
bilgisayarda aynı görünen sabit, açık renkli bir tema kullanılır.
"""

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QPalette
from PyQt6.QtWidgets import QApplication

_COLORS = {
    QPalette.ColorRole.Window: "#efefef",
    QPalette.ColorRole.WindowText: "#1a1a1a",
    QPalette.ColorRole.Base: "#ffffff",
    QPalette.ColorRole.AlternateBase: "#f5f5f5",
    QPalette.ColorRole.Text: "#1a1a1a",
    QPalette.ColorRole.PlaceholderText: "#8a8a8a",
    QPalette.ColorRole.Button: "#f3f3f3",
    QPalette.ColorRole.ButtonText: "#1a1a1a",
    QPalette.ColorRole.BrightText: "#c0392b",
    QPalette.ColorRole.ToolTipBase: "#ffffe1",
    QPalette.ColorRole.ToolTipText: "#1a1a1a",
    QPalette.ColorRole.Highlight: "#2e86c1",
    QPalette.ColorRole.HighlightedText: "#ffffff",
    QPalette.ColorRole.Link: "#1f618d",
}


def apply_light_theme(app: QApplication) -> None:
    """Sistem temasını yok sayıp sabit açık renkli temayı uygular."""
    hints = app.styleHints()
    if hasattr(hints, "setColorScheme"):  # Qt 6.8 ve sonrası
        hints.setColorScheme(Qt.ColorScheme.Light)
    app.setStyle("Fusion")  # her Windows sürümünde aynı görünen stil
    palette = QPalette()
    for role, color in _COLORS.items():
        palette.setColor(role, QColor(color))
    for role in (QPalette.ColorRole.WindowText, QPalette.ColorRole.Text,
                 QPalette.ColorRole.ButtonText):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor("#9a9a9a"))
    app.setPalette(palette)
