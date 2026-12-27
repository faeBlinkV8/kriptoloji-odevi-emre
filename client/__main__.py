"""
İstemciyi (arayüzü) başlatır:  .venv\\Scripts\\python -m client

Önce sunucu çalışıyor olmalıdır:  .venv\\Scripts\\python -m server
Farklı bir sunucu adresi için:     python -m client --server http://127.0.0.1:8765
"""

import argparse
import sys

from PyQt6.QtWidgets import QApplication

from .config import server_url
from .ui.main_window import MainWindow
from .ui.theme import apply_light_theme


def main() -> None:
    parser = argparse.ArgumentParser(description="KriptoChat istemcisi")
    parser.add_argument("--server", default=server_url(), help="sunucu adresi")
    args, qt_args = parser.parse_known_args()

    app = QApplication([sys.argv[0], *qt_args])
    app.setApplicationName("KriptoChat")
    apply_light_theme(app)
    window = MainWindow(args.server)
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
