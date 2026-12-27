"""
İstemci ayarları: sunucunun adresi.

config.local.json dosyasından yalnızca "server" bölümü okunur
(veritabanı bilgileri istemciyi ilgilendirmez). Dosya yoksa varsayılan
adres kullanılır.
"""

import json
from pathlib import Path

CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.local.json"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765


def server_url(path: Path = CONFIG_PATH) -> str:
    host, port = DEFAULT_HOST, DEFAULT_PORT
    if path.exists():
        server = json.loads(path.read_text(encoding="utf-8")).get("server", {})
        host = server.get("host", host)
        port = server.get("port", port)
    return f"http://{host}:{port}"
