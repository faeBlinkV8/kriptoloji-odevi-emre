"""
Ayar dosyasının (config.local.json) okunması.

Bu dosya veritabanı parolasını içerdiği için git'e eklenmez
(scripts/setup_db.py tarafından oluşturulur).
"""

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = PROJECT_ROOT / "config.local.json"

DEFAULT_HOST = "127.0.0.1"   # yalnızca bu bilgisayardan erişilebilir
DEFAULT_PORT = 8765


def load_config(path: Path = CONFIG_PATH) -> dict:
    """Ayarları okur; sunucu adresi verilmemişse varsayılanları ekler."""
    if not path.exists():
        raise FileNotFoundError(
            f"{path} bulunamadı. Önce 'scripts/setup_db.py' çalıştırılmalıdır.")
    config = json.loads(path.read_text(encoding="utf-8"))
    server = config.setdefault("server", {})
    server.setdefault("host", DEFAULT_HOST)
    server.setdefault("port", DEFAULT_PORT)
    return config
