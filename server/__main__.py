"""
Sunucuyu başlatır:  .venv\\Scripts\\python -m server

Loglar hem konsola hem de logs/server.log dosyasına yazılır.
"""

import logging

from .api import ChatAPI
from .config import PROJECT_ROOT, load_config
from .db import Database
from .http_server import make_server
from .sessions import SessionStore

LOG_DIR = PROJECT_ROOT / "logs"


def setup_logging() -> logging.Logger:
    LOG_DIR.mkdir(exist_ok=True)
    logger = logging.getLogger("kripto.server")
    logger.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    for handler in (logging.FileHandler(LOG_DIR / "server.log", encoding="utf-8"),
                    logging.StreamHandler()):
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def main() -> None:
    logger = setup_logging()
    config = load_config()
    db = Database(config["db"])
    db.init_schema()
    api = ChatAPI(db, SessionStore())
    host, port = config["server"]["host"], config["server"]["port"]
    server = make_server(api, host, port)
    logger.info("Sunucu başladı: http://%s:%d (durdurmak için Ctrl+C)", host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Sunucu durduruluyor…")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
