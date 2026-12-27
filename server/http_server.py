"""
HTTP katmanı: istekleri karşılar, JSON'a çevirir, oturumu doğrular ve
ilgili API metoduna yönlendirir. İş kuralı içermez.

Yalnızca Python standart kütüphanesi (http.server) kullanılır.
"""

import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .api import ApiError, ChatAPI

logger = logging.getLogger("kripto.server")

MAX_BODY_BYTES = 1024 * 1024  # 1 MB

# (HTTP metodu, yol) → (API metodu, giriş gerekli mi?)
ROUTES = {
    ("POST", "/api/register"): ("register", False),
    ("GET", "/api/salt"): ("salt", False),
    ("POST", "/api/login"): ("login", False),
    ("POST", "/api/logout"): ("logout", True),
    ("GET", "/api/users"): ("list_users", True),
    ("GET", "/api/conversations"): ("list_conversations", True),
    ("POST", "/api/conversations"): ("create_conversation", True),
    ("POST", "/api/messages"): ("send_message", True),
    ("GET", "/api/messages"): ("get_messages", True),
    ("GET", "/api/traffic"): ("get_traffic", True),
}


class _RequestHandler(BaseHTTPRequestHandler):
    server_version = "KriptoChat/1.0"
    api: ChatAPI  # make_server tarafından atanır

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def _handle(self, method: str) -> None:
        parsed = urlsplit(self.path)
        ctx = None
        try:
            route = ROUTES.get((method, parsed.path))
            if route is None:
                raise ApiError(404, "İstenen adres bulunamadı.")
            handler_name, needs_auth = route
            if needs_auth:
                ctx = self._authenticate()
            body = self._read_json() if method == "POST" else {}
            query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            status, payload = getattr(self.api, handler_name)(ctx, body, query)
        except ApiError as exc:
            status, payload = exc.status, {"error": exc.message}
        except Exception:
            logger.exception("Beklenmeyen sunucu hatası")
            status, payload = 500, {"error": "Sunucu hatası."}

        self._send_json(status, payload)
        logger.info("%s %s kullanici=%s durum=%d", method, parsed.path,
                    ctx.username if ctx else "-", status)

    def _authenticate(self):
        header = self.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            ctx = self.api.sessions.resolve(header[len("Bearer "):].strip())
            if ctx is not None:
                return ctx
        raise ApiError(401, "Oturum geçersiz, lütfen tekrar giriş yapın.")

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ApiError(400, "Geçersiz istek.")
        if length > MAX_BODY_BYTES:
            raise ApiError(413, "İstek çok büyük.")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError(400, "İstek gövdesi geçerli JSON değil.")
        if not isinstance(data, dict):
            raise ApiError(400, "İstek gövdesi bir JSON nesnesi olmalıdır.")
        return data

    def _send_json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args) -> None:
        """http.server'ın kendi konsol logu kapatılır; loglama _handle içinde yapılır."""


def make_server(api: ChatAPI, host: str, port: int) -> ThreadingHTTPServer:
    """Her isteği ayrı iş parçacığında işleyen HTTP sunucusu oluşturur."""
    handler = type("RequestHandler", (_RequestHandler,), {"api": api})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server
