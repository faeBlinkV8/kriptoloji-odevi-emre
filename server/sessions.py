"""
Oturum (token) yönetimi ve kullanıcı adı gizleme.

Başarılı girişten sonra istemciye rastgele bir oturum anahtarı (token)
verilir. Sonraki isteklerde istemci bu token'ı gönderir. Sunucu token'ın
kendisini değil SHA-256 özetini bellekte tutar.
"""

import threading
import time
from dataclasses import dataclass

from crypto.hmac import HMACSHA256
from crypto.random_util import random_bytes
from crypto.sha256 import sha256

SESSION_LIFETIME_SECONDS = 12 * 60 * 60  # 12 saat


@dataclass(frozen=True)
class AuthContext:
    """Doğrulanmış bir isteğin sahibi."""

    user_id: int
    username: str
    token: str


class SessionStore:

    def __init__(self, lifetime: int = SESSION_LIFETIME_SECONDS) -> None:
        self._lifetime = lifetime
        self._sessions: dict[bytes, tuple[int, str, float]] = {}
        self._lock = threading.Lock()  # sunucu çok iş parçacıklı çalışır
        # Sunucuya özel gizli değer: var olmayan kullanıcılar için sahte tuz üretir.
        self._secret = HMACSHA256(random_bytes(32))

    def create(self, user_id: int, username: str) -> str:
        token = random_bytes(32).hex()
        with self._lock:
            self._sessions[sha256(token.encode())] = (
                user_id, username, time.time() + self._lifetime)
        return token

    def resolve(self, token: str) -> AuthContext | None:
        key = sha256(token.encode())
        with self._lock:
            entry = self._sessions.get(key)
            if entry is None:
                return None
            user_id, username, expires = entry
            if time.time() > expires:
                del self._sessions[key]
                return None
        return AuthContext(user_id, username, token)

    def revoke(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(sha256(token.encode()), None)

    def fake_salt(self, username: str) -> bytes:
        """Var olmayan kullanıcı adı için tutarlı ama sahte bir tuz üretir.

        Böylece "bu kullanıcı adı var mı?" sorusu tuz isteğine verilen
        cevaptan anlaşılamaz (kullanıcı adı numaralandırma saldırısı).
        """
        return self._secret.digest(b"fake-salt\x00" + username.encode("utf-8"))[:16]
