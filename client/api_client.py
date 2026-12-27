"""
Sunucu API istemcisi.

Yalnızca Python standart kütüphanesi (urllib) kullanılır. Bu sınıf
şifreleme yapmaz; kendisine verilen (zaten şifrelenmiş) verileri JSON
olarak gönderir ve sunucunun cevabını döndürür.
"""

import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from crypto.services import AccountBundle, EncryptedPayload

DEFAULT_TIMEOUT = 15  # saniye


class ApiError(Exception):
    """Sunucunun döndürdüğü hata (status=0: sunucuya ulaşılamadı)."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class ApiClient:

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.token: str | None = None

    # --- Genel istek fonksiyonu --------------------------------------------

    def _request(self, method: str, path: str, body: dict | None = None,
                 query: dict | None = None) -> dict:
        url = self.base_url + path
        if query:
            url += "?" + urlencode(query)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = Request(url, data=data, method=method)
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json; charset=utf-8")
        if self.token:
            request.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urlopen(request, timeout=DEFAULT_TIMEOUT) as response:
                return json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            try:
                message = json.loads(exc.read().decode("utf-8")).get("error", str(exc))
            except (ValueError, UnicodeDecodeError):
                message = str(exc)
            raise ApiError(exc.code, message) from None
        except URLError:
            raise ApiError(0, "Sunucuya bağlanılamadı. Sunucu çalışıyor mu?") from None

    # --- Hesap ---------------------------------------------------------------

    def register(self, bundle: AccountBundle) -> int:
        result = self._request("POST", "/api/register", {
            "username": bundle.username,
            "salt": bundle.salt.hex(),
            "iterations": bundle.iterations,
            "verifier": bundle.verifier.hex(),
            "public_key": bundle.public_key.to_dict(),
            "encrypted_private_key": bundle.encrypted_private_key.to_dict(),
        })
        return result["user_id"]

    def get_salt(self, username: str) -> tuple[bytes, int]:
        result = self._request("GET", "/api/salt", query={"username": username})
        return bytes.fromhex(result["salt"]), int(result["iterations"])

    def login(self, username: str, auth_key: bytes) -> dict:
        result = self._request("POST", "/api/login",
                               {"username": username, "auth_key": auth_key.hex()})
        self.token = result["token"]
        return result

    def logout(self) -> None:
        try:
            self._request("POST", "/api/logout", {})
        finally:
            self.token = None

    # --- Kullanıcılar ve konuşmalar -----------------------------------------

    def list_users(self) -> list[dict]:
        return self._request("GET", "/api/users")["users"]

    def list_conversations(self) -> list[dict]:
        return self._request("GET", "/api/conversations")["conversations"]

    def create_conversation(self, peer_id: int, wrapped_self: bytes,
                            wrapped_peer: bytes, signature: bytes) -> int:
        result = self._request("POST", "/api/conversations", {
            "peer_id": peer_id,
            "wrapped_key_self": wrapped_self.hex(),
            "wrapped_key_peer": wrapped_peer.hex(),
            "signature": signature.hex(),
        })
        return result["conversation_id"]

    # --- Mesajlar ------------------------------------------------------------

    def send_message(self, conversation_id: int, payload: EncryptedPayload) -> dict:
        body = {"conversation_id": conversation_id, **payload.to_dict()}
        return self._request("POST", "/api/messages", body)

    def get_messages(self, conversation_id: int, after_id: int = 0) -> list[dict]:
        return self._request("GET", "/api/messages", query={
            "conversation_id": conversation_id, "after_id": after_id})["messages"]

    def get_traffic(self, after_id: int = 0) -> list[dict]:
        return self._request("GET", "/api/traffic", query={"after_id": after_id})["messages"]
