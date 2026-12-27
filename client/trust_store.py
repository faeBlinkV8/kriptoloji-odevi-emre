"""
Güvenilen kişiler deposu (anahtar sabitleme / TOFU).

Her kullanıcı, konuştuğu kişilerin açık anahtarlarını İLK gördüğünde bu
depoya kaydeder ("sabitler"). Sonraki her girişte sunucudan gelen anahtar
sabitlenen anahtarla karşılaştırılır:

    yeni kişi            → anahtar sabitlenir, durum "doğrulanmadı" (TOFU)
    anahtar aynı         → sorun yok
    anahtar DEĞİŞMİŞ     → durum "değişti": sunucu araya girmiş olabilir,
                           mesaj gönderme engellenir
    kod karşılaştırıldı  → kullanıcı "doğrulandı" olarak işaretler

Depo sunucuda DEĞİL, kullanıcının bilgisayarında durur (client_data/).
İçeriği paroladan türetilen anahtarlarla AES-128-CBC + HMAC-SHA256 ile
şifrelenir; dosya değiştirilirse HMAC doğrulaması başarısız olur.
"""

import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from crypto import rsa
from crypto import services as svc
from crypto.modes import DecryptionError

DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / "client_data"

TRUST_NEW = "new"            # ilk kez görüldü, az önce sabitlendi
TRUST_UNVERIFIED = "tofu"    # sabitlenmiş, güvenlik kodu henüz karşılaştırılmadı
TRUST_VERIFIED = "verified"  # güvenlik kodu karşılaştırıldı
TRUST_CHANGED = "changed"    # sunucunun verdiği anahtar sabitlenenden FARKLI


class TrustStoreError(Exception):
    """Depo dosyası bozuk ya da dışarıdan değiştirilmiş."""


@dataclass(frozen=True)
class PinnedKey:
    public_key: rsa.RSAPublicKey
    verified: bool
    pinned_at: str


class TrustStore:

    def __init__(self, path: Path, keys: svc.UserKeys, owner: str) -> None:
        self.path = Path(path)
        self._cipher = svc.AuthenticatedCipher(keys.store_key, keys.store_mac)
        self._ad = svc._encode_associated_data("trust-store", owner)
        self._lock = threading.Lock()
        self._pins: dict[str, PinnedKey] = self._load()

    @staticmethod
    def path_for(data_dir: Path, username: str) -> Path:
        """Her kullanıcının ayrı dosyası (ad, Türkçe karakter sorunu olmasın diye onaltılık)."""
        return Path(data_dir) / f"trust_{username.encode('utf-8').hex()}.json"

    # --- dosya işlemleri ------------------------------------------------------

    def _load(self) -> dict[str, PinnedKey]:
        if not self.path.exists():
            return {}
        try:
            payload = svc.EncryptedPayload.from_dict(json.loads(self.path.read_text("utf-8")))
            data = json.loads(self._cipher.decrypt(payload, self._ad).decode("utf-8"))
        except (DecryptionError, ValueError, KeyError) as exc:
            raise TrustStoreError(
                "Güvenilen kişiler dosyası doğrulanamadı (bozuk ya da değiştirilmiş): "
                f"{self.path}") from exc
        return {name: PinnedKey(rsa.RSAPublicKey.from_dict(v["public_key"]),
                                v["verified"], v["pinned_at"])
                for name, v in data.items()}

    def _save(self) -> None:
        data = {name: {"public_key": p.public_key.to_dict(), "verified": p.verified,
                       "pinned_at": p.pinned_at}
                for name, p in self._pins.items()}
        payload = self._cipher.encrypt(json.dumps(data).encode("utf-8"), self._ad)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload.to_dict()), encoding="utf-8")
        os.replace(tmp, self.path)  # yarım yazılmış dosya kalmasın

    # --- sorgular --------------------------------------------------------------

    def check(self, username: str, public_key: rsa.RSAPublicKey) -> str:
        """Sunucudan gelen anahtarı sabitlenenle karşılaştırır; yeni kişiyi sabitler."""
        with self._lock:
            pinned = self._pins.get(username)
            if pinned is None:
                self._pins[username] = PinnedKey(public_key, False, _now())
                self._save()
                return TRUST_NEW
            if pinned.public_key != public_key:
                return TRUST_CHANGED
            return TRUST_VERIFIED if pinned.verified else TRUST_UNVERIFIED

    def pinned_key(self, username: str) -> rsa.RSAPublicKey | None:
        with self._lock:
            pinned = self._pins.get(username)
            return pinned.public_key if pinned else None

    # --- kullanıcı kararları ----------------------------------------------------

    def mark_verified(self, username: str, public_key: rsa.RSAPublicKey) -> None:
        """Kullanıcı güvenlik kodunu karşı tarafla karşılaştırdı ve eşleşti.

        Hem eski anahtarı doğrulamak hem de değişmiş bir anahtarı (karşı tarafla
        konuşup emin olduktan sonra) kabul etmek için kullanılır.
        """
        with self._lock:
            self._pins[username] = PinnedKey(public_key, True, _now())
            self._save()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
