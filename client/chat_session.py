"""
İstemci oturumu: kripto katmanı ile sunucu API'si arasındaki köprü.

Uçtan uca şifreleme burada gerçekleşir:
    - Giriş: parola → PBKDF2 → giriş kanıtı (sunucuya) + özel anahtarın kilidini açan anahtar
    - Kişiler: sunucudan gelen açık anahtarlar, daha önce sabitlenenlerle
      karşılaştırılır (anahtar değiştiyse uyarı, gönderme engellenir)
    - Konuşma başlatma: oturum sırrı üret → iki tarafın açık anahtarıyla şifrele
      → paketi kendi özel anahtarıyla İMZALA → sunucuya
    - Konuşma anahtarını açma: önce başlatanın imzasını doğrula, sonra çöz
    - Gönderme: metin → AES-CBC + HMAC → sunucuya yalnızca şifreli veri
    - Alma: sunucudan şifreli veri → HMAC doğrula → çöz → metin
Arayüz katmanı yalnızca bu sınıfı kullanır; algoritmaları doğrudan çağırmaz.
"""

from dataclasses import dataclass
from pathlib import Path

from crypto import rsa
from crypto import services as svc
from crypto.kdf import DEFAULT_ITERATIONS
from crypto.modes import DecryptionError

from .api_client import ApiClient, ApiError
from .trust_store import (DEFAULT_DATA_DIR, TRUST_CHANGED, TRUST_NEW, TRUST_UNVERIFIED,
                          TRUST_VERIFIED, TrustStore)


class SecurityError(Exception):
    """Kimlik doğrulanamadı: anahtar değişmiş ya da konuşma anahtarı imzası geçersiz."""


@dataclass(frozen=True)
class Peer:
    """Sohbet edilebilecek başka bir kullanıcı.

    public_key:  sunucunun şu an verdiği açık anahtar
    trust:       "tofu" (doğrulanmadı), "verified" (doğrulandı) ya da
                 "changed" (sabitlenen anahtardan FARKLI – tehlike)
    """

    id: int
    username: str
    public_key: rsa.RSAPublicKey
    trust: str = TRUST_UNVERIFIED

    @property
    def fingerprint(self) -> str:
        return svc.format_fingerprint(svc.public_key_fingerprint(self.public_key))


@dataclass(frozen=True)
class ChatMessage:
    """Bir konuşmadaki mesaj.

    text: çözülmüş metin; HMAC doğrulanamazsa None (mesaj değiştirilmiş olabilir).
    """

    id: int
    conversation_id: int
    sender: str
    receiver: str
    text: str | None
    ciphertext_hex: str
    created_at: str


@dataclass(frozen=True)
class TrafficEntry:
    """'Tüm Trafik' görünümündeki bir kayıt.

    plaintext: kullanıcı bu konuşmanın tarafıysa çözülmüş metin; değilse None
               (anahtarı olmadığı için yalnızca şifreli veriyi görür).
    """

    id: int
    conversation_id: int
    sender: str
    receiver: str
    iv_hex: str
    ciphertext_hex: str
    tag_hex: str
    created_at: str
    plaintext: str | None


def _payload(m: dict) -> svc.EncryptedPayload:
    return svc.EncryptedPayload(bytes.fromhex(m["iv"]), bytes.fromhex(m["ciphertext"]),
                                bytes.fromhex(m["tag"]))


class ChatSession:
    """Giriş yapmış bir kullanıcının oturumu."""

    def __init__(self, api: ApiClient, user_id: int, username: str,
                 private_key: rsa.RSAPrivateKey, trust_store: TrustStore) -> None:
        self.api = api
        self.user_id = user_id
        self.username = username
        self._private_key: rsa.RSAPrivateKey | None = private_key
        self.trust = trust_store
        # karşı_taraf_id → (konuşma_id, ConversationCipher)
        self._by_peer: dict[int, tuple[int, svc.ConversationCipher]] = {}
        # konuşma_id → ConversationCipher
        self._by_conversation: dict[int, svc.ConversationCipher] = {}
        # karşı_taraf_id → imzası doğrulanamayan konuşmanın gerekçesi
        self._rejected: dict[int, str] = {}

    # --- Hesap ---------------------------------------------------------------

    @staticmethod
    def register(api: ApiClient, username: str, password: str,
                 iterations: int = DEFAULT_ITERATIONS,
                 key_bits: int = rsa.DEFAULT_KEY_BITS) -> None:
        """Yeni hesap: anahtarlar istemcide üretilir, sunucuya yalnızca güvenli paket gider."""
        bundle, _ = svc.create_account(username, password, iterations, key_bits)
        api.register(bundle)

    @classmethod
    def login(cls, api: ApiClient, username: str, password: str,
              data_dir: Path = DEFAULT_DATA_DIR) -> "ChatSession":
        """Giriş yapar, özel anahtarın kilidini ve güvenilen kişiler deposunu açar."""
        salt, iterations = api.get_salt(username)
        keys = svc.derive_user_keys(password, salt, iterations)   # PBKDF2 (≈2,6 sn)
        info = api.login(username, keys.auth_key)
        encrypted = svc.EncryptedPayload.from_dict(info["encrypted_private_key"])
        private_key = svc.unlock_private_key(encrypted, keys, info["username"])
        store = TrustStore(TrustStore.path_for(data_dir, info["username"]), keys,
                           info["username"])
        return cls(api, info["user_id"], info["username"], private_key, store)

    def logout(self) -> None:
        """Oturumu kapatır ve bellekteki tüm anahtarları bırakır."""
        try:
            self.api.logout()
        except ApiError:
            pass
        self._private_key = None
        self._by_peer.clear()
        self._by_conversation.clear()
        self._rejected.clear()

    @property
    def _key(self) -> rsa.RSAPrivateKey:
        if self._private_key is None:
            raise RuntimeError("Oturum kapalı.")
        return self._private_key

    @property
    def own_fingerprint(self) -> str:
        """Kullanıcının kendi güvenlik kodu (karşı tarafa okunacak)."""
        return svc.format_fingerprint(svc.public_key_fingerprint(self._key.public_key))

    # --- Kişiler ve kimlik doğrulama -----------------------------------------

    def peers(self) -> list[Peer]:
        """Kendisi hariç tüm kullanıcılar; her birinin anahtarı sabitlenenle karşılaştırılır."""
        result = []
        for u in self.api.list_users():
            if u["id"] == self.user_id:
                continue
            key = rsa.RSAPublicKey.from_dict(u["public_key"])
            trust = self.trust.check(u["username"], key)
            if trust == TRUST_NEW:
                trust = TRUST_UNVERIFIED
            result.append(Peer(u["id"], u["username"], key, trust))
        return result

    def pinned_fingerprint(self, peer: Peer) -> str | None:
        """Bu kişi için daha önce sabitlenen anahtarın güvenlik kodu."""
        pinned = self.trust.pinned_key(peer.username)
        return svc.format_fingerprint(svc.public_key_fingerprint(pinned)) if pinned else None

    def mark_verified(self, peer: Peer) -> None:
        """Güvenlik kodu karşı tarafla karşılaştırıldı ve eşleşti.

        Anahtarı değişmiş bir kişi için çağrılırsa YENİ anahtar kabul edilir
        (yalnızca karşı tarafla konuşup emin olunduktan sonra yapılmalıdır).
        """
        self.trust.mark_verified(peer.username, peer.public_key)
        self._rejected.pop(peer.id, None)  # konuşma imzası yeniden denetlensin

    def conversation_problem(self, peer: Peer) -> str | None:
        """Bu kişiyle konuşmada bir güvenlik sorunu varsa açıklaması."""
        if peer.trust == TRUST_CHANGED:
            return (f"{peer.username} kişisinin anahtarı, daha önce kaydedilenden FARKLI. "
                    "Sunucu araya girmiş olabilir.")
        return self._rejected.get(peer.id)

    # --- Konuşmalar ------------------------------------------------------------

    def _creator_key(self, creator: str | None, peer_name: str) -> rsa.RSAPublicKey | None:
        """İmzayı doğrulamak için konuşmayı başlatanın GÜVENİLEN açık anahtarı."""
        if creator == self.username:
            return self._key.public_key
        if creator != peer_name:
            return None  # başlatan bu konuşmanın tarafı değil → geçersiz
        pinned = self.trust.pinned_key(peer_name)
        if pinned is None:   # kişi henüz hiç görülmedi: önce kişileri yükle (sabitle)
            self.peers()
            pinned = self.trust.pinned_key(peer_name)
        return pinned

    def _check_conversation(self, conv: dict) -> str | None:
        """Konuşma anahtarı paketinin imzasını doğrular; sorun varsa açıklama döner."""
        if not conv.get("signature") or not conv.get("creator"):
            return ("Bu konuşmanın anahtarı imzasız (eski sürümle oluşturulmuş ya da sunucu "
                    "tarafından uydurulmuş olabilir). Güvenlik için kullanılmıyor.")
        creator = conv["creator"]
        creator_key = self._creator_key(creator, conv["peer"])
        if creator_key is None:
            return "Konuşmayı başlatan kişi bu konuşmanın tarafı değil."
        own = bytes.fromhex(conv["wrapped_key"])
        other = bytes.fromhex(conv["peer_wrapped_key"])
        if creator == self.username:
            signed = (self.username, conv["peer"], own, other)
        else:
            signed = (creator, self.username, other, own)
        if not svc.verify_conversation_keys(creator_key, *signed,
                                            bytes.fromhex(conv["signature"])):
            return ("Konuşma anahtarının imzası doğrulanamadı. Sunucu sahte bir anahtar "
                    "vermiş olabilir; bu konuşmanın mesajları gösterilmiyor.")
        return None

    def _load_conversations(self) -> None:
        """Sunucudaki konuşmaları alır; imzayı doğrular, sonra kendi kopyasını özel anahtarla açar."""
        for conv in self.api.list_conversations():
            if conv["id"] in self._by_conversation:
                continue
            problem = self._check_conversation(conv)
            if problem is not None:
                self._rejected[conv["peer_id"]] = problem
                continue
            self._rejected.pop(conv["peer_id"], None)
            secret = svc.unwrap_session_secret(bytes.fromhex(conv["wrapped_key"]), self._key)
            cipher = svc.ConversationCipher(secret, str(conv["id"]))
            self._by_conversation[conv["id"]] = cipher
            self._by_peer[conv["peer_id"]] = (conv["id"], cipher)

    def _find_conversation(self, peer: Peer) -> tuple[int, svc.ConversationCipher] | None:
        """Karşı tarafla olan konuşmayı getirir; yoksa None (yeni konuşma OLUŞTURMAZ).

        Konuşma var ama imzası doğrulanamıyorsa SecurityError fırlatılır.
        """
        if peer.id not in self._by_peer:
            self._load_conversations()
        if peer.id in self._rejected:
            raise SecurityError(self._rejected[peer.id])
        return self._by_peer.get(peer.id)

    def _conversation_with(self, peer: Peer) -> tuple[int, svc.ConversationCipher]:
        """Karşı tarafla olan konuşmayı getirir; yoksa anahtarını üretip imzalayarak oluşturur."""
        existing = self._find_conversation(peer)
        if existing is not None:
            return existing

        # Anahtar, sunucunun şu an verdiği değil, SABİTLENMİŞ anahtardır.
        peer_key = self.trust.pinned_key(peer.username)
        if peer_key is None or peer_key != peer.public_key:
            raise SecurityError(self.conversation_problem(peer)
                                or "Kişinin anahtarı doğrulanamadı.")
        secret, wrapped_self, wrapped_peer = svc.create_conversation_keys(
            self._key.public_key, peer_key)
        signature = svc.sign_conversation_keys(self._key, self.username, peer.username,
                                               wrapped_self, wrapped_peer)
        try:
            conv_id = self.api.create_conversation(peer.id, wrapped_self, wrapped_peer,
                                                   signature)
        except ApiError as exc:
            if exc.status == 409:  # karşı taraf aynı anda oluşturmuş olabilir
                self._load_conversations()
                found = self._find_conversation(peer)
                if found is not None:
                    return found
            raise
        cipher = svc.ConversationCipher(secret, str(conv_id))
        self._by_peer[peer.id] = (conv_id, cipher)
        self._by_conversation[conv_id] = cipher
        return conv_id, cipher

    # --- Mesajlar ------------------------------------------------------------

    def send_message(self, peer: Peer, text: str) -> dict:
        """Mesajı istemcide şifreler ve sunucuya yalnızca şifreli halini gönderir.

        Kişinin anahtarı değişmişse gönderme reddedilir (SecurityError).
        """
        if peer.trust == TRUST_CHANGED:
            raise SecurityError(self.conversation_problem(peer))
        conv_id, cipher = self._conversation_with(peer)
        payload = cipher.encrypt_message(text, sender=self.username)
        return self.api.send_message(conv_id, payload)

    def get_messages(self, peer: Peer, after_id: int = 0) -> list[ChatMessage]:
        """Karşı tarafla olan konuşmanın mesajlarını alır ve çözer.

        Henüz konuşma yoksa boş liste döner; konuşma (ve anahtarı) ancak
        ilk mesaj gönderilirken oluşturulur. İmzası doğrulanamayan konuşma
        için SecurityError fırlatılır.
        """
        found = self._find_conversation(peer)
        if found is None:
            return []
        conv_id, cipher = found
        result = []
        for m in self.api.get_messages(conv_id, after_id):
            try:
                text = cipher.decrypt_message(_payload(m), sender=m["sender"])
            except DecryptionError:
                text = None  # etiket tutmadı: değiştirilmiş veya bozuk mesaj
            result.append(ChatMessage(m["id"], conv_id, m["sender"], m["receiver"],
                                      text, m["ciphertext"], m["created_at"]))
        return result

    def get_traffic(self, after_id: int = 0) -> list[TrafficEntry]:
        """Sistemdeki tüm mesajlar; yalnızca anahtarına sahip olunanlar çözülür."""
        traffic = self.api.get_traffic(after_id)
        if any(m["conversation_id"] not in self._by_conversation for m in traffic):
            self._load_conversations()
        result = []
        for m in traffic:
            plaintext = None
            cipher = self._by_conversation.get(m["conversation_id"])
            if cipher is not None:
                try:
                    plaintext = cipher.decrypt_message(_payload(m), sender=m["sender"])
                except DecryptionError:
                    plaintext = None
            result.append(TrafficEntry(m["id"], m["conversation_id"], m["sender"],
                                       m["receiver"], m["iv"], m["ciphertext"], m["tag"],
                                       m["created_at"], plaintext))
        return result


__all__ = ["ChatSession", "Peer", "ChatMessage", "TrafficEntry", "SecurityError",
           "TRUST_CHANGED", "TRUST_UNVERIFIED", "TRUST_VERIFIED"]
