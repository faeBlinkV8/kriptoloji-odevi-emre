"""
Hibrit şifreleme servisi (kriptografi katmanının dışa açılan yüzü).

Uygulamanın geri kalanı (arayüz, sunucu) AES, RSA, HMAC gibi algoritmaları
doğrudan çağırmaz; yalnızca bu modüldeki üst düzey işlemleri kullanır
(Facade / Cephe tasarım kalıbı). Böylece algoritmalar değişse bile diğer
katmanlar etkilenmez.

Bu modülün birleştirdiği yapı:

  ┌────────────── Kullanıcı hesabı ───────────────────────────────────────┐
  │ parola + tuz ──PBKDF2 (10.000 tekrar)──► ana anahtar                  │
  │     ├─ "auth" alt anahtarı → sunucuya giriş kanıtı (parola gitmez)   │
  │     ├─ "enc"  alt anahtarı → özel RSA anahtarını AES ile şifreler    │
  │     ├─ "mac"  alt anahtarı → şifreli özel anahtarın HMAC etiketi     │
  │     └─ "trust-store" anahtarları → güvenilen kişiler dosyasını korur │
  └──────────────────────────────────────────────────────────────────────┘
  ┌────────────── Her kullanıcı ikilisi (A–B, A–C, B–C) ──────────────────┐
  │ 32 baytlık rastgele oturum sırrı                                      │
  │     ├─ A'nın açık RSA anahtarıyla şifrelenmiş kopya                   │
  │     ├─ B'nin açık RSA anahtarıyla şifrelenmiş kopya                   │
  │     └─ oluşturanın RSA İMZASI (sunucu sahte paket uyduramaz)          │
  │ oturum sırrı ─► "enc" (AES-128 anahtarı) + "mac" (HMAC anahtarı)      │
  └──────────────────────────────────────────────────────────────────────┘
  ┌────────────── Her mesaj ──────────────────────────────────────────────┐
  │ IV (rastgele) → AES-128-CBC ile şifrele → HMAC(ek_veri ‖ IV ‖ şifreli) │
  │ (Önce şifrele, sonra MAC: alıcı önce etiketi doğrular, sonra çözer.)   │
  └──────────────────────────────────────────────────────────────────────┘
  ┌────────────── Kimlik doğrulama (ortadaki adam saldırısına karşı) ──────┐
  │ parmak izi = SHA-256(açık anahtar) → "güvenlik kodu" olarak gösterilir │
  │ kullanıcılar kodu sunucudan bağımsız bir kanalla karşılaştırır         │
  └──────────────────────────────────────────────────────────────────────┘
"""

import json
from dataclasses import dataclass

from . import rsa
from .aes import AES128
from .hmac import HMACSHA256, constant_time_equal
from .kdf import DEFAULT_ITERATIONS, SALT_SIZE, derive_subkey, pbkdf2_hmac_sha256
from .modes import CBCMode, DecryptionError
from .random_util import random_bytes
from .sha256 import sha256

SESSION_SECRET_SIZE = 32  # bayt


class IntegrityError(DecryptionError):
    """HMAC etiketi tutmadığında fırlatılır: veri değiştirilmiş ya da anahtar yanlış."""


# ---------------------------------------------------------------------------
# 1) Şifreli veri paketi
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EncryptedPayload:
    """Şifreli bir verinin saklanan/gönderilen üç parçası.

    iv         : rastgele başlatma vektörü (16 bayt, gizli değildir)
    ciphertext : AES-128-CBC şifreli metin
    tag        : HMAC-SHA256 bütünlük etiketi (32 bayt)
    """

    iv: bytes
    ciphertext: bytes
    tag: bytes

    def to_dict(self) -> dict:
        """JSON/veritabanı için onaltılık metin gösterimi."""
        return {"iv": self.iv.hex(), "ciphertext": self.ciphertext.hex(),
                "tag": self.tag.hex()}

    @classmethod
    def from_dict(cls, data: dict) -> "EncryptedPayload":
        return cls(iv=bytes.fromhex(data["iv"]),
                   ciphertext=bytes.fromhex(data["ciphertext"]),
                   tag=bytes.fromhex(data["tag"]))


def _encode_associated_data(*parts: str) -> bytes:
    """Ek verileri (konuşma no, gönderen…) belirsizlik olmadan birleştirir.

    Her parçanın önüne 4 baytlık uzunluğu yazılır. Böylece ("ab", "c") ile
    ("a", "bc") gibi farklı girdiler aynı bayt dizisine dönüşemez.
    """
    out = bytearray()
    for part in parts:
        encoded = part.encode("utf-8")
        out += len(encoded).to_bytes(4, "big") + encoded
    return bytes(out)


# ---------------------------------------------------------------------------
# 2) Kimlik doğrulamalı şifreleme: AES-128-CBC + HMAC-SHA256 (Encrypt-then-MAC)
# ---------------------------------------------------------------------------


class AuthenticatedCipher:
    """Gizlilik (AES-CBC) ve bütünlüğü (HMAC) birlikte sağlayan şifreleyici.

    Hafta 6: CBC tek başına bütünlük sağlamaz (bit çevirme saldırısı).
    Hafta 11: HMAC bu eksiği kapatır. İkisi "önce şifrele, sonra MAC" sırasıyla
    birleştirilir; çözmede etiket doğrulanmadan şifre çözme denenmez.

    associated_data ("ek veri"): şifrelenmeyen ama etikete dahil edilen bilgi
    (ör. konuşma numarası ve gönderen). Bir mesaj başka bir konuşmaya
    taşınırsa ya da göndereni değiştirilirse etiket tutmaz.
    """

    def __init__(self, enc_key: bytes, mac_key: bytes) -> None:
        if len(enc_key) != 16:
            raise ValueError("Şifreleme anahtarı 16 bayt olmalıdır.")
        if len(mac_key) < 16:
            raise ValueError("MAC anahtarı en az 16 bayt olmalıdır.")
        self._cbc = CBCMode(AES128(enc_key))
        self._mac = HMACSHA256(mac_key)

    def _tag(self, associated_data: bytes, iv: bytes, ciphertext: bytes) -> bytes:
        # Ek verinin uzunluğu da etikete girer; sınırlar karışmaz.
        return self._mac.digest(len(associated_data).to_bytes(4, "big")
                                + associated_data + iv + ciphertext)

    def encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> EncryptedPayload:
        iv, ciphertext = self._cbc.encrypt(plaintext)          # 1) şifrele
        tag = self._tag(associated_data, iv, ciphertext)       # 2) etiketle
        return EncryptedPayload(iv, ciphertext, tag)

    def decrypt(self, payload: EncryptedPayload, associated_data: bytes = b"") -> bytes:
        expected = self._tag(associated_data, payload.iv, payload.ciphertext)
        if not constant_time_equal(expected, payload.tag):     # 1) doğrula
            raise IntegrityError("Mesaj bütünlüğü doğrulanamadı.")
        return self._cbc.decrypt(payload.iv, payload.ciphertext)  # 2) çöz


# ---------------------------------------------------------------------------
# 3) Konuşma (kullanıcı ikilisi) anahtarları
# ---------------------------------------------------------------------------


def generate_session_secret() -> bytes:
    """Yeni bir kullanıcı ikilisi için 32 baytlık rastgele oturum sırrı üretir."""
    return random_bytes(SESSION_SECRET_SIZE)


def wrap_session_secret(secret: bytes, public_key: rsa.RSAPublicKey) -> bytes:
    """Oturum sırrını bir kullanıcının AÇIK anahtarıyla şifreler (RSA)."""
    return rsa.encrypt(secret, public_key)


def unwrap_session_secret(wrapped: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """Şifreli oturum sırrını kullanıcının ÖZEL anahtarıyla çözer."""
    secret = rsa.decrypt(wrapped, private_key)
    if len(secret) != SESSION_SECRET_SIZE:
        raise DecryptionError("Şifre çözme başarısız.")
    return secret


def create_conversation_keys(public_key_a: rsa.RSAPublicKey,
                             public_key_b: rsa.RSAPublicKey) -> tuple[bytes, bytes, bytes]:
    """İki kullanıcı arasındaki konuşma için anahtar üretir.

    Döndürür: (oturum_sırrı, A için şifreli kopya, B için şifreli kopya)
    Sunucuya yalnızca şifreli kopyalar gönderilir; oturum sırrının kendisi
    yalnızca konuşmanın iki tarafında bulunur. Üçüncü kişinin özel anahtarı
    bu kopyalardan hiçbirini çözemez.
    """
    secret = generate_session_secret()
    return (secret,
            wrap_session_secret(secret, public_key_a),
            wrap_session_secret(secret, public_key_b))


class ConversationCipher:
    """Bir kullanıcı ikilisinin mesajlarını şifreleyen/çözen nesne.

    Oturum sırrından iki bağımsız anahtar türetilir:
        "enc" → AES-128 anahtarı (16 bayt), "mac" → HMAC anahtarı (32 bayt)
    """

    def __init__(self, session_secret: bytes, conversation_id: str) -> None:
        if len(session_secret) != SESSION_SECRET_SIZE:
            raise ValueError("Oturum sırrı 32 bayt olmalıdır.")
        self.conversation_id = str(conversation_id)
        self._cipher = AuthenticatedCipher(
            derive_subkey(session_secret, "message-enc", 16),
            derive_subkey(session_secret, "message-mac", 32),
        )

    def _ad(self, sender: str) -> bytes:
        return _encode_associated_data("message", self.conversation_id, str(sender))

    def encrypt_message(self, text: str, sender: str) -> EncryptedPayload:
        """Mesaj metnini şifreler; konuşma no ve gönderen etikete bağlanır."""
        return self._cipher.encrypt(text.encode("utf-8"), self._ad(sender))

    def decrypt_message(self, payload: EncryptedPayload, sender: str) -> str:
        """Etiketi doğrular, sonra mesajı çözer."""
        return self._cipher.decrypt(payload, self._ad(sender)).decode("utf-8")


# ---------------------------------------------------------------------------
# 4) Kullanıcı hesabı: parola, giriş kanıtı ve özel anahtarın korunması
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UserKeys:
    """Paroladan türetilen anahtarlar (yalnızca istemcinin belleğinde durur)."""

    auth_key: bytes   # sunucuya giriş kanıtı olarak gönderilir
    kek: bytes        # key-encryption key: özel anahtarı şifreler (AES)
    kmac: bytes       # şifreli özel anahtarın HMAC anahtarı
    store_key: bytes  # güvenilen kişiler dosyasını şifreler (AES)
    store_mac: bytes  # güvenilen kişiler dosyasının HMAC anahtarı


def derive_user_keys(password: str, salt: bytes, iterations: int) -> UserKeys:
    """Paroladan, PBKDF2 ile tek seferde tüm kullanıcı anahtarlarını türetir."""
    master = pbkdf2_hmac_sha256(password.encode("utf-8"), salt, iterations)
    return UserKeys(
        auth_key=derive_subkey(master, "auth", 32),
        kek=derive_subkey(master, "private-key-enc", 16),
        kmac=derive_subkey(master, "private-key-mac", 32),
        store_key=derive_subkey(master, "trust-store-enc", 16),
        store_mac=derive_subkey(master, "trust-store-mac", 32),
    )


def auth_verifier(auth_key: bytes) -> bytes:
    """Sunucunun saklayacağı doğrulayıcı: SHA-256(etiket ‖ auth_key).

    Sunucu ne parolayı ne de auth_key'i saklar. Veritabanı sızsa bile
    doğrulayıcıdan parolaya ulaşmak için her tahminde PBKDF2 (10.000 tekrar)
    çalıştırmak gerekir.
    """
    return sha256(b"auth-verifier\x00" + auth_key)


def verify_auth_key(auth_key: bytes, stored_verifier: bytes) -> bool:
    """Sunucu tarafı: gelen giriş kanıtını sabit sürede kontrol eder."""
    return constant_time_equal(auth_verifier(auth_key), stored_verifier)


def _private_key_ad(username: str) -> bytes:
    return _encode_associated_data("private-key", username)


def protect_private_key(private_key: rsa.RSAPrivateKey, keys: UserKeys,
                        username: str) -> EncryptedPayload:
    """Özel RSA anahtarını paroladan türetilen anahtarla şifreler (AES + HMAC)."""
    data = json.dumps(private_key.to_dict()).encode("utf-8")
    return AuthenticatedCipher(keys.kek, keys.kmac).encrypt(data, _private_key_ad(username))


def unlock_private_key(payload: EncryptedPayload, keys: UserKeys,
                       username: str) -> rsa.RSAPrivateKey:
    """Şifreli özel anahtarı çözer. Parola yanlışsa IntegrityError fırlatılır."""
    data = AuthenticatedCipher(keys.kek, keys.kmac).decrypt(payload, _private_key_ad(username))
    return rsa.RSAPrivateKey.from_dict(json.loads(data.decode("utf-8")))


@dataclass(frozen=True)
class AccountBundle:
    """Kayıt sırasında sunucuya gönderilen bilgiler. Hiçbiri gizli bilgiyi açık halde içermez."""

    username: str
    salt: bytes
    iterations: int
    verifier: bytes
    public_key: rsa.RSAPublicKey
    encrypted_private_key: EncryptedPayload


def create_account(username: str, password: str,
                   iterations: int = DEFAULT_ITERATIONS,
                   key_bits: int = rsa.DEFAULT_KEY_BITS) -> tuple[AccountBundle, rsa.RSAPrivateKey]:
    """Yeni kullanıcı için tuz, giriş doğrulayıcısı ve RSA anahtar çifti üretir.

    Döndürür: (sunucuya gidecek paket, istemcide kalacak özel anahtar)
    """
    salt = random_bytes(SALT_SIZE)
    keys = derive_user_keys(password, salt, iterations)
    private_key = rsa.generate_keypair(key_bits)
    bundle = AccountBundle(
        username=username,
        salt=salt,
        iterations=iterations,
        verifier=auth_verifier(keys.auth_key),
        public_key=private_key.public_key,
        encrypted_private_key=protect_private_key(private_key, keys, username),
    )
    return bundle, private_key


# ---------------------------------------------------------------------------
# 5) Kimlik doğrulama: açık anahtar parmak izi ve konuşma anahtarı imzası
# ---------------------------------------------------------------------------
#
# Sorun (ortadaki adam / MITM – Hafta 12):
#   Açık anahtarlar sunucudan alınır. Kötü niyetli bir sunucu
#     (a) A'ya B'nin anahtarı yerine kendi anahtarını verebilir, ya da
#     (b) kendi ürettiği bir oturum sırrını A ve B'nin GERÇEK açık anahtarlarıyla
#         şifreleyip "konuşma anahtarı" diye sunabilir
#   ve iki durumda da tüm mesajları okuyabilir.
#
# Çözüm:
#   (a) Her açık anahtarın SHA-256 parmak izi "güvenlik kodu" olarak gösterilir.
#       İstemci ilk gördüğü anahtarı sabitler (TOFU: ilk kullanımda güven);
#       anahtar sonradan değişirse uyarı verir ve mesaj göndermeyi durdurur.
#       Kullanıcılar kodu yüz yüze/telefonla karşılaştırıp "doğrulandı" işaretler.
#   (b) Konuşma anahtarı paketini oluşturan kişi paketi RSA ile İMZALAR.
#       Karşı taraf imzayı, sabitlediği açık anahtarla doğrular. Sunucunun
#       özel anahtarı olmadığı için geçerli imza üretemez.

FINGERPRINT_GROUP = 4  # gösterimde 4'erli onaltılık gruplar


def public_key_fingerprint(public_key: rsa.RSAPublicKey) -> bytes:
    """Açık anahtarın 32 baytlık parmak izi: SHA-256(etiket ‖ n ‖ e)."""
    return sha256(_encode_associated_data(
        "kriptochat-public-key", format(public_key.n, "x"), format(public_key.e, "x")))


def format_fingerprint(fingerprint: bytes) -> str:
    """Parmak izini okunabilir "güvenlik kodu"na çevirir: '3FA9 0C1B …' (16 grup)."""
    text = fingerprint.hex().upper()
    return " ".join(text[i:i + FINGERPRINT_GROUP] for i in range(0, len(text), FINGERPRINT_GROUP))


def _conversation_keys_message(creator: str, peer: str,
                               wrapped_for_creator: bytes, wrapped_for_peer: bytes) -> bytes:
    """İmzalanan içerik: kimin kimle konuştuğu + iki şifreli anahtar kopyası."""
    return _encode_associated_data("conversation-keys", creator, peer,
                                   wrapped_for_creator.hex(), wrapped_for_peer.hex())


def sign_conversation_keys(private_key: rsa.RSAPrivateKey, creator: str, peer: str,
                           wrapped_for_creator: bytes, wrapped_for_peer: bytes) -> bytes:
    """Konuşmayı başlatan kişi, anahtar paketini kendi özel anahtarıyla imzalar."""
    return rsa.sign(_conversation_keys_message(creator, peer, wrapped_for_creator,
                                               wrapped_for_peer), private_key)


def verify_conversation_keys(creator_public_key: rsa.RSAPublicKey, creator: str, peer: str,
                             wrapped_for_creator: bytes, wrapped_for_peer: bytes,
                             signature: bytes) -> bool:
    """Anahtar paketinin gerçekten 'creator' tarafından oluşturulduğunu doğrular."""
    return rsa.verify(_conversation_keys_message(creator, peer, wrapped_for_creator,
                                                 wrapped_for_peer),
                      signature, creator_public_key)
