"""
Sunucu iş kuralları (HTTP'den bağımsız).

Her metod (ctx, body, query) alır ve (HTTP durum kodu, JSON sözlüğü) döndürür.
ctx: giriş yapmış kullanıcı (AuthContext) ya da herkese açık uçlar için None.

Sunucu burada hiçbir mesajı çözmez; elinde anahtar yoktur. Yalnızca:
    - gelen verinin biçimini doğrular (uzunluklar, alanlar),
    - kullanıcının ilgili konuşmanın tarafı olup olmadığını kontrol eder,
    - şifreli veriyi veritabanına yazar / okur,
    - loglara yalnızca şifreli veriyi yazar.
"""

import logging

import psycopg

from crypto.kdf import DEFAULT_ITERATIONS
from crypto.services import verify_auth_key

from .db import Database
from .repositories import ConversationRepository, MessageRepository, UserRepository
from .sessions import AuthContext, SessionStore

logger = logging.getLogger("kripto.server")

MAX_ITERATIONS = 10_000_000
MAX_MESSAGE_BYTES = 64 * 1024
MAX_PRIVATE_KEY_BYTES = 16 * 1024
MAX_WRAPPED_KEY_BYTES = 1024
LOG_HEX_LIMIT = 256  # logda gösterilecek en fazla onaltılık karakter


class ApiError(Exception):
    """İstemciye HTTP hata kodu ve Türkçe açıklama olarak dönen hata."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


# ---------------------------------------------------------------------------
# Girdi doğrulama yardımcıları
# ---------------------------------------------------------------------------


def _hex_field(data: dict, name: str, length: int | None = None,
               max_length: int | None = None) -> bytes:
    value = data.get(name)
    try:
        raw = bytes.fromhex(value)
    except (TypeError, ValueError):
        raise ApiError(400, f"'{name}' alanı geçerli onaltılık (hex) veri olmalıdır.")
    if length is not None and len(raw) != length:
        raise ApiError(400, f"'{name}' alanı {length} bayt olmalıdır.")
    if max_length is not None and len(raw) > max_length:
        raise ApiError(400, f"'{name}' alanı çok uzun.")
    return raw


def _int_field(data: dict, name: str, minimum: int = 0,
               maximum: int = 2**63 - 1, default: int | None = None) -> int:
    value = data.get(name, default)
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ApiError(400, f"'{name}' alanı tam sayı olmalıdır.")
    if not minimum <= number <= maximum:
        raise ApiError(400, f"'{name}' alanı izin verilen aralıkta değil.")
    return number


def _username_field(data: dict) -> str:
    name = data.get("username")
    if (not isinstance(name, str) or not 1 <= len(name) <= 32
            or not all(ch.isalnum() or ch in "_-." for ch in name)):
        raise ApiError(400, "Kullanıcı adı 1–32 karakter olmalı; harf, rakam ve _ - . içerebilir.")
    return name


def _short_hex(data: bytes) -> str:
    """Log satırı için onaltılık gösterim (çok uzunsa kısaltılır)."""
    text = data.hex()
    return text if len(text) <= LOG_HEX_LIMIT else text[:LOG_HEX_LIMIT] + "…"


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------


class ChatAPI:

    def __init__(self, db: Database, sessions: SessionStore) -> None:
        self.users = UserRepository(db)
        self.conversations = ConversationRepository(db)
        self.messages = MessageRepository(db)
        self.sessions = sessions

    # --- Hesap işlemleri ----------------------------------------------------

    def register(self, ctx, body: dict, query: dict):
        """Yeni hesap. İstemci tuzu, doğrulayıcıyı ve anahtarları kendisi üretip gönderir."""
        username = _username_field(body)
        salt = _hex_field(body, "salt", length=16)
        iterations = _int_field(body, "iterations", 1, MAX_ITERATIONS)
        verifier = _hex_field(body, "verifier", length=32)

        public_key = body.get("public_key") or {}
        try:
            n, e = int(public_key["n"], 16), int(public_key["e"], 16)
        except (KeyError, TypeError, ValueError):
            raise ApiError(400, "'public_key' alanı geçersiz.")
        if not 512 <= n.bit_length() <= 8192 or e < 3 or e % 2 == 0:
            raise ApiError(400, "'public_key' değerleri geçersiz.")

        private = body.get("encrypted_private_key") or {}
        if not isinstance(private, dict):
            raise ApiError(400, "'encrypted_private_key' alanı geçersiz.")
        pk_iv = _hex_field(private, "iv", length=16)
        pk_ct = _hex_field(private, "ciphertext", max_length=MAX_PRIVATE_KEY_BYTES)
        pk_tag = _hex_field(private, "tag", length=32)

        try:
            user_id = self.users.create(username, salt, iterations, verifier,
                                        format(n, "x"), format(e, "x"), pk_iv, pk_ct, pk_tag)
        except psycopg.errors.UniqueViolation:
            raise ApiError(409, "Bu kullanıcı adı zaten alınmış.")

        logger.info("Kayıt: kullanici=%s id=%d tuz=%s tekrar=%d dogrulayici=%s "
                    "sifreli_ozel_anahtar=%d bayt",
                    username, user_id, salt.hex(), iterations, verifier.hex(), len(pk_ct))
        return 201, {"user_id": user_id}

    def salt(self, ctx, body: dict, query: dict):
        """Giriş öncesi: istemcinin PBKDF2 hesaplayabilmesi için tuz ve tekrar sayısı."""
        username = _username_field(query)
        user = self.users.get_by_username(username)
        if user is None:
            return 200, {"salt": self.sessions.fake_salt(username).hex(),
                         "iterations": DEFAULT_ITERATIONS}
        return 200, {"salt": user.pwd_salt.hex(), "iterations": user.pwd_iterations}

    def login(self, ctx, body: dict, query: dict):
        """Giriş: istemci paroladan türettiği auth_key'i gönderir (parola gelmez)."""
        username = _username_field(body)
        auth_key = _hex_field(body, "auth_key", length=32)
        user = self.users.get_by_username(username)
        if user is None or not verify_auth_key(auth_key, user.auth_verifier):
            logger.info("Basarisiz giris: kullanici=%s", username)
            raise ApiError(401, "Kullanıcı adı veya parola hatalı.")

        token = self.sessions.create(user.id, user.username)
        logger.info("Giris: kullanici=%s id=%d", user.username, user.id)
        return 200, {
            "token": token,
            "user_id": user.id,
            "username": user.username,
            "public_key": {"n": user.rsa_public_n, "e": user.rsa_public_e},
            # Özel anahtar ŞİFRELİ olarak döner; yalnızca parolayı bilen istemci açabilir.
            "encrypted_private_key": {
                "iv": user.private_key_iv.hex(),
                "ciphertext": user.private_key_ciphertext.hex(),
                "tag": user.private_key_tag.hex(),
            },
        }

    def logout(self, ctx: AuthContext, body: dict, query: dict):
        self.sessions.revoke(ctx.token)
        logger.info("Cikis: kullanici=%s", ctx.username)
        return 200, {"ok": True}

    def list_users(self, ctx: AuthContext, body: dict, query: dict):
        """Tüm kullanıcıların adı ve AÇIK anahtarı (konuşma anahtarını sarmak için gerekir)."""
        return 200, {"users": [
            {"id": uid, "username": name, "public_key": {"n": n, "e": e}}
            for uid, name, n, e in self.users.list_public()
        ]}

    # --- Konuşmalar ---------------------------------------------------------

    def list_conversations(self, ctx: AuthContext, body: dict, query: dict):
        """Kullanıcının konuşmaları: şifreli anahtar kopyaları ve başlatanın imzası.

        Karşı tarafın kopyası da gönderilir; imza iki kopyayı birlikte kapsadığı
        için doğrulamada gereklidir. O kopya karşı tarafın açık anahtarıyla
        şifreli olduğundan kullanıcı onu çözemez.
        """
        return 200, {"conversations": [
            {"id": c.id, "peer_id": c.peer_id, "peer": c.peer_name,
             "wrapped_key": c.own_wrapped_key.hex(),
             "peer_wrapped_key": c.peer_wrapped_key.hex(),
             "creator": c.creator,
             "signature": c.signature.hex() if c.signature is not None else None}
            for c in self.conversations.list_for_user(ctx.user_id)
        ]}

    def create_conversation(self, ctx: AuthContext, body: dict, query: dict):
        """Yeni ikili konuşma: istemci oturum sırrını üretir, iki şifreli kopyasını gönderir."""
        peer_id = _int_field(body, "peer_id", 1)
        if peer_id == ctx.user_id:
            raise ApiError(400, "Kendinizle konuşma başlatamazsınız.")
        if self.users.get_by_id(peer_id) is None:
            raise ApiError(404, "Kullanıcı bulunamadı.")
        wrapped_self = _hex_field(body, "wrapped_key_self", max_length=MAX_WRAPPED_KEY_BYTES)
        wrapped_peer = _hex_field(body, "wrapped_key_peer", max_length=MAX_WRAPPED_KEY_BYTES)
        signature = _hex_field(body, "signature", max_length=MAX_WRAPPED_KEY_BYTES)
        if not signature:
            raise ApiError(400, "Konuşma anahtarı paketi imzalanmış olmalıdır.")

        existing = self.conversations.find_between(ctx.user_id, peer_id)
        if existing is not None:
            raise ApiError(409, "Bu kullanıcıyla zaten bir konuşma var.")
        try:
            conv_id = self.conversations.create(ctx.user_id, peer_id, wrapped_self,
                                                wrapped_peer, signature)
        except psycopg.errors.UniqueViolation:
            raise ApiError(409, "Bu kullanıcıyla zaten bir konuşma var.")

        logger.info("Konusma olusturuldu: id=%d kullanicilar=%d,%d "
                    "sifreli_anahtar_1=%s sifreli_anahtar_2=%s imza=%s",
                    conv_id, ctx.user_id, peer_id,
                    _short_hex(wrapped_self), _short_hex(wrapped_peer), _short_hex(signature))
        return 201, {"conversation_id": conv_id}

    def _require_participant(self, ctx: AuthContext, conversation_id: int) -> None:
        participants = self.conversations.participants(conversation_id)
        if participants is None:
            raise ApiError(404, "Konuşma bulunamadı.")
        if ctx.user_id not in participants:
            raise ApiError(403, "Bu konuşmanın katılımcısı değilsiniz.")

    # --- Mesajlar -----------------------------------------------------------

    def send_message(self, ctx: AuthContext, body: dict, query: dict):
        conv_id = _int_field(body, "conversation_id", 1)
        self._require_participant(ctx, conv_id)
        iv = _hex_field(body, "iv", length=16)
        ciphertext = _hex_field(body, "ciphertext", max_length=MAX_MESSAGE_BYTES)
        tag = _hex_field(body, "tag", length=32)
        if len(ciphertext) == 0 or len(ciphertext) % 16:
            raise ApiError(400, "Şifreli metin uzunluğu 16'nın katı olmalıdır.")

        msg_id, created_at = self.messages.add(conv_id, ctx.user_id, iv, ciphertext, tag)
        # Backend logu: mesaj yalnızca ŞİFRELİ haliyle kaydedilir (Kriter 3).
        logger.info("Mesaj kaydedildi: id=%d konusma=%d gonderen=%s iv=%s "
                    "sifreli_metin=%s etiket=%s",
                    msg_id, conv_id, ctx.username, iv.hex(),
                    _short_hex(ciphertext), tag.hex())
        return 201, {"id": msg_id, "created_at": created_at}

    @staticmethod
    def _message_json(m) -> dict:
        return {
            "id": m.id, "conversation_id": m.conversation_id,
            "sender_id": m.sender_id, "sender": m.sender, "receiver": m.receiver,
            "iv": m.iv.hex(), "ciphertext": m.ciphertext.hex(), "tag": m.tag.hex(),
            "created_at": m.created_at,
        }

    def get_messages(self, ctx: AuthContext, body: dict, query: dict):
        """Bir konuşmanın mesajları (yalnızca katılımcılara, şifreli olarak)."""
        conv_id = _int_field(query, "conversation_id", 1)
        after_id = _int_field(query, "after_id", 0, default=0)
        self._require_participant(ctx, conv_id)
        records = self.messages.list_for_conversation(conv_id, after_id)
        return 200, {"messages": [self._message_json(m) for m in records]}

    def get_traffic(self, ctx: AuthContext, body: dict, query: dict):
        """Sistemdeki TÜM mesajlar, şifreli halleriyle.

        Bilerek herkese açıktır: sunucudan geçen trafiğin yalnızca şifreli
        veri olduğunu ve üçüncü kişinin bu veriden bir şey çıkaramadığını
        göstermek için kullanılır (Kriter 2 – izolasyon gösterimi).
        """
        after_id = _int_field(query, "after_id", 0, default=0)
        records = self.messages.list_all(after_id)
        return 200, {"messages": [self._message_json(m) for m in records]}
