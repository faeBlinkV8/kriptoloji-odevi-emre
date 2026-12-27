"""
Veritabanı erişim katmanı (Repository kalıbı).

SQL sorguları yalnızca bu dosyada bulunur. Üst katman (api.py) tablo
yapısını bilmez; bu sınıfların metodlarını çağırır. Bu katman da hiçbir
şifreleme işlemi yapmaz; kendisine verilen şifreli baytları olduğu gibi saklar.
"""

from dataclasses import dataclass

from .db import Database


@dataclass(frozen=True)
class UserRecord:
    id: int
    username: str
    pwd_salt: bytes
    pwd_iterations: int
    auth_verifier: bytes
    rsa_public_n: str
    rsa_public_e: str
    private_key_iv: bytes
    private_key_ciphertext: bytes
    private_key_tag: bytes


_USER_COLUMNS = ("id, username, pwd_salt, pwd_iterations, auth_verifier, "
                 "rsa_public_n, rsa_public_e, private_key_iv, "
                 "private_key_ciphertext, private_key_tag")


def _to_user(row) -> UserRecord | None:
    if row is None:
        return None
    return UserRecord(row[0], row[1], bytes(row[2]), row[3], bytes(row[4]),
                      row[5], row[6], bytes(row[7]), bytes(row[8]), bytes(row[9]))


class UserRepository:

    def __init__(self, db: Database) -> None:
        self._db = db

    def create(self, username: str, pwd_salt: bytes, pwd_iterations: int,
               auth_verifier: bytes, rsa_public_n: str, rsa_public_e: str,
               private_key_iv: bytes, private_key_ciphertext: bytes,
               private_key_tag: bytes) -> int:
        """Yeni kullanıcı ekler; kullanıcı adı alınmışsa psycopg UniqueViolation fırlatır."""
        with self._db.connect() as conn:
            row = conn.execute(
                "INSERT INTO users (username, pwd_salt, pwd_iterations, auth_verifier, "
                "rsa_public_n, rsa_public_e, private_key_iv, private_key_ciphertext, "
                "private_key_tag) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                (username, pwd_salt, pwd_iterations, auth_verifier, rsa_public_n,
                 rsa_public_e, private_key_iv, private_key_ciphertext, private_key_tag),
            ).fetchone()
        return row[0]

    def get_by_username(self, username: str) -> UserRecord | None:
        with self._db.connect() as conn:
            return _to_user(conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE username = %s",
                (username,)).fetchone())

    def get_by_id(self, user_id: int) -> UserRecord | None:
        with self._db.connect() as conn:
            return _to_user(conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE id = %s",
                (user_id,)).fetchone())

    def list_public(self) -> list[tuple[int, str, str, str]]:
        """Tüm kullanıcıların (id, ad, n, e) bilgisi – yalnızca açık bilgiler."""
        with self._db.connect() as conn:
            return conn.execute(
                "SELECT id, username, rsa_public_n, rsa_public_e FROM users ORDER BY username"
            ).fetchall()


@dataclass(frozen=True)
class ConversationRecord:
    """Bir kullanıcının gözünden konuşma kaydı."""

    id: int
    peer_id: int
    peer_name: str
    own_wrapped_key: bytes       # kullanıcının kendi açık anahtarıyla şifreli kopya
    peer_wrapped_key: bytes      # karşı tarafın kopyası (imzayı doğrulamak için gerekir)
    creator: str | None          # konuşmayı başlatan (eski kayıtlarda boş)
    signature: bytes | None      # başlatanın anahtar paketine attığı imza


class ConversationRepository:

    def __init__(self, db: Database) -> None:
        self._db = db

    @staticmethod
    def _ordered(a: int, b: int) -> tuple[int, int]:
        return (a, b) if a < b else (b, a)

    def find_between(self, user_a: int, user_b: int) -> int | None:
        low, high = self._ordered(user_a, user_b)
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT id FROM conversations WHERE user_low_id = %s AND user_high_id = %s",
                (low, high)).fetchone()
        return row[0] if row else None

    def create(self, user_a: int, user_b: int,
               wrapped_for_a: bytes, wrapped_for_b: bytes, signature: bytes) -> int:
        """Konuşmayı ve iki şifreli anahtar kopyasını TEK işlemde ekler.

        user_a konuşmayı başlatan kişidir; signature onun anahtar paketine attığı imzadır.
        """
        low, high = self._ordered(user_a, user_b)
        with self._db.connect() as conn:
            conv_id = conn.execute(
                "INSERT INTO conversations (user_low_id, user_high_id, creator_id, key_signature) "
                "VALUES (%s, %s, %s, %s) RETURNING id",
                (low, high, user_a, signature)).fetchone()[0]
            conn.execute(
                "INSERT INTO conversation_keys (conversation_id, user_id, wrapped_key) "
                "VALUES (%s, %s, %s), (%s, %s, %s)",
                (conv_id, user_a, wrapped_for_a, conv_id, user_b, wrapped_for_b))
        return conv_id

    def participants(self, conversation_id: int) -> tuple[int, int] | None:
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT user_low_id, user_high_id FROM conversations WHERE id = %s",
                (conversation_id,)).fetchone()
        return (row[0], row[1]) if row else None

    def list_for_user(self, user_id: int) -> list[ConversationRecord]:
        """Kullanıcının konuşmaları, imza doğrulaması için gereken bilgilerle birlikte."""
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT c.id, u.id, u.username, k_own.wrapped_key, k_peer.wrapped_key, "
                "       cr.username, c.key_signature "
                "FROM conversations c "
                "JOIN users u ON u.id = CASE WHEN c.user_low_id = %s "
                "                            THEN c.user_high_id ELSE c.user_low_id END "
                "JOIN conversation_keys k_own "
                "     ON k_own.conversation_id = c.id AND k_own.user_id = %s "
                "JOIN conversation_keys k_peer "
                "     ON k_peer.conversation_id = c.id AND k_peer.user_id = u.id "
                "LEFT JOIN users cr ON cr.id = c.creator_id "
                "WHERE %s IN (c.user_low_id, c.user_high_id) ORDER BY c.id",
                (user_id, user_id, user_id)).fetchall()
        return [ConversationRecord(r[0], r[1], r[2], bytes(r[3]), bytes(r[4]), r[5],
                                   bytes(r[6]) if r[6] is not None else None)
                for r in rows]


@dataclass(frozen=True)
class MessageRecord:
    id: int
    conversation_id: int
    sender_id: int
    sender: str
    receiver: str
    iv: bytes
    ciphertext: bytes
    tag: bytes
    created_at: str


_MESSAGE_SELECT = (
    "SELECT m.id, m.conversation_id, m.sender_id, s.username, r.username, "
    "m.iv, m.ciphertext, m.tag, m.created_at "
    "FROM messages m "
    "JOIN conversations c ON c.id = m.conversation_id "
    "JOIN users s ON s.id = m.sender_id "
    "JOIN users r ON r.id = CASE WHEN c.user_low_id = m.sender_id "
    "                            THEN c.user_high_id ELSE c.user_low_id END "
)


def _to_message(row) -> MessageRecord:
    return MessageRecord(row[0], row[1], row[2], row[3], row[4], bytes(row[5]),
                         bytes(row[6]), bytes(row[7]), row[8].isoformat())


class MessageRepository:

    def __init__(self, db: Database) -> None:
        self._db = db

    def add(self, conversation_id: int, sender_id: int,
            iv: bytes, ciphertext: bytes, tag: bytes) -> tuple[int, str]:
        with self._db.connect() as conn:
            row = conn.execute(
                "INSERT INTO messages (conversation_id, sender_id, iv, ciphertext, tag) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING id, created_at",
                (conversation_id, sender_id, iv, ciphertext, tag)).fetchone()
        return row[0], row[1].isoformat()

    def list_for_conversation(self, conversation_id: int, after_id: int,
                              limit: int = 500) -> list[MessageRecord]:
        with self._db.connect() as conn:
            rows = conn.execute(
                _MESSAGE_SELECT + "WHERE m.conversation_id = %s AND m.id > %s "
                "ORDER BY m.id LIMIT %s", (conversation_id, after_id, limit)).fetchall()
        return [_to_message(r) for r in rows]

    def list_all(self, after_id: int, limit: int = 500) -> list[MessageRecord]:
        """Sistemdeki tüm mesajlar (şifreli) – 'Tüm Trafik' görünümü için."""
        with self._db.connect() as conn:
            rows = conn.execute(
                _MESSAGE_SELECT + "WHERE m.id > %s ORDER BY m.id LIMIT %s",
                (after_id, limit)).fetchall()
        return [_to_message(r) for r in rows]
