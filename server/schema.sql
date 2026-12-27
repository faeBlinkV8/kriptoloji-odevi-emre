-- KriptoChat veritabanı şeması (PostgreSQL)
--
-- Temel kural: Hiçbir tabloda mesajın, parolanın ya da özel anahtarın
-- DÜZ HALİ için bir sütun yoktur. Gizli olan her şey ya şifreli (ciphertext)
-- ya da özet (hash) olarak saklanır.

-- Kullanıcılar
CREATE TABLE IF NOT EXISTS users (
    id                      SERIAL PRIMARY KEY,
    username                VARCHAR(32) NOT NULL UNIQUE,
    -- Parola özetleme: tuz + tekrar sayısı (PBKDF2) ve giriş doğrulayıcısı.
    -- Parolanın kendisi hiçbir zaman sunucuya gelmez.
    pwd_salt                BYTEA NOT NULL CHECK (octet_length(pwd_salt) = 16),
    pwd_iterations          INTEGER NOT NULL CHECK (pwd_iterations > 0),
    auth_verifier           BYTEA NOT NULL CHECK (octet_length(auth_verifier) = 32),
    -- Açık RSA anahtarı (herkese açık bilgi, onaltılık metin)
    rsa_public_n            TEXT NOT NULL,
    rsa_public_e            TEXT NOT NULL,
    -- Özel RSA anahtarı: paroladan türetilen anahtarla AES-CBC + HMAC ile ŞİFRELİ
    private_key_iv          BYTEA NOT NULL CHECK (octet_length(private_key_iv) = 16),
    private_key_ciphertext  BYTEA NOT NULL,
    private_key_tag         BYTEA NOT NULL CHECK (octet_length(private_key_tag) = 32),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Konuşmalar: her kullanıcı ikilisi için tek kayıt (A–B, A–C, B–C)
CREATE TABLE IF NOT EXISTS conversations (
    id            SERIAL PRIMARY KEY,
    user_low_id   INTEGER NOT NULL REFERENCES users(id),
    user_high_id  INTEGER NOT NULL REFERENCES users(id),
    -- Konuşmayı başlatan kişi ve anahtar paketine attığı RSA imzası.
    -- Sunucu imzayı doğrulamaz, yalnızca saklar; doğrulamayı istemciler yapar
    -- (sunucu sahte bir anahtar paketi uyduramasın diye).
    creator_id    INTEGER REFERENCES users(id),
    key_signature BYTEA,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (user_low_id < user_high_id),          -- (A,B) ve (B,A) aynı ikili sayılır
    UNIQUE (user_low_id, user_high_id)
);

-- Önceki sürümle oluşturulmuş veritabanı için sütunları ekle (varsa dokunmaz).
-- Bu sütunları boş olan eski konuşmalar istemcide "imzasız" sayılır ve kullanılmaz.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS creator_id INTEGER REFERENCES users(id);
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS key_signature BYTEA;

-- Konuşma anahtarları: her ikilinin oturum sırrı, iki tarafın açık RSA
-- anahtarlarıyla AYRI AYRI şifrelenmiş iki kopya olarak saklanır.
CREATE TABLE IF NOT EXISTS conversation_keys (
    conversation_id  INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id          INTEGER NOT NULL REFERENCES users(id),
    wrapped_key      BYTEA NOT NULL,             -- RSA ile şifrelenmiş oturum sırrı
    PRIMARY KEY (conversation_id, user_id)
);

-- Mesajlar: yalnızca şifreli metin + IV + HMAC etiketi
CREATE TABLE IF NOT EXISTS messages (
    id               BIGSERIAL PRIMARY KEY,
    conversation_id  INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    sender_id        INTEGER NOT NULL REFERENCES users(id),
    iv               BYTEA NOT NULL CHECK (octet_length(iv) = 16),
    ciphertext       BYTEA NOT NULL CHECK (octet_length(ciphertext) % 16 = 0),
    tag              BYTEA NOT NULL CHECK (octet_length(tag) = 32),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS messages_conversation_idx ON messages (conversation_id, id);
