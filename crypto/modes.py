"""
Blok şifre çalışma modu: CBC (Cipher Block Chaining) ve PKCS#7 dolgu.

Neden bir moda ihtiyaç var?
    AES tek başına yalnızca 16 baytlık TEK bir bloğu şifreler. Mesajlar ise
    herhangi bir uzunlukta olabilir. Çalışma modu, blok şifreyi art arda
    güvenli biçimde kullanmanın kuralıdır.

Neden ECB değil de CBC?
    ECB'de aynı açık metin bloğu her zaman aynı şifreli bloğu üretir ve
    mesajdaki kalıplar şifreli metne sızar. CBC'de her blok, şifrelenmeden
    önce bir önceki ŞİFRELİ blokla XOR'lanır:

        C0 = IV
        Ci = E_K( Pi ⊕ Ci-1 )          (şifreleme)
        Pi = D_K( Ci ) ⊕ Ci-1          (çözme)

    Her mesaj için yeni ve rastgele bir IV (başlatma vektörü) seçildiğinden,
    aynı mesaj iki kez gönderilse bile şifreli metinler tamamen farklı olur.

Dolgu (PKCS#7):
    Mesaj uzunluğu 16'nın katı değilse sona N adet N değerli bayt eklenir
    (N = 1..16). Uzunluk zaten 16'nın katıysa, sona 16 adet 0x10 baytı
    eklenir; böylece çözmede dolgunun nerede başladığı her zaman bellidir.

Not: CBC yalnızca GİZLİLİK sağlar, bütünlük sağlamaz. Şifreli metnin
değiştirilip değiştirilmediği ayrıca HMAC ile kontrol edilecektir.
"""

from .base import BlockCipher
from .random_util import random_bytes


class DecryptionError(ValueError):
    """Şifre çözme başarısız olduğunda fırlatılır.

    Hata mesajı bilerek genel tutulur: "dolgu hatalı" ile "başka bir hata"
    ayrı ayrı bildirilirse saldırgan bu farkı kullanarak şifreli metni
    çözebilir (padding oracle saldırısı, Hafta 6).
    """


# ---------------------------------------------------------------------------
# PKCS#7 dolgu
# ---------------------------------------------------------------------------


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """Veriyi blok uzunluğunun tam katına tamamlar."""
    pad_len = block_size - (len(data) % block_size)  # 1..block_size
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    """PKCS#7 dolgusunu doğrular ve kaldırır.

    Dolgu baytlarının hepsi tek tek kontrol edilir; herhangi bir tutarsızlıkta
    aynı genel hata fırlatılır.
    """
    if len(data) == 0 or len(data) % block_size != 0:
        raise DecryptionError("Şifre çözme başarısız.")
    pad_len = data[-1]  # son bayt, kaç bayt dolgu eklendiğini söyler
    if not 1 <= pad_len <= block_size:
        raise DecryptionError("Şifre çözme başarısız.")
    # Son pad_len baytın hepsi pad_len değerinde olmalı.
    # İlk hatada durmadan tüm baytlar karşılaştırılır (farklar OR'lanır).
    diff = 0
    for b in data[-pad_len:]:
        diff |= b ^ pad_len
    if diff != 0:
        raise DecryptionError("Şifre çözme başarısız.")
    return data[:-pad_len]


# ---------------------------------------------------------------------------
# CBC modu
# ---------------------------------------------------------------------------


def _xor(a: bytes, b: bytes) -> bytes:
    """Eşit uzunluktaki iki bayt dizisini XOR'lar."""
    return bytes(x ^ y for x, y in zip(a, b))


class CBCMode:
    """Herhangi bir blok şifreyle (ör. AES128) CBC modunda şifreleme.

    Kullanım:
        cbc = CBCMode(AES128(anahtar))
        iv, sifreli = cbc.encrypt(mesaj_baytlari)   # IV otomatik ve rastgele
        mesaj = cbc.decrypt(iv, sifreli)

    IV gizli değildir; şifreli metinle birlikte saklanır/gönderilir.
    Ancak her şifrelemede YENİ ve RASTGELE olmalıdır.
    """

    def __init__(self, cipher: BlockCipher) -> None:
        # Mod, somut AES sınıfına değil BlockCipher arayüzüne bağımlıdır.
        self.cipher = cipher
        self.block_size = cipher.block_size

    # --- Dolgusuz çekirdek işlemler (yalnızca tam bloklar) ------------------

    def encrypt_blocks(self, iv: bytes, data: bytes) -> bytes:
        """Uzunluğu blok katı olan veriyi dolgu eklemeden CBC ile şifreler."""
        self._check_iv(iv)
        if len(data) % self.block_size != 0:
            raise ValueError("Veri uzunluğu blok uzunluğunun katı olmalıdır.")
        previous = iv
        out = bytearray()
        for i in range(0, len(data), self.block_size):
            block = data[i: i + self.block_size]
            # Ci = E_K(Pi ⊕ Ci-1)
            encrypted = self.cipher.encrypt_block(_xor(block, previous))
            out += encrypted
            previous = encrypted  # zincirleme: bir sonraki blok bunu kullanır
        return bytes(out)

    def decrypt_blocks(self, iv: bytes, data: bytes) -> bytes:
        """CBC şifreli tam blokları çözer (dolgu kaldırılmaz)."""
        self._check_iv(iv)
        if len(data) == 0 or len(data) % self.block_size != 0:
            raise DecryptionError("Şifre çözme başarısız.")
        previous = iv
        out = bytearray()
        for i in range(0, len(data), self.block_size):
            block = data[i: i + self.block_size]
            # Pi = D_K(Ci) ⊕ Ci-1
            out += _xor(self.cipher.decrypt_block(block), previous)
            previous = block
        return bytes(out)

    # --- Uygulamanın kullanacağı işlemler ----------------------------------

    def encrypt(self, plaintext: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
        """Mesajı dolgu ekleyerek şifreler; (iv, şifreli_metin) döndürür.

        iv verilmezse rastgele üretilir. (iv parametresi yalnızca testlerde
        sabit değerle karşılaştırma yapmak için vardır.)
        """
        if iv is None:
            iv = random_bytes(self.block_size)
        padded = pkcs7_pad(plaintext, self.block_size)
        return iv, self.encrypt_blocks(iv, padded)

    def decrypt(self, iv: bytes, ciphertext: bytes) -> bytes:
        """Şifreli metni çözer ve dolguyu kaldırır."""
        padded = self.decrypt_blocks(iv, ciphertext)
        return pkcs7_unpad(padded, self.block_size)

    def _check_iv(self, iv: bytes) -> None:
        if not isinstance(iv, (bytes, bytearray)) or len(iv) != self.block_size:
            raise ValueError("IV uzunluğu blok uzunluğuna (16 bayt) eşit olmalıdır.")
