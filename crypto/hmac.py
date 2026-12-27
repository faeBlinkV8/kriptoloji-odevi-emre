"""
HMAC-SHA256 mesaj kimlik doğrulama kodu (RFC 2104 / FIPS 198-1), sıfırdan uygulama.

Ne işe yarar?
    Şifreleme (AES-CBC) mesajın GİZLİLİĞİNİ sağlar ama mesajın yolda
    değiştirilip değiştirilmediğini anlayamaz. HMAC, gizli bir anahtar ve
    hash fonksiyonu kullanarak mesaja bir "etiket" (tag) üretir:

        T = HMAC(K, M)

    Alıcı aynı anahtarla etiketi yeniden hesaplar. Etiketler aynıysa:
        - BÜTÜNLÜK: mesaj değiştirilmemiştir,
        - KİMLİK DOĞRULAMA: mesaj anahtarı bilen taraftan gelmiştir.

Matematiksel tanım:
    HMAC(K, M) = H( (K' ⊕ opad) ‖ H( (K' ⊕ ipad) ‖ M ) )

    H     : hash fonksiyonu (burada SHA-256, blok uzunluğu B = 64 bayt)
    K'    : anahtar B bayttan uzunsa önce H(K) alınır; sonra sağına
            B bayta kadar 0x00 eklenir
    ipad  : 0x36 baytının B kez tekrarı (iç dolgu)
    opad  : 0x5C baytının B kez tekrarı (dış dolgu)
    ‖     : art arda ekleme (birleştirme)

Neden iki kez hash?
    Tek bir H(K ‖ M) yapısı "uzunluk uzatma" saldırısına açıktır: saldırgan
    anahtarı bilmeden mesajın sonuna veri ekleyip geçerli bir etiket
    üretebilir. İç ve dış hash'in farklı anahtar türevleriyle (ipad/opad)
    iç içe kullanılması bu saldırıyı engeller.

Simetrik mi, asimetrik mi?
    Simetriktir: gönderen ve alıcı AYNI gizli anahtarı kullanır. (Dijital
    imzalar ise açık/özel anahtar çifti kullanır.)
"""

from .sha256 import SHA256

_BLOCK_SIZE = SHA256.block_size    # 64 bayt
_IPAD = 0x36
_OPAD = 0x5C


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """İki bayt dizisini sabit sürede karşılaştırır.

    Normal `a == b` karşılaştırması ilk farklı baytta durur. Saldırgan,
    cevap süresini ölçerek doğru etiketi bayt bayt tahmin edebilir
    (zamanlama saldırısı). Burada ilk farkta durulmaz; tüm baytların
    farkları OR'lanır ve en sonda tek bir karar verilir.
    """
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


class HMACSHA256:
    """Belirli bir anahtar için HMAC-SHA256 hesaplayıcı.

    Kullanım:
        mac = HMACSHA256(anahtar)
        etiket = mac.digest(mesaj)          # 32 bayt
        mac.verify(mesaj, etiket)           # True / False

    Performans notu: (K' ⊕ ipad) ve (K' ⊕ opad) blokları nesne
    oluşturulurken bir kez SHA-256'dan geçirilir ve bu ara durumlar
    saklanır. Her mesajda bu durumların kopyası kullanılır; böylece aynı
    anahtarla çok sayıda HMAC hesaplanırken (ör. PBKDF2) iş yükü yarıya iner.
    """

    digest_size = SHA256.digest_size  # 32 bayt

    def __init__(self, key: bytes) -> None:
        key = bytes(key)
        # 1) Anahtar blok uzunluğundan uzunsa önce hash'lenir.
        if len(key) > _BLOCK_SIZE:
            key = SHA256(key).digest()
        # 2) Sağına 0x00 eklenerek tam 64 bayta tamamlanır → K'
        key = key + b"\x00" * (_BLOCK_SIZE - len(key))

        # 3) İç ve dış anahtar blokları
        inner_key = bytes(k ^ _IPAD for k in key)   # K' ⊕ ipad
        outer_key = bytes(k ^ _OPAD for k in key)   # K' ⊕ opad

        # 4) Bu bloklar bir kez işlenip ara durumları saklanır.
        self._inner = SHA256(inner_key)
        self._outer = SHA256(outer_key)

    def digest(self, message: bytes) -> bytes:
        """Mesajın 32 baytlık HMAC etiketini hesaplar."""
        inner = self._inner.copy()
        inner.update(message)                  # H((K' ⊕ ipad) ‖ M)
        outer = self._outer.copy()
        outer.update(inner.digest())           # H((K' ⊕ opad) ‖ iç_özet)
        return outer.digest()

    def verify(self, message: bytes, tag: bytes) -> bool:
        """Gelen etiketin mesaja ait olup olmadığını sabit sürede kontrol eder."""
        return constant_time_equal(self.digest(message), tag)


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """Tek adımda HMAC-SHA256 hesaplar."""
    return HMACSHA256(key).digest(message)
