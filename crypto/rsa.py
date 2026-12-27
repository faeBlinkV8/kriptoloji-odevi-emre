"""
RSA açık anahtarlı şifreleme, sıfırdan uygulama.

Projedeki rolü:
    RSA mesajların kendisini şifrelemek için KULLANILMAZ (yavaştır ve yalnızca
    küçük veri şifreleyebilir – Hafta 9). Her kullanıcı ikilisi için üretilen
    32 baytlık oturum anahtarını, karşı tarafın açık anahtarıyla şifreleyip
    güvenle saklamak/iletmek için kullanılır (hibrit yapı).

Anahtar üretimi (Hafta 2 ve 9):
    1. İki büyük ve farklı asal sayı seçilir: p, q        (Miller–Rabin testi)
    2. n = p · q                                          (modül, açık)
    3. φ(n) = (p − 1)(q − 1)                              (Euler totient, gizli)
    4. e seçilir: 1 < e < φ(n) ve gcd(e, φ(n)) = 1        (açık üs, 65537)
    5. d = e⁻¹ mod φ(n), yani e · d ≡ 1 (mod φ(n))        (genişletilmiş Öklid)
    Açık anahtar: (n, e)      Özel anahtar: (n, d)   [p, q, φ(n) de gizli tutulur]

Şifreleme / çözme:
    c = m^e mod n        m = c^d mod n

Neden doğru çalışır? (Euler teoremi)
    e·d = 1 + k·φ(n)  ⇒  m^(e·d) = m · (m^φ(n))^k ≡ m · 1^k ≡ m  (mod n)

Neden güvenli?
    n herkese açıktır; ancak n'den p ve q'yu bulmak (çarpanlara ayırma) büyük
    sayılar için pratikte imkânsızdır. p ve q bilinmeden φ(n), dolayısıyla d
    hesaplanamaz.

Dolgu (padding):
    "Ders kitabı RSA'sı" (doğrudan m^e) deterministiktir: aynı mesaj her zaman
    aynı şifreli metni verir ve küçük mesajlar için zayıftır. Bu yüzden mesaj,
    şifrelenmeden önce PKCS#1 v1.5 (tür 2) yapısıyla rastgele baytlarla
    doldurulur:
        EM = 0x00 ‖ 0x02 ‖ PS (en az 8 adet sıfır olmayan rastgele bayt) ‖ 0x00 ‖ M

Dijital imza (bölüm 6):
    Aynı anahtar çifti ters yönde kullanılarak veri imzalanır. Uygulamada
    konuşma anahtarı paketini oluşturan kişi paketi imzalar; böylece sunucu
    sahte bir konuşma anahtarı uyduramaz.
"""

from dataclasses import dataclass

from .hmac import constant_time_equal
from .modes import DecryptionError
from .random_util import random_below, random_bits, random_bytes
from .sha256 import sha256

DEFAULT_KEY_BITS = 2048
DEFAULT_PUBLIC_EXPONENT = 65537  # 2^16 + 1: asal, şifrelemeyi hızlı yapar
MILLER_RABIN_ROUNDS = 40         # yanlışlıkla asal deme olasılığı ≤ 4^-40


# ---------------------------------------------------------------------------
# 1) Sayı teorisi yardımcıları (Hafta 2)
# ---------------------------------------------------------------------------


def gcd(a: int, b: int) -> int:
    """Öklid algoritması: a ve b'nin en büyük ortak böleni (EBOB)."""
    while b:
        a, b = b, a % b
    return abs(a)


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Genişletilmiş Öklid algoritması.

    a·x + b·y = gcd(a, b) eşitliğini sağlayan (gcd, x, y) üçlüsünü döndürür.
    Modüler ters bulmak için kullanılır.
    """
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    return old_r, old_x, old_y


def mod_inverse(a: int, m: int) -> int:
    """a'nın mod m'deki çarpmaya göre tersini bulur: a · x ≡ 1 (mod m).

    Ters yalnızca gcd(a, m) = 1 ise vardır. RSA'da e ile φ(n)'in aralarında
    asal olması bu yüzden zorunludur; aksi halde d bulunamaz.
    """
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError("Modüler ters yok: sayılar aralarında asal değil.")
    return x % m


def mod_pow(base: int, exponent: int, modulus: int) -> int:
    """Hızlı modüler üs alma (kare al ve çarp yöntemi): base^exponent mod modulus.

    Üs ikili tabanda soldan sağa okunur. Her bitte sonucun karesi alınır;
    bit 1 ise ayrıca taban ile çarpılır. Her adımda mod alındığı için sayılar
    hiçbir zaman modülden çok büyümez (Hafta 2: (a·b) mod n = ((a mod n)(b mod n)) mod n).
    """
    if modulus == 1:
        return 0
    result = 1
    base %= modulus
    for bit in bin(exponent)[2:]:
        result = (result * result) % modulus
        if bit == "1":
            result = (result * base) % modulus
    return result


# ---------------------------------------------------------------------------
# 2) Asal sayı üretimi
# ---------------------------------------------------------------------------

# Küçük asallar: adayların çoğunu pahalı Miller–Rabin'e gerek kalmadan eler.
_SMALL_PRIMES = [p for p in range(2, 1000)
                 if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def is_probable_prime(n: int, rounds: int = MILLER_RABIN_ROUNDS) -> bool:
    """Miller–Rabin olasılıksal asallık testi.

    n − 1 = 2^s · d (d tek) yazılır. Rastgele bir a tabanı için
        a^d ≡ 1  veya  a^(2^r · d) ≡ −1 (mod n)  (0 ≤ r < s)
    koşullarından biri sağlanmıyorsa n kesinlikle bileşiktir. Her turda
    bileşik bir sayının yanlışlıkla geçme olasılığı en fazla 1/4'tür.
    """
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # n − 1 = 2^s · d
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = 2 + random_below(n - 3)          # a ∈ [2, n − 2]
        x = mod_pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False                     # a, n'nin bileşik olduğunu kanıtladı
    return True


def generate_prime(bits: int) -> int:
    """Tam olarak `bits` bit uzunluğunda rastgele bir (olası) asal üretir.

    En üstteki iki bit 1 yapılır: iki asalın çarpımı n, tam olarak 2·bits
    bit uzunluğunda olur. En alttaki bit 1 yapılır: aday tek sayı olur.
    """
    if bits < 8:
        raise ValueError("Asal uzunluğu en az 8 bit olmalıdır.")
    while True:
        candidate = random_bits(bits) | (0b11 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


# ---------------------------------------------------------------------------
# 3) Anahtarlar
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RSAPublicKey:
    """Açık anahtar (n, e). Herkesle paylaşılabilir; veritabanında saklanır."""

    n: int
    e: int

    @property
    def size_bytes(self) -> int:
        """Modülün bayt cinsinden uzunluğu (2048 bit için 256)."""
        return (self.n.bit_length() + 7) // 8

    def to_dict(self) -> dict:
        return {"n": format(self.n, "x"), "e": format(self.e, "x")}

    @classmethod
    def from_dict(cls, data: dict) -> "RSAPublicKey":
        return cls(n=int(data["n"], 16), e=int(data["e"], 16))


@dataclass(frozen=True)
class RSAPrivateKey:
    """Özel anahtar. Asla düz halde saklanmaz/gönderilmez.

    p ve q de saklanır; çünkü bunlar ele geçerse d zaten hesaplanabilir
    (yani p, q ve d aynı gizlilik düzeyindedir).
    """

    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(self.n, self.e)

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def to_dict(self) -> dict:
        return {k: format(getattr(self, k), "x") for k in ("n", "e", "d", "p", "q")}

    @classmethod
    def from_dict(cls, data: dict) -> "RSAPrivateKey":
        return cls(**{k: int(data[k], 16) for k in ("n", "e", "d", "p", "q")})


def generate_keypair(bits: int = DEFAULT_KEY_BITS,
                     e: int = DEFAULT_PUBLIC_EXPONENT) -> RSAPrivateKey:
    """RSA anahtar çifti üretir (özel anahtar nesnesi açık anahtarı da içerir)."""
    if bits < 64 or bits % 2:
        raise ValueError("Anahtar uzunluğu çift ve en az 64 bit olmalıdır.")
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) != 1:
            continue  # e'nin φ(n)'de tersi yok → başka asallarla yeniden dene
        n = p * q
        d = mod_inverse(e, phi)
        return RSAPrivateKey(n=n, e=e, d=d, p=p, q=q)


# ---------------------------------------------------------------------------
# 4) Ders kitabı RSA (dolgusuz, tam sayı üzerinde)
# ---------------------------------------------------------------------------


def encrypt_int(m: int, public_key: RSAPublicKey) -> int:
    """c = m^e mod n"""
    if not 0 <= m < public_key.n:
        raise ValueError("Mesaj sayısı 0 ≤ m < n aralığında olmalıdır.")
    return mod_pow(m, public_key.e, public_key.n)


def decrypt_int(c: int, private_key: RSAPrivateKey) -> int:
    """m = c^d mod n"""
    if not 0 <= c < private_key.n:
        raise ValueError("Şifreli sayı 0 ≤ c < n aralığında olmalıdır.")
    return mod_pow(c, private_key.d, private_key.n)


# ---------------------------------------------------------------------------
# 5) Dolgulu RSA (uygulamanın kullandığı)
# ---------------------------------------------------------------------------

_MIN_PADDING = 8  # en az 8 rastgele bayt


def _nonzero_random_bytes(length: int) -> bytes:
    """Hiçbiri 0x00 olmayan rastgele baytlar (0x00 ayraç olarak kullanılır)."""
    out = bytearray()
    while len(out) < length:
        out += bytes(b for b in random_bytes(length - len(out)) if b != 0)
    return bytes(out)


def encrypt(message: bytes, public_key: RSAPublicKey) -> bytes:
    """Kısa bir mesajı (ör. 32 baytlık oturum anahtarı) dolgulu RSA ile şifreler.

    Rastgele dolgu sayesinde aynı mesaj her seferinde farklı şifrelenir.
    Çıktı uzunluğu modül uzunluğuna eşittir (2048 bit için 256 bayt).
    """
    k = public_key.size_bytes
    if len(message) > k - 3 - _MIN_PADDING:
        raise ValueError(f"Mesaj çok uzun: en fazla {k - 3 - _MIN_PADDING} bayt olabilir.")
    padding = _nonzero_random_bytes(k - 3 - len(message))
    encoded = b"\x00\x02" + padding + b"\x00" + message
    c = encrypt_int(int.from_bytes(encoded, "big"), public_key)
    return c.to_bytes(k, "big")


def decrypt(ciphertext: bytes, private_key: RSAPrivateKey) -> bytes:
    """Dolgulu RSA şifreli metnini çözer ve dolguyu kaldırır.

    Biçim hatalarında tek tip genel hata verilir (dolgu kâhini saldırılarına
    bilgi sızdırmamak için).
    """
    k = private_key.size_bytes
    if len(ciphertext) != k:
        raise DecryptionError("Şifre çözme başarısız.")
    c = int.from_bytes(ciphertext, "big")
    if c >= private_key.n:
        raise DecryptionError("Şifre çözme başarısız.")
    encoded = decrypt_int(c, private_key).to_bytes(k, "big")

    separator = encoded.find(b"\x00", 2)  # dolgu sonrası ilk 0x00
    if (encoded[0] != 0x00 or encoded[1] != 0x02
            or separator < 2 + _MIN_PADDING):
        raise DecryptionError("Şifre çözme başarısız.")
    return encoded[separator + 1:]


# ---------------------------------------------------------------------------
# 6) RSA dijital imza: PKCS#1 v1.5 + SHA-256 (RFC 8017, bölüm 8.2 ve 9.2)
# ---------------------------------------------------------------------------
#
# Şifrelemenin tersi yönde çalışır (Hafta 12 – dijital imza):
#     imza    s = EM^d mod n     (yalnızca ÖZEL anahtar sahibi üretebilir)
#     doğrulama EM' = s^e mod n  (AÇIK anahtarı bilen herkes kontrol edebilir)
#
# İmzalanan şey mesajın kendisi değil, SHA-256 özetidir. Özet, hangi özet
# algoritmasının kullanıldığını belirten sabit bir ön ek (DigestInfo) ile
# birlikte şu biçimde kodlanır:
#     EM = 0x00 ‖ 0x01 ‖ PS (0xFF baytları, en az 8 adet) ‖ 0x00 ‖ DigestInfo ‖ H
#
# Şifrelemedeki dolgudan farkı: dolgu rastgele değil, sabittir (0xFF). İmza
# deterministiktir; aynı mesaj ve aynı anahtar her zaman aynı imzayı verir.

# DigestInfo ön eki (ASN.1 DER): "bu bir SHA-256 özetidir" (RFC 8017, 9.2 not 1)
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def _emsa_pkcs1_v15_encode(message: bytes, k: int) -> bytes:
    """İmzalanacak bloğu (EM) oluşturur. k: modülün bayt uzunluğu."""
    t = SHA256_DIGEST_INFO + sha256(message)
    if k < len(t) + 3 + _MIN_PADDING:
        raise ValueError("Anahtar imza için çok kısa.")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def sign(message: bytes, private_key: RSAPrivateKey) -> bytes:
    """Mesajı ÖZEL anahtarla imzalar. Çıktı uzunluğu modül uzunluğuna eşittir."""
    k = private_key.size_bytes
    em = _emsa_pkcs1_v15_encode(message, k)
    s = decrypt_int(int.from_bytes(em, "big"), private_key)  # s = EM^d mod n
    return s.to_bytes(k, "big")


def verify(message: bytes, signature: bytes, public_key: RSAPublicKey) -> bool:
    """İmzayı AÇIK anahtarla doğrular; geçerliyse True döner.

    İmzadan elde edilen blok, beklenen blokla birebir karşılaştırılır
    (bloğu ayrıştırmaya çalışmak, bilinen imza sahteciliği saldırılarına
    açık kapı bırakabilir).
    """
    k = public_key.size_bytes
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= public_key.n:
        return False
    em = encrypt_int(s, public_key).to_bytes(k, "big")  # EM' = s^e mod n
    return constant_time_equal(em, _emsa_pkcs1_v15_encode(message, k))
