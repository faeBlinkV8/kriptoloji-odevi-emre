"""
Paroladan anahtar türetme ve parola özetleme: PBKDF2-HMAC-SHA256
(RFC 8018, Bölüm 5.2), sıfırdan uygulama.

Neden düz SHA-256 değil?
    Parolalar kısa ve tahmin edilebilir olduğu için saldırgan sözlükteki
    milyonlarca parolayı tek tek hash'leyip karşılaştırabilir (brute force,
    Hafta 2). İki önlem alınır:

    1) TUZ (salt): Her kullanıcı için rastgele 16 bayt. Aynı parolaya sahip
       iki kullanıcının özetleri farklı olur; önceden hesaplanmış tablolar
       (rainbow table) işe yaramaz.
    2) TEKRAR (iterations): HMAC binlerce kez art arda uygulanır. Doğru
       kullanıcı için birkaç saniyelik gecikme önemsizdir; ama saldırganın
       her TAHMİNİ de aynı süreyi alır ve brute force çok yavaşlar.

Algoritma:
    DK = T1 ‖ T2 ‖ ... (istenen uzunluğa kesilir)
    Ti = U1 ⊕ U2 ⊕ ... ⊕ Uc
        U1 = HMAC(P, S ‖ INT(i))      (INT(i): i'nin 4 baytlık big-endian hali)
        Uj = HMAC(P, Uj-1)
    P: parola, S: tuz, c: tekrar sayısı

Tekrar sayısı hakkında:
    Güncel öneriler (OWASP) PBKDF2-HMAC-SHA256 için 600.000 tekrardır. Bu
    projedeki SHA-256 saf Python ile sıfırdan yazıldığından saniyede yaklaşık
    4.000 HMAC hesaplanabilmektedir; 600.000 tekrar girişte ~2,5 dakika sürerdi.
    Bu nedenle 10.000 tekrar seçilmiştir (~2,5 saniye). Tekrar sayısı her
    kullanıcı kaydıyla birlikte saklanır, böylece ileride artırılabilir.
"""

from .hmac import HMACSHA256, constant_time_equal
from .random_util import random_bytes

DEFAULT_ITERATIONS = 10_000
SALT_SIZE = 16  # bayt


def pbkdf2_hmac_sha256(password: bytes, salt: bytes, iterations: int,
                       key_length: int = 32) -> bytes:
    """Paroladan `key_length` baytlık anahtar türetir."""
    if iterations < 1:
        raise ValueError("Tekrar sayısı en az 1 olmalıdır.")
    if key_length < 1:
        raise ValueError("Anahtar uzunluğu en az 1 bayt olmalıdır.")

    # Parola HMAC'in anahtarıdır; anahtarlı iç/dış bloklar bir kez hesaplanır.
    prf = HMACSHA256(password)
    block_count = -(-key_length // prf.digest_size)  # yukarı yuvarlanmış bölme

    output = bytearray()
    for i in range(1, block_count + 1):
        u = prf.digest(salt + i.to_bytes(4, "big"))   # U1
        t = int.from_bytes(u, "big")
        for _ in range(iterations - 1):
            u = prf.digest(u)                          # Uj = HMAC(P, Uj-1)
            t ^= int.from_bytes(u, "big")              # Ti = U1 ⊕ U2 ⊕ ...
        output += t.to_bytes(prf.digest_size, "big")
    return bytes(output[:key_length])


def derive_subkey(master_key: bytes, label: str, length: int = 32) -> bytes:
    """Ana anahtardan, etikete özgü bağımsız bir alt anahtar türetir.

    Aynı paroladan hem kimlik doğrulama hem de şifreleme anahtarı gerekir.
    Pahalı PBKDF2 işlemi bir kez yapılır; alt anahtarlar ucuz HMAC ile
    farklı etiketlerle ("auth", "enc", "mac" ...) türetilir. Etiketler farklı
    olduğu için alt anahtarlardan biri ele geçse bile diğerleri bulunamaz.
    """
    if not 1 <= length <= 32:
        raise ValueError("Alt anahtar uzunluğu 1–32 bayt olmalıdır.")
    return HMACSHA256(master_key).digest(label.encode("utf-8"))[:length]


def hash_password(password: str, iterations: int = DEFAULT_ITERATIONS,
                  salt: bytes | None = None) -> tuple[bytes, bytes, int]:
    """Parolayı tuzlu PBKDF2 ile özetler; (tuz, özet, tekrar_sayısı) döndürür.

    Veritabanına bu üç değer kaydedilir; parolanın kendisi asla kaydedilmez.
    """
    if salt is None:
        salt = random_bytes(SALT_SIZE)
    digest = pbkdf2_hmac_sha256(password.encode("utf-8"), salt, iterations)
    return salt, digest, iterations


def verify_password(password: str, salt: bytes, expected: bytes, iterations: int) -> bool:
    """Girilen parolanın kayıtlı özetle eşleşip eşleşmediğini kontrol eder."""
    candidate = pbkdf2_hmac_sha256(password.encode("utf-8"), salt, iterations,
                                   len(expected))
    return constant_time_equal(candidate, expected)
