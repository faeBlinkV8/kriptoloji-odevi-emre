"""
Rastgele sayı kaynağı.

Projedeki bütün rastgele değerler (IV, anahtar, tuz, RSA asal adayları)
yalnızca bu modülden alınır. Kaynak, işletim sisteminin kriptografik olarak
güvenli rastgele sayı üretecidir (Python `secrets` modülü). Bu modül bir
şifreleme algoritması değildir; sadece rastgele bayt üretir.

Kaynağın değiştirilmesi gerekirse (ör. hoca farklı bir yöntem isterse)
yalnızca bu dosya düzenlenir; diğer modüller etkilenmez.
"""

import secrets


def random_bytes(length: int) -> bytes:
    """İstenen uzunlukta rastgele bayt dizisi döndürür."""
    if length < 0:
        raise ValueError("Uzunluk negatif olamaz.")
    return secrets.token_bytes(length)


def random_bits(bit_count: int) -> int:
    """bit_count bitlik rastgele, negatif olmayan bir tam sayı döndürür."""
    return secrets.randbits(bit_count)


def random_below(upper: int) -> int:
    """[0, upper) aralığında düzgün dağılımlı rastgele bir tam sayı döndürür."""
    return secrets.randbelow(upper)
