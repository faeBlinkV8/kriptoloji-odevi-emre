"""
AES-128 blok şifresi (FIPS-197), sıfırdan uygulama.

Özet:
    - Blok uzunluğu : 128 bit (16 bayt)
    - Anahtar       : 128 bit (16 bayt)
    - Tur sayısı    : 10
    - Yapı          : Substitution–Permutation Network (SPN), Feistel değildir.

Her tur şu adımlardan oluşur:
    SubBytes  → her bayt S-Box tablosundan geçirilir (doğrusal olmayan yer değiştirme)
    ShiftRows → satırlar sola kaydırılır (satır 0: 0, satır 1: 1, satır 2: 2, satır 3: 3)
    MixColumns→ her sütun GF(2^8) üzerinde sabit bir matrisle çarpılır (son turda yapılmaz)
    AddRoundKey→ durum (state) o turun alt anahtarıyla XOR'lanır

Durum (state) gösterimi:
    16 baytlık blok 4x4 matrise SÜTUN SÜTUN yerleştirilir:
        b0  b4  b8  b12
        b1  b5  b9  b13
        b2  b6  b10 b14
        b3  b7  b11 b15
    Kodda durum 16 elemanlı düz bir liste olarak tutulur; satır r, sütun c
    elemanı state[r + 4*c] konumundadır.
"""

from .base import BlockCipher

# ---------------------------------------------------------------------------
# 1) GF(2^8) aritmetiği
#    AES'teki bütün "çarpma" işlemleri, indirgeme polinomu
#    m(x) = x^8 + x^4 + x^3 + x + 1 (0x11B) olan sonlu cisimde yapılır.
#    Bu cisimde toplama = XOR'dur.
# ---------------------------------------------------------------------------

_REDUCTION_POLY = 0x11B


def xtime(a: int) -> int:
    """Bir baytı GF(2^8)'de x ile (yani 2 ile) çarpar.

    Sola bir bit kaydırılır; taşma olursa (8. bit 1 ise) indirgeme
    polinomuyla XOR'lanarak sonuç tekrar 8 bite indirilir.
    """
    a <<= 1
    if a & 0x100:
        a ^= _REDUCTION_POLY
    return a & 0xFF


def gf_mul(a: int, b: int) -> int:
    """İki baytı GF(2^8)'de çarpar ("kaydır ve topla" yöntemi).

    b'nin her 1 olan biti için a'nın o anki değeri sonuca XOR'lanır,
    her adımda a, xtime ile 2 katına çıkarılır.
    """
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = xtime(a)
        b >>= 1
    return result


def gf_inverse(a: int) -> int:
    """Bir baytın GF(2^8)'deki çarpmaya göre tersini bulur.

    Cisimde sıfırdan farklı her eleman için a^255 = 1 olduğundan
    a^254 = a^(-1) olur (Fermat'ın küçük teoreminin bu cisimdeki karşılığı).
    AES tanımı gereği 0'ın tersi 0 kabul edilir.
    """
    if a == 0:
        return 0
    result = 1
    for _ in range(254):
        result = gf_mul(result, a)
    return result


# ---------------------------------------------------------------------------
# 2) S-Box üretimi
#    S-Box tablosu ezbere yazılmak yerine tanımından hesaplanır:
#        S(a) = Afin( a^(-1) )
#    Afin dönüşüm: b' = b ⊕ rotl(b,1) ⊕ rotl(b,2) ⊕ rotl(b,3) ⊕ rotl(b,4) ⊕ 0x63
# ---------------------------------------------------------------------------


def _rotl8(x: int, shift: int) -> int:
    """8 bitlik değeri sola döndürür (taşan bitler sağdan geri girer)."""
    return ((x << shift) | (x >> (8 - shift))) & 0xFF


def _build_sboxes() -> tuple[list[int], list[int]]:
    """S-Box ve ters S-Box tablolarını üretir."""
    sbox = [0] * 256
    inv_sbox = [0] * 256
    for a in range(256):
        b = gf_inverse(a)
        s = b ^ _rotl8(b, 1) ^ _rotl8(b, 2) ^ _rotl8(b, 3) ^ _rotl8(b, 4) ^ 0x63
        sbox[a] = s
        inv_sbox[s] = a  # ters tablo: çıktıdan girdiye
    return sbox, inv_sbox


SBOX, INV_SBOX = _build_sboxes()

# Tur sabitleri (Rcon): 0x01'den başlayıp her seferinde GF(2^8)'de 2 ile çarpılır.
# 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
RCON = [0x01]
for _ in range(9):
    RCON.append(xtime(RCON[-1]))


# ---------------------------------------------------------------------------
# 3) Tur adımları (durum listesi üzerinde çalışır)
# ---------------------------------------------------------------------------


def sub_bytes(state: list[int]) -> list[int]:
    """SubBytes: her bayt S-Box'taki karşılığıyla değiştirilir."""
    return [SBOX[b] for b in state]


def inv_sub_bytes(state: list[int]) -> list[int]:
    """InvSubBytes: her bayt ters S-Box'taki karşılığıyla değiştirilir."""
    return [INV_SBOX[b] for b in state]


def shift_rows(state: list[int]) -> list[int]:
    """ShiftRows: r. satır r adım sola döndürülür (satır 0 değişmez)."""
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[r + 4 * c] = state[r + 4 * ((c + r) % 4)]
    return out


def inv_shift_rows(state: list[int]) -> list[int]:
    """InvShiftRows: r. satır r adım SAĞA döndürülür (ShiftRows'un tersi)."""
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[r + 4 * ((c + r) % 4)] = state[r + 4 * c]
    return out


def _mix_single_column(col: list[int], matrix: list[list[int]]) -> list[int]:
    """Tek bir sütunu (4 bayt) verilen 4x4 matrisle GF(2^8)'de çarpar."""
    return [
        gf_mul(matrix[row][0], col[0])
        ^ gf_mul(matrix[row][1], col[1])
        ^ gf_mul(matrix[row][2], col[2])
        ^ gf_mul(matrix[row][3], col[3])
        for row in range(4)
    ]


# MixColumns matrisi ve tersi (FIPS-197, Bölüm 5.1.3 ve 5.3.3)
_MIX_MATRIX = [
    [2, 3, 1, 1],
    [1, 2, 3, 1],
    [1, 1, 2, 3],
    [3, 1, 1, 2],
]
_INV_MIX_MATRIX = [
    [14, 11, 13, 9],
    [9, 14, 11, 13],
    [13, 9, 14, 11],
    [11, 13, 9, 14],
]


def mix_columns(state: list[int]) -> list[int]:
    """MixColumns: her sütun sabit matrisle çarpılarak karıştırılır."""
    out: list[int] = []
    for c in range(4):
        out.extend(_mix_single_column(state[4 * c: 4 * c + 4], _MIX_MATRIX))
    return out


def inv_mix_columns(state: list[int]) -> list[int]:
    """InvMixColumns: her sütun ters matrisle çarpılır."""
    out: list[int] = []
    for c in range(4):
        out.extend(_mix_single_column(state[4 * c: 4 * c + 4], _INV_MIX_MATRIX))
    return out


def add_round_key(state: list[int], round_key: list[int]) -> list[int]:
    """AddRoundKey: durum, tur anahtarıyla bayt bayt XOR'lanır.

    XOR kendi kendisinin tersi olduğundan çözmede de aynı fonksiyon kullanılır.
    """
    return [s ^ k for s, k in zip(state, round_key)]


# ---------------------------------------------------------------------------
# 4) Anahtar genişletme (Key Expansion)
#    16 baytlık anahtar 4 adet 32 bitlik kelimeye (word) bölünür: W0..W3.
#    Toplam 44 kelime üretilir (11 tur anahtarı x 4 kelime):
#        i % 4 == 0 ise: W[i] = W[i-4] ⊕ SubWord(RotWord(W[i-1])) ⊕ Rcon[i/4]
#        değilse      : W[i] = W[i-4] ⊕ W[i-1]
# ---------------------------------------------------------------------------


def rot_word(word: list[int]) -> list[int]:
    """RotWord: [b0, b1, b2, b3] → [b1, b2, b3, b0] (bir bayt sola döndürme)."""
    return word[1:] + word[:1]


def sub_word(word: list[int]) -> list[int]:
    """SubWord: kelimenin her baytı S-Box'tan geçirilir."""
    return [SBOX[b] for b in word]


def expand_key(key: bytes) -> list[list[int]]:
    """128 bitlik anahtardan 11 adet 16 baytlık tur anahtarı üretir."""
    words = [list(key[4 * i: 4 * i + 4]) for i in range(4)]  # W0..W3
    for i in range(4, 44):
        temp = words[i - 1]
        if i % 4 == 0:
            temp = sub_word(rot_word(temp))
            temp[0] ^= RCON[i // 4 - 1]  # Rcon yalnızca ilk bayta etki eder
        words.append([a ^ b for a, b in zip(words[i - 4], temp)])
    # Her tur anahtarı art arda gelen 4 kelimenin birleşimidir.
    return [sum(words[4 * r: 4 * r + 4], []) for r in range(11)]


# ---------------------------------------------------------------------------
# 5) AES-128 sınıfı
# ---------------------------------------------------------------------------


class AES128(BlockCipher):
    """AES-128 blok şifresi.

    Kullanım:
        aes = AES128(anahtar_16_bayt)
        sifreli = aes.encrypt_block(acik_16_bayt)
        acik    = aes.decrypt_block(sifreli)

    Tek başına yalnızca 16 baytlık TEK bir bloğu işler. Uzun mesajlar için
    bir çalışma modu (CBC vb.) ile birlikte kullanılmalıdır.
    """

    block_size = 16
    key_size = 16
    rounds = 10

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != self.key_size:
            raise ValueError("AES-128 anahtarı tam olarak 16 bayt olmalıdır.")
        # Tur anahtarları nesne oluşturulurken bir kez hesaplanır.
        self.round_keys = expand_key(bytes(key))

    def _check_block(self, block: bytes) -> None:
        if not isinstance(block, (bytes, bytearray)) or len(block) != self.block_size:
            raise ValueError("AES blok uzunluğu tam olarak 16 bayt olmalıdır.")

    def encrypt_block(self, block: bytes, trace: list | None = None) -> bytes:
        """16 baytlık bir bloğu şifreler.

        trace: liste verilirse her adımdan sonraki durum (tur, adım, hex)
               olarak eklenir. Rapordaki ara değer tabloları ve FIPS-197
               Ek B/C ile karşılaştırma için kullanılır.
        """
        self._check_block(block)
        rk = self.round_keys

        def log(rnd: int, step: str, st: list[int]) -> None:
            if trace is not None:
                trace.append((rnd, step, bytes(st).hex()))

        # Başlangıç: yalnızca 0. tur anahtarıyla XOR
        state = add_round_key(list(block), rk[0])
        log(0, "add_round_key", state)

        # 1..9. turlar: dört adımın hepsi
        for rnd in range(1, self.rounds):
            state = sub_bytes(state)
            log(rnd, "sub_bytes", state)
            state = shift_rows(state)
            log(rnd, "shift_rows", state)
            state = mix_columns(state)
            log(rnd, "mix_columns", state)
            state = add_round_key(state, rk[rnd])
            log(rnd, "add_round_key", state)

        # Son tur (10): MixColumns yapılmaz
        state = sub_bytes(state)
        log(self.rounds, "sub_bytes", state)
        state = shift_rows(state)
        log(self.rounds, "shift_rows", state)
        state = add_round_key(state, rk[self.rounds])
        log(self.rounds, "add_round_key", state)

        return bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        """16 baytlık bir şifreli bloğu çözer.

        Şifreleme adımları ters sırada ve ters fonksiyonlarla uygulanır;
        tur anahtarları sondan başa doğru kullanılır.
        """
        self._check_block(block)
        rk = self.round_keys

        state = add_round_key(list(block), rk[self.rounds])
        for rnd in range(self.rounds - 1, 0, -1):
            state = inv_shift_rows(state)
            state = inv_sub_bytes(state)
            state = add_round_key(state, rk[rnd])
            state = inv_mix_columns(state)
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, rk[0])

        return bytes(state)
