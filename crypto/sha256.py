"""
SHA-256 özet (hash) fonksiyonu (FIPS 180-4), sıfırdan uygulama.

Özet:
    - Çıktı        : 256 bit (32 bayt, 64 onaltılık karakter)
    - Blok uzunluğu: 512 bit (64 bayt)
    - Kelime (word): 32 bit
    - Tur sayısı   : 64
    - Çalışma değişkenleri: a, b, c, d, e, f, g, h

Hash fonksiyonu anahtarsızdır ve tek yönlüdür: özetten orijinal veriye
geri dönülemez. Projede doğrudan mesaj şifrelemek için değil,
HMAC (bütünlük) ve parola saklama (PBKDF2) için temel olarak kullanılır.

Algoritmanın adımları:
    1. Ön hazırlık (dolgu): mesajın sonuna 1 biti (0x80), ardından uzunluk
       (bit cinsinden) 448 mod 512 olana kadar 0 bitleri, en sona da mesajın
       bit uzunluğu 64 bitlik big-endian sayı olarak eklenir.
    2. Başlangıç değerleri H0..H7 yüklenir.
    3. Her 512 bitlik blok için:
         a) 16 kelime (W0..W15) 64 kelimeye genişletilir (σ0, σ1 fonksiyonları).
         b) 64 turluk sıkıştırma döngüsü a..h değişkenlerini günceller
            (Σ0, Σ1, Ch, Maj fonksiyonları ve K sabitleri).
         c) Sonuç H0..H7'ye eklenir.
    4. H0..H7 yan yana yazılarak 256 bitlik özet elde edilir.
"""

MASK32 = 0xFFFFFFFF


# ---------------------------------------------------------------------------
# 1) Sabitlerin üretilmesi
#    Standarttaki sabitler "rastgele seçilmiş" sayılar değildir; ilk asal
#    sayıların köklerinin kesirli kısımlarından gelir. Tablo ezbere yazılmak
#    yerine bu tanımdan hesaplanır:
#      H0..H7 : ilk 8 asalın KAREKÖKLERİNİN kesirli kısmının ilk 32 biti
#      K0..K63: ilk 64 asalın KÜPKÖKLERİNİN kesirli kısmının ilk 32 biti
#    Ondalıklı sayı yuvarlama hatası olmaması için tam sayı kök alma kullanılır:
#      kesir(√p) · 2^32  = ⌊√(p · 2^64)⌋  mod 2^32
#      kesir(∛p) · 2^32  = ⌊∛(p · 2^96)⌋  mod 2^32
# ---------------------------------------------------------------------------


def _first_primes(count: int) -> list[int]:
    """İlk `count` asal sayıyı deneme bölmesiyle bulur."""
    primes: list[int] = []
    candidate = 2
    while len(primes) < count:
        if all(candidate % p for p in primes if p * p <= candidate):
            primes.append(candidate)
        candidate += 1
    return primes


def _integer_sqrt(n: int) -> int:
    """⌊√n⌋ değerini Newton yöntemiyle tam sayı olarak hesaplar."""
    x = 1 << ((n.bit_length() + 1) // 2)  # gerçek kökten büyük bir başlangıç
    while True:
        y = (x + n // x) // 2
        if y >= x:
            return x
        x = y


def _integer_cbrt(n: int) -> int:
    """⌊∛n⌋ değerini Newton yöntemiyle tam sayı olarak hesaplar."""
    x = 1 << ((n.bit_length() + 2) // 3)  # gerçek kökten büyük bir başlangıç
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            return x
        x = y


_PRIMES = _first_primes(64)
INITIAL_HASH = [_integer_sqrt(p << 64) & MASK32 for p in _PRIMES[:8]]
ROUND_CONSTANTS = [_integer_cbrt(p << 96) & MASK32 for p in _PRIMES]


# ---------------------------------------------------------------------------
# 2) Bit fonksiyonları (FIPS 180-4, Bölüm 4.1.2)
# ---------------------------------------------------------------------------


def _rotr(x: int, n: int) -> int:
    """32 bitlik değeri n bit SAĞA döndürür (taşan bitler soldan girer)."""
    return ((x >> n) | (x << (32 - n))) & MASK32


def _ch(e: int, f: int, g: int) -> int:
    """Choose: e'nin biti 1 ise f'nin, 0 ise g'nin biti seçilir."""
    # ~e Python'da negatif sayı verir; 32 bite maskelenerek NOT işlemi elde edilir.
    return (e & f) ^ ((~e & MASK32) & g)


def _maj(a: int, b: int, c: int) -> int:
    """Majority: üç bitten çoğunluk hangisiyse (en az ikisi) o seçilir."""
    return (a & b) ^ (a & c) ^ (b & c)


def _big_sigma0(a: int) -> int:
    """Σ0: sıkıştırma döngüsünde 'a' değişkenine uygulanır."""
    return _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)


def _big_sigma1(e: int) -> int:
    """Σ1: sıkıştırma döngüsünde 'e' değişkenine uygulanır."""
    return _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)


def _small_sigma0(w: int) -> int:
    """σ0: mesaj genişletmede kullanılır."""
    return _rotr(w, 7) ^ _rotr(w, 18) ^ (w >> 3)


def _small_sigma1(w: int) -> int:
    """σ1: mesaj genişletmede kullanılır."""
    return _rotr(w, 17) ^ _rotr(w, 19) ^ (w >> 10)


# ---------------------------------------------------------------------------
# 3) Tek bir 512 bitlik bloğun işlenmesi
# ---------------------------------------------------------------------------


def _compress(state: list[int], block: bytes) -> list[int]:
    """64 baytlık bir bloğu işler ve güncellenmiş H0..H7 değerlerini döndürür."""
    # a) Mesaj genişletme: 16 kelime → 64 kelime
    w = [int.from_bytes(block[4 * i: 4 * i + 4], "big") for i in range(16)]
    for t in range(16, 64):
        w.append((_small_sigma1(w[t - 2]) + w[t - 7]
                  + _small_sigma0(w[t - 15]) + w[t - 16]) & MASK32)

    # b) Çalışma değişkenleri mevcut özet değerleriyle başlatılır
    a, b, c, d, e, f, g, h = state

    # c) 64 turluk sıkıştırma döngüsü
    for t in range(64):
        temp1 = (h + _big_sigma1(e) + _ch(e, f, g) + ROUND_CONSTANTS[t] + w[t]) & MASK32
        temp2 = (_big_sigma0(a) + _maj(a, b, c)) & MASK32
        h = g
        g = f
        f = e
        e = (d + temp1) & MASK32
        d = c
        c = b
        b = a
        a = (temp1 + temp2) & MASK32

    # d) Sonuç önceki özet değerlerine eklenir (mod 2^32)
    return [(x + y) & MASK32 for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def _padding(message_length: int) -> bytes:
    """Toplam uzunluğu `message_length` bayt olan mesaja eklenecek dolguyu üretir.

    1 biti (0x80) + uzunluk 56 mod 64 olana kadar 0 baytları
    + mesajın BİT uzunluğu (8 bayt, big-endian).
    """
    zero_count = (55 - message_length) % 64
    return b"\x80" + b"\x00" * zero_count + (message_length * 8).to_bytes(8, "big")


# ---------------------------------------------------------------------------
# 4) Kullanıcıya açık arayüz
# ---------------------------------------------------------------------------


class SHA256:
    """SHA-256 özet nesnesi. Veri parça parça da verilebilir.

    Kullanım:
        h = SHA256()
        h.update(b"merhaba ")
        h.update(b"dunya")
        ozet = h.digest()          # 32 bayt
        # veya kısaca: sha256(b"merhaba dunya")
    """

    digest_size = 32  # bayt
    block_size = 64   # bayt (HMAC bu değeri kullanır)

    def __init__(self, data: bytes = b"") -> None:
        self._state = list(INITIAL_HASH)
        self._buffer = b""   # henüz tam bloğa ulaşmamış veri
        self._length = 0     # şimdiye kadar verilen toplam bayt sayısı
        if data:
            self.update(data)

    def update(self, data: bytes) -> None:
        """Özete yeni veri ekler; tamamlanan 64 baytlık bloklar hemen işlenir."""
        self._length += len(data)
        self._buffer += bytes(data)
        while len(self._buffer) >= self.block_size:
            self._state = _compress(self._state, self._buffer[:self.block_size])
            self._buffer = self._buffer[self.block_size:]

    def copy(self) -> "SHA256":
        """Nesnenin o anki iç durumunun bağımsız bir kopyasını döndürür.

        HMAC, anahtarlı ilk bloğu bir kez işleyip bu durumu her mesaj için
        kopyalayarak tekrar hesaplama yapmaktan kaçınır.
        """
        clone = SHA256()
        clone._state = list(self._state)
        clone._buffer = self._buffer
        clone._length = self._length
        return clone

    def digest(self) -> bytes:
        """Şimdiye kadar verilen verinin 32 baytlık özetini döndürür.

        Nesnenin iç durumu değişmez; ardından update ile devam edilebilir.
        """
        state = list(self._state)
        tail = self._buffer + _padding(self._length)
        for i in range(0, len(tail), self.block_size):
            state = _compress(state, tail[i: i + self.block_size])
        return b"".join(x.to_bytes(4, "big") for x in state)

    def hexdigest(self) -> str:
        """Özeti 64 karakterlik onaltılık metin olarak döndürür."""
        return self.digest().hex()


def sha256(data: bytes) -> bytes:
    """Verinin SHA-256 özetini (32 bayt) tek adımda hesaplar."""
    return SHA256(data).digest()
