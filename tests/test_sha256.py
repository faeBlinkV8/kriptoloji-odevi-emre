"""
SHA-256 testleri.

Beklenen değerler FIPS 180-4 örneklerinden (NIST "SHA256.pdf" örnek
hesaplamaları) alınmıştır. Ek olarak sonuçlar Python'un hashlib modülüyle
karşılaştırılır. hashlib YALNIZCA bu test dosyasında, doğrulama amacıyla
kullanılır; uygulama kodunda kullanılmaz.
"""

import hashlib
import unittest

from crypto.random_util import random_bytes
from crypto.sha256 import INITIAL_HASH, ROUND_CONSTANTS, SHA256, sha256


class TestConstants(unittest.TestCase):
    """Hesaplanarak üretilen sabitlerin standarttakilerle aynı olduğunu doğrular."""

    def test_initial_hash(self):
        self.assertEqual(INITIAL_HASH, [
            0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
            0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
        ])

    def test_round_constants(self):
        self.assertEqual(len(ROUND_CONSTANTS), 64)
        self.assertEqual(ROUND_CONSTANTS[0], 0x428A2F98)
        self.assertEqual(ROUND_CONSTANTS[1], 0x71374491)
        self.assertEqual(ROUND_CONSTANTS[63], 0xC67178F2)


class TestOfficialVectors(unittest.TestCase):

    def test_empty(self):
        self.assertEqual(sha256(b"").hex(),
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    def test_abc(self):
        """FIPS 180-4 tek bloklu örnek."""
        self.assertEqual(sha256(b"abc").hex(),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_two_block_message(self):
        """FIPS 180-4 iki bloklu örnek (448 bit)."""
        msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        self.assertEqual(sha256(msg).hex(),
                         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")

    def test_one_million_a(self):
        """FIPS 180-4 uzun mesaj örneği: 1.000.000 adet 'a'."""
        h = SHA256()
        chunk = b"a" * 1000
        for _ in range(1000):
            h.update(chunk)
        self.assertEqual(h.hexdigest(),
                         "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")


class TestAgainstReference(unittest.TestCase):

    def test_padding_boundaries(self):
        """Dolgunun kritik sınırları (55, 56, 63, 64 bayt…) dahil tüm uzunluklar."""
        for n in range(0, 200):
            data = random_bytes(n)
            with self.subTest(length=n):
                self.assertEqual(sha256(data), hashlib.sha256(data).digest())

    def test_incremental_equals_one_shot(self):
        data = random_bytes(1000)
        h = SHA256()
        for i in range(0, len(data), 37):  # düzensiz parça boyutu
            h.update(data[i:i + 37])
        self.assertEqual(h.digest(), sha256(data))

    def test_turkish_text(self):
        data = "Şifreli mesajlaşma: çğıöşü ÇĞİÖŞÜ".encode("utf-8")
        self.assertEqual(sha256(data), hashlib.sha256(data).digest())


class TestProperties(unittest.TestCase):
    """Hafta 10'da anlatılan hash özellikleri."""

    def test_deterministic(self):
        data = b"Ayni girdi"
        self.assertEqual(sha256(data), sha256(data))

    def test_fixed_output_length(self):
        for n in (0, 1, 100, 10000):
            self.assertEqual(len(sha256(random_bytes(n))), 32)

    def test_avalanche_effect(self):
        """Girdide tek bit değişince çıktının yaklaşık yarısı (≈128 bit) değişmeli."""
        total_changed = 0
        trials = 100
        for _ in range(trials):
            data = bytearray(random_bytes(32))
            before = int.from_bytes(sha256(bytes(data)), "big")
            data[0] ^= 0x01  # tek bir bit çevrilir
            after = int.from_bytes(sha256(bytes(data)), "big")
            total_changed += bin(before ^ after).count("1")
        average = total_changed / trials
        self.assertTrue(118 < average < 138, f"ortalama değişen bit: {average}")


if __name__ == "__main__":
    unittest.main()
