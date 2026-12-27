"""
HMAC-SHA256 testleri.

Beklenen değerler RFC 4231 (HMAC-SHA-256 test vektörleri) belgesinden
alınmıştır. Ek olarak sonuçlar Python'un standart `hmac` modülüyle
karşılaştırılır. `hmac`/`hashlib` YALNIZCA bu test dosyasında, doğrulama
amacıyla kullanılır; uygulama kodunda kullanılmaz.
"""

import hashlib
import hmac as reference_hmac
import unittest

from crypto.hmac import HMACSHA256, constant_time_equal, hmac_sha256
from crypto.random_util import random_bytes

h = bytes.fromhex

LONG_KEY = b"\xaa" * 131  # blok uzunluğundan (64) uzun anahtar


class TestRFC4231(unittest.TestCase):

    def test_case_1(self):
        self.assertEqual(
            hmac_sha256(b"\x0b" * 20, b"Hi There").hex(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")

    def test_case_2_short_key(self):
        self.assertEqual(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?").hex(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

    def test_case_3(self):
        self.assertEqual(
            hmac_sha256(b"\xaa" * 20, b"\xdd" * 50).hex(),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")

    def test_case_4(self):
        self.assertEqual(
            hmac_sha256(h("0102030405060708090a0b0c0d0e0f10111213141516171819"),
                        b"\xcd" * 50).hex(),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b")

    def test_case_5_truncated(self):
        """Etiketin ilk 128 biti (16 bayt)."""
        self.assertEqual(
            hmac_sha256(b"\x0c" * 20, b"Test With Truncation")[:16].hex(),
            "a3b6167473100ee06e0c796c2955552b")

    def test_case_6_long_key(self):
        self.assertEqual(
            hmac_sha256(LONG_KEY,
                        b"Test Using Larger Than Block-Size Key - Hash Key First").hex(),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")

    def test_case_7_long_key_and_data(self):
        data = (b"This is a test using a larger than block-size key and a larger "
                b"than block-size data. The key needs to be hashed before being "
                b"used by the HMAC algorithm.")
        self.assertEqual(
            hmac_sha256(LONG_KEY, data).hex(),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2")


class TestAgainstReference(unittest.TestCase):

    def test_random_keys_and_messages(self):
        """Anahtar uzunluğu 0–130, mesaj uzunluğu 0–300 arasında rastgele karşılaştırma."""
        for key_len in (0, 1, 16, 32, 63, 64, 65, 130):
            for msg_len in (0, 1, 55, 64, 100, 300):
                key, msg = random_bytes(key_len), random_bytes(msg_len)
                with self.subTest(key_len=key_len, msg_len=msg_len):
                    expected = reference_hmac.new(key, msg, hashlib.sha256).digest()
                    self.assertEqual(hmac_sha256(key, msg), expected)

    def test_reusing_object_gives_same_result(self):
        """Ara durum kopyalama doğru çalışıyor mu? Aynı nesneyle art arda hesaplama."""
        key = random_bytes(32)
        mac = HMACSHA256(key)
        for _ in range(5):
            msg = random_bytes(50)
            self.assertEqual(mac.digest(msg), hmac_sha256(key, msg))


class TestVerification(unittest.TestCase):

    def setUp(self):
        self.mac = HMACSHA256(random_bytes(32))
        self.message = "Merhaba B, yarın 10'da buluşalım.".encode("utf-8")
        self.tag = self.mac.digest(self.message)

    def test_valid_tag_accepted(self):
        self.assertTrue(self.mac.verify(self.message, self.tag))

    def test_modified_message_rejected(self):
        """Mesajda tek bir bit değişse bile etiket tutmaz (bütünlük)."""
        tampered = bytearray(self.message)
        tampered[0] ^= 0x01
        self.assertFalse(self.mac.verify(bytes(tampered), self.tag))

    def test_modified_tag_rejected(self):
        tampered = bytearray(self.tag)
        tampered[-1] ^= 0x01
        self.assertFalse(self.mac.verify(self.message, bytes(tampered)))

    def test_wrong_key_rejected(self):
        """Anahtarı bilmeyen biri geçerli etiket üretemez (kimlik doğrulama)."""
        other = HMACSHA256(random_bytes(32))
        self.assertFalse(other.verify(self.message, self.tag))

    def test_constant_time_equal(self):
        self.assertTrue(constant_time_equal(b"abc", b"abc"))
        self.assertFalse(constant_time_equal(b"abc", b"abd"))
        self.assertFalse(constant_time_equal(b"abc", b"abcd"))


if __name__ == "__main__":
    unittest.main()
