"""
CBC modu ve PKCS#7 dolgu testleri.

Beklenen değerler: NIST SP 800-38A, F.2.1 (CBC-AES128.Encrypt) ve
F.2.2 (CBC-AES128.Decrypt).
"""

import unittest

from crypto.aes import AES128
from crypto.modes import CBCMode, DecryptionError, pkcs7_pad, pkcs7_unpad
from crypto.random_util import random_bytes

h = bytes.fromhex

SP800_KEY = h("2b7e151628aed2a6abf7158809cf4f3c")
SP800_IV = h("000102030405060708090a0b0c0d0e0f")
SP800_PLAINTEXT = h(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
SP800_CBC_CIPHERTEXT = h(
    "7649abac8119b246cee98e9b12e9197d"
    "5086cb9b507219ee95db113a917678b2"
    "73bed6b8e3c1743b7116e69e22229516"
    "3ff1caa1681fac09120eca307586e1a7"
)


class TestPKCS7(unittest.TestCase):

    def test_pad_lengths(self):
        self.assertEqual(pkcs7_pad(b""), bytes([16]) * 16)
        self.assertEqual(pkcs7_pad(b"A" * 15), b"A" * 15 + b"\x01")
        self.assertEqual(pkcs7_pad(b"A" * 16), b"A" * 16 + bytes([16]) * 16)
        self.assertEqual(pkcs7_pad(b"A" * 13), b"A" * 13 + b"\x03\x03\x03")

    def test_round_trip_all_lengths(self):
        for n in range(0, 40):
            data = random_bytes(n)
            self.assertEqual(pkcs7_unpad(pkcs7_pad(data)), data)

    def test_invalid_padding_rejected(self):
        bad_inputs = [
            b"",                                   # boş
            b"A" * 15,                             # blok katı değil
            b"A" * 15 + b"\x00",                   # dolgu 0 olamaz
            b"A" * 15 + b"\x11",                   # dolgu 16'dan büyük olamaz
            b"A" * 13 + b"\x01\x03\x03",           # dolgu baytları tutarsız
        ]
        for data in bad_inputs:
            with self.subTest(data=data):
                with self.assertRaises(DecryptionError):
                    pkcs7_unpad(data)


class TestCBCVectors(unittest.TestCase):

    def test_sp800_38a_f21_encrypt(self):
        cbc = CBCMode(AES128(SP800_KEY))
        self.assertEqual(cbc.encrypt_blocks(SP800_IV, SP800_PLAINTEXT), SP800_CBC_CIPHERTEXT)

    def test_sp800_38a_f22_decrypt(self):
        cbc = CBCMode(AES128(SP800_KEY))
        self.assertEqual(cbc.decrypt_blocks(SP800_IV, SP800_CBC_CIPHERTEXT), SP800_PLAINTEXT)


class TestCBCBehaviour(unittest.TestCase):

    def setUp(self):
        self.cbc = CBCMode(AES128(random_bytes(16)))

    def test_round_trip_turkish_text(self):
        message = "Merhaba Ayşe! Şifreli mesaj: çğıöşü ÇĞİÖŞÜ 123".encode("utf-8")
        iv, ct = self.cbc.encrypt(message)
        self.assertEqual(len(iv), 16)
        self.assertEqual(len(ct) % 16, 0)
        self.assertEqual(self.cbc.decrypt(iv, ct), message)

    def test_round_trip_various_lengths(self):
        for n in (0, 1, 15, 16, 17, 31, 32, 100, 1000):
            data = random_bytes(n)
            iv, ct = self.cbc.encrypt(data)
            self.assertEqual(self.cbc.decrypt(iv, ct), data)

    def test_same_message_gives_different_ciphertext(self):
        """Rastgele IV sayesinde aynı mesaj iki kez farklı şifrelenir."""
        message = b"Hesaba 1000 TL aktar"
        iv1, ct1 = self.cbc.encrypt(message)
        iv2, ct2 = self.cbc.encrypt(message)
        self.assertNotEqual(iv1, iv2)
        self.assertNotEqual(ct1, ct2)

    def test_repeated_blocks_are_hidden(self):
        """ECB'nin aksine, tekrar eden açık metin blokları şifreli metinde tekrar etmez."""
        message = b"AYNI BLOK 16 BYT" * 4
        _, ct = self.cbc.encrypt(message)
        blocks = [ct[i:i + 16] for i in range(0, len(ct), 16)]
        self.assertEqual(len(set(blocks)), len(blocks))

    def test_wrong_key_fails_or_garbles(self):
        """Yanlış anahtarla çözme orijinal mesajı vermez."""
        message = b"Gizli mesaj"
        iv, ct = self.cbc.encrypt(message)
        other = CBCMode(AES128(random_bytes(16)))
        try:
            self.assertNotEqual(other.decrypt(iv, ct), message)
        except DecryptionError:
            pass  # dolgu tutmadığı için reddedilmesi de beklenen bir sonuç

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            self.cbc.encrypt(b"x", iv=b"kisa")
        with self.assertRaises(DecryptionError):
            self.cbc.decrypt(bytes(16), b"")
        with self.assertRaises(DecryptionError):
            self.cbc.decrypt(bytes(16), bytes(15))


if __name__ == "__main__":
    unittest.main()
