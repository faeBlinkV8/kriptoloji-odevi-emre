"""
PBKDF2-HMAC-SHA256 ve parola özetleme testleri.

Beklenen değerler: RFC 7914 Bölüm 11 (PBKDF2-HMAC-SHA256 örneği).
Ek olarak sonuçlar Python'un hashlib.pbkdf2_hmac fonksiyonuyla
karşılaştırılır. hashlib YALNIZCA bu test dosyasında, doğrulama amacıyla
kullanılır; uygulama kodunda kullanılmaz.
"""

import hashlib
import unittest

from crypto.kdf import (
    DEFAULT_ITERATIONS, derive_subkey, hash_password, pbkdf2_hmac_sha256,
    verify_password,
)
from crypto.random_util import random_bytes


class TestPBKDF2Vectors(unittest.TestCase):

    def test_rfc7914_section11(self):
        """P="passwd", S="salt", c=1, dkLen=64."""
        expected = (
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
            "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        )
        self.assertEqual(pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 64).hex(), expected)

    def test_against_hashlib(self):
        """Farklı tekrar sayıları ve çıktı uzunluklarında (çoklu blok dahil) karşılaştırma."""
        for iterations in (1, 2, 100, 1000):
            for key_length in (1, 16, 32, 33, 64, 100):
                password, salt = random_bytes(12), random_bytes(16)
                with self.subTest(iterations=iterations, key_length=key_length):
                    expected = hashlib.pbkdf2_hmac("sha256", password, salt,
                                                   iterations, key_length)
                    self.assertEqual(
                        pbkdf2_hmac_sha256(password, salt, iterations, key_length),
                        expected)

    def test_default_iterations_against_hashlib(self):
        """Uygulamanın kullandığı 10.000 tekrarla karşılaştırma (~2,5 sn)."""
        password = "Güçlü Parola 123!".encode("utf-8")
        salt = random_bytes(16)
        self.assertEqual(
            pbkdf2_hmac_sha256(password, salt, DEFAULT_ITERATIONS),
            hashlib.pbkdf2_hmac("sha256", password, salt, DEFAULT_ITERATIONS, 32))

    def test_invalid_parameters(self):
        with self.assertRaises(ValueError):
            pbkdf2_hmac_sha256(b"p", b"s", 0)
        with self.assertRaises(ValueError):
            pbkdf2_hmac_sha256(b"p", b"s", 1, 0)


class TestPasswordHashing(unittest.TestCase):
    """Testleri hızlandırmak için düşük tekrar sayısı kullanılır."""

    ITER = 50

    def test_correct_password_accepted(self):
        salt, digest, it = hash_password("ayse123", iterations=self.ITER)
        self.assertTrue(verify_password("ayse123", salt, digest, it))

    def test_wrong_password_rejected(self):
        salt, digest, it = hash_password("ayse123", iterations=self.ITER)
        self.assertFalse(verify_password("ayse124", salt, digest, it))
        self.assertFalse(verify_password("", salt, digest, it))

    def test_same_password_different_salt(self):
        """Aynı parolayı kullanan iki kullanıcının özetleri farklıdır (tuz etkisi)."""
        salt1, digest1, _ = hash_password("ortak-parola", iterations=self.ITER)
        salt2, digest2, _ = hash_password("ortak-parola", iterations=self.ITER)
        self.assertNotEqual(salt1, salt2)
        self.assertNotEqual(digest1, digest2)

    def test_salt_and_digest_sizes(self):
        salt, digest, it = hash_password("x", iterations=self.ITER)
        self.assertEqual(len(salt), 16)
        self.assertEqual(len(digest), 32)
        self.assertEqual(it, self.ITER)

    def test_turkish_password(self):
        salt, digest, it = hash_password("Şifre-çğıöşü", iterations=self.ITER)
        self.assertTrue(verify_password("Şifre-çğıöşü", salt, digest, it))
        self.assertFalse(verify_password("Sifre-cgiosu", salt, digest, it))


class TestSubkeys(unittest.TestCase):

    def test_labels_give_independent_keys(self):
        master = random_bytes(32)
        auth = derive_subkey(master, "auth")
        enc = derive_subkey(master, "enc")
        self.assertEqual(len(auth), 32)
        self.assertNotEqual(auth, enc)
        self.assertEqual(auth, derive_subkey(master, "auth"))  # deterministik

    def test_length(self):
        self.assertEqual(len(derive_subkey(random_bytes(32), "enc", 16)), 16)
        with self.assertRaises(ValueError):
            derive_subkey(random_bytes(32), "enc", 33)


if __name__ == "__main__":
    unittest.main()
