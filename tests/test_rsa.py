"""
RSA testleri.

İçerik:
    - Hafta 2 sunumundaki elle çözülen örnek (p=17, q=11, e=7, m=42)
    - Sayı teorisi yardımcıları (gcd, genişletilmiş Öklid, modüler ters, üs alma)
    - Miller–Rabin asallık testi (bilinen asallar, bileşikler ve Carmichael sayıları)
    - Anahtar üretimi, şifreleme/çözme, dolgu ve serileştirme
    - Dijital imza (PKCS#1 v1.5 + SHA-256): yapı kontrolü (hashlib ile
      karşılaştırma), değiştirilmiş mesaj/imza ve yanlış anahtar reddi
"""

import hashlib  # yalnızca testte, karşılaştırma için
import unittest

from crypto import rsa
from crypto.modes import DecryptionError
from crypto.random_util import random_below, random_bytes


class TestLectureExample(unittest.TestCase):
    """Hafta 2: 'Hepsini kapsayacak RSA'sal bir örnek'."""

    def test_week2_example(self):
        p, q, e, m = 17, 11, 7, 42
        n = p * q
        phi = (p - 1) * (q - 1)
        self.assertEqual(n, 187)
        self.assertEqual(phi, 160)
        self.assertEqual(rsa.gcd(e, phi), 1)

        d = rsa.mod_inverse(e, phi)
        self.assertEqual(d, 23)
        self.assertEqual((e * d) % phi, 1)  # e · d ≡ 1 (mod φ(n))

        key = rsa.RSAPrivateKey(n=n, e=e, d=d, p=p, q=q)
        c = rsa.encrypt_int(m, key.public_key)
        self.assertEqual(c, 15)                       # 42^7 mod 187 = 15
        self.assertEqual(rsa.decrypt_int(c, key), 42)  # 15^23 mod 187 = 42

    def test_e_not_coprime_has_no_inverse(self):
        """Hafta 2 sorusu: gcd(e, φ(n)) ≠ 1 olsaydı ne olurdu? → d bulunamaz."""
        with self.assertRaises(ValueError):
            rsa.mod_inverse(10, 160)


class TestNumberTheory(unittest.TestCase):

    def test_gcd(self):
        self.assertEqual(rsa.gcd(24, 18), 6)
        self.assertEqual(rsa.gcd(17, 5), 1)
        self.assertEqual(rsa.gcd(0, 9), 9)

    def test_extended_gcd_identity(self):
        for _ in range(100):
            a, b = random_below(10**12) + 1, random_below(10**12) + 1
            g, x, y = rsa.extended_gcd(a, b)
            self.assertEqual(a * x + b * y, g)
            self.assertEqual(g, rsa.gcd(a, b))

    def test_mod_inverse(self):
        self.assertEqual(rsa.mod_inverse(3, 11), 4)  # 3 · 4 = 12 ≡ 1 (mod 11)
        for _ in range(50):
            m = rsa.generate_prime(64)
            a = random_below(m - 1) + 1
            self.assertEqual((a * rsa.mod_inverse(a, m)) % m, 1)

    def test_mod_pow_matches_builtin(self):
        """Kendi yazdığımız üs alma, Python'un pow(a, b, m) sonucuyla aynı mı?"""
        self.assertEqual(rsa.mod_pow(3, 4, 5), 1)  # Hafta 2 örneği
        for _ in range(100):
            a = random_below(2**512)
            b = random_below(2**512)
            m = random_below(2**512) + 2
            self.assertEqual(rsa.mod_pow(a, b, m), pow(a, b, m))

    def test_fermat_little_theorem(self):
        """Hafta 2: 2^10 mod 11 = 1."""
        self.assertEqual(rsa.mod_pow(2, 10, 11), 1)


class TestPrimality(unittest.TestCase):

    def test_small_values(self):
        primes = [2, 3, 5, 7, 11, 13, 997, 1009, 7919]
        composites = [0, 1, 4, 9, 15, 1001, 7917]
        for p in primes:
            self.assertTrue(rsa.is_probable_prime(p), p)
        for c in composites:
            self.assertFalse(rsa.is_probable_prime(c), c)

    def test_large_known_primes(self):
        """Mersenne asalları 2^127 − 1 ve 2^521 − 1."""
        self.assertTrue(rsa.is_probable_prime(2**127 - 1))
        self.assertTrue(rsa.is_probable_prime(2**521 - 1))

    def test_tricky_composites(self):
        """Fermat testini kandıran sayılar Miller–Rabin'i kandıramaz."""
        carmichael = [561, 1105, 1729, 41041, 825265, 321197185]
        strong_pseudoprime_base2 = [2047, 3277, 4033, 4681, 8321]
        for n in carmichael + strong_pseudoprime_base2:
            self.assertFalse(rsa.is_probable_prime(n), n)
        self.assertFalse(rsa.is_probable_prime((2**61 - 1) * (2**89 - 1)))

    def test_generated_prime_bit_length(self):
        for bits in (64, 128, 256):
            p = rsa.generate_prime(bits)
            self.assertEqual(p.bit_length(), bits)
            self.assertTrue(p % 2 == 1)


class TestKeyGeneration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_keypair(2048)

    def test_key_properties(self):
        k = self.key
        phi = (k.p - 1) * (k.q - 1)
        self.assertEqual(k.n, k.p * k.q)
        self.assertEqual(k.n.bit_length(), 2048)
        self.assertNotEqual(k.p, k.q)
        self.assertEqual(k.e, 65537)
        self.assertEqual((k.e * k.d) % phi, 1)
        self.assertTrue(rsa.is_probable_prime(k.p))
        self.assertTrue(rsa.is_probable_prime(k.q))

    def test_textbook_round_trip(self):
        for _ in range(10):
            m = random_below(self.key.n)
            c = rsa.encrypt_int(m, self.key.public_key)
            self.assertEqual(rsa.decrypt_int(c, self.key), m)

    def test_padded_round_trip(self):
        for length in (0, 1, 16, 32, 100, 245):  # 245 = 256 − 3 − 8 (azami)
            msg = random_bytes(length)
            ct = rsa.encrypt(msg, self.key.public_key)
            self.assertEqual(len(ct), 256)
            self.assertEqual(rsa.decrypt(ct, self.key), msg)

    def test_padding_makes_encryption_randomized(self):
        """Aynı oturum anahtarı iki kez şifrelenince farklı şifreli metin çıkar."""
        session_key = random_bytes(32)
        ct1 = rsa.encrypt(session_key, self.key.public_key)
        ct2 = rsa.encrypt(session_key, self.key.public_key)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(rsa.decrypt(ct1, self.key), rsa.decrypt(ct2, self.key))

    def test_message_too_long(self):
        with self.assertRaises(ValueError):
            rsa.encrypt(random_bytes(246), self.key.public_key)

    def test_wrong_private_key_fails(self):
        """Başka bir kullanıcının özel anahtarıyla oturum anahtarı çözülemez."""
        other = rsa.generate_keypair(1024)
        other_ct = rsa.encrypt(b"A-B oturum anahtari", other.public_key)
        with self.assertRaises(DecryptionError):
            rsa.decrypt(other_ct, self.key)  # uzunluk bile tutmaz
        ct = rsa.encrypt(b"A-B oturum anahtari", self.key.public_key)
        third = rsa.generate_keypair(2048)
        try:
            self.assertNotEqual(rsa.decrypt(ct, third), b"A-B oturum anahtari")
        except DecryptionError:
            pass  # beklenen sonuç: dolgu biçimi tutmaz

    def test_tampered_ciphertext_rejected(self):
        ct = bytearray(rsa.encrypt(b"gizli", self.key.public_key))
        ct[100] ^= 0xFF
        try:
            self.assertNotEqual(rsa.decrypt(bytes(ct), self.key), b"gizli")
        except DecryptionError:
            pass

    def test_serialization(self):
        restored = rsa.RSAPrivateKey.from_dict(self.key.to_dict())
        self.assertEqual(restored, self.key)
        pub = rsa.RSAPublicKey.from_dict(self.key.public_key.to_dict())
        self.assertEqual(pub, self.key.public_key)



class TestSignature(unittest.TestCase):
    """RSA dijital imza (RFC 8017, RSASSA-PKCS1-v1_5 + SHA-256)."""

    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_keypair(2048)
        cls.other = rsa.generate_keypair(2048)

    def test_sign_verify_round_trip(self):
        for msg in (b"", b"abc", "Konuşma anahtarı paketi – Ayşe→Burak".encode(), random_bytes(5000)):
            sig = rsa.sign(msg, self.key)
            self.assertEqual(len(sig), 256)
            self.assertTrue(rsa.verify(msg, sig, self.key.public_key))

    def test_encoded_block_structure(self):
        """s^e mod n, RFC 8017'deki bloğa birebir eşit olmalı (özet hashlib ile hesaplanır)."""
        msg = b"imza yapisi testi"
        sig = rsa.sign(msg, self.key)
        em = rsa.encrypt_int(int.from_bytes(sig, "big"), self.key.public_key).to_bytes(256, "big")
        digest_info = bytes.fromhex("3031300d060960864801650304020105000420")
        t = digest_info + hashlib.sha256(msg).digest()
        expected = b"\x00\x01" + b"\xff" * (256 - len(t) - 3) + b"\x00" + t
        self.assertEqual(em, expected)

    def test_signature_is_deterministic(self):
        self.assertEqual(rsa.sign(b"ayni", self.key), rsa.sign(b"ayni", self.key))

    def test_modified_message_rejected(self):
        sig = rsa.sign(b"A ile B konusmasi", self.key)
        self.assertFalse(rsa.verify(b"A ile C konusmasi", sig, self.key.public_key))

    def test_modified_signature_rejected(self):
        sig = bytearray(rsa.sign(b"mesaj", self.key))
        for pos in (0, 128, 255):
            bad = bytearray(sig)
            bad[pos] ^= 0x01
            self.assertFalse(rsa.verify(b"mesaj", bytes(bad), self.key.public_key))

    def test_wrong_public_key_rejected(self):
        """Başkasının (ör. sunucunun) anahtarıyla üretilen imza kabul edilmez."""
        sig = rsa.sign(b"mesaj", self.other)
        self.assertFalse(rsa.verify(b"mesaj", sig, self.key.public_key))

    def test_malformed_signatures_rejected(self):
        pub = self.key.public_key
        self.assertFalse(rsa.verify(b"m", b"", pub))
        self.assertFalse(rsa.verify(b"m", b"\x00" * 255, pub))
        self.assertFalse(rsa.verify(b"m", b"\xff" * 256, pub))  # s ≥ n
        self.assertFalse(rsa.verify(b"m", b"\x00" * 256, pub))
        self.assertFalse(rsa.verify(b"m", (1).to_bytes(256, "big"), pub))


if __name__ == "__main__":
    unittest.main()
