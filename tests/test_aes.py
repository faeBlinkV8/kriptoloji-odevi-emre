"""
AES-128 testleri.

Beklenen değerler resmi standart belgelerinden alınmıştır:
    - FIPS-197, Ek A.1 (anahtar genişletme), Ek B ve Ek C.1 (şifreleme örnekleri)
    - NIST SP 800-38A, F.1.1 (ECB-AES128 örnek vektörleri)
"""

import secrets
import unittest

from crypto.aes import (
    AES128, INV_SBOX, RCON, SBOX, gf_mul, inv_mix_columns, inv_shift_rows,
    mix_columns, shift_rows,
)

h = bytes.fromhex


class TestGaloisField(unittest.TestCase):
    """GF(2^8) aritmetiği (FIPS-197 Bölüm 4.2'deki örnekler)."""

    def test_multiplication_examples(self):
        self.assertEqual(gf_mul(0x57, 0x83), 0xC1)
        self.assertEqual(gf_mul(0x57, 0x13), 0xFE)

    def test_rcon(self):
        self.assertEqual(RCON, [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36])


class TestSBox(unittest.TestCase):
    """Hesaplanarak üretilen S-Box'un standart tabloyla aynı olduğunu doğrular."""

    def test_known_entries(self):
        self.assertEqual(SBOX[0x00], 0x63)
        self.assertEqual(SBOX[0x01], 0x7C)
        self.assertEqual(SBOX[0x53], 0xED)  # FIPS-197 Bölüm 5.1.1 örneği
        self.assertEqual(SBOX[0xFF], 0x16)

    def test_sbox_is_permutation_and_inverse(self):
        self.assertEqual(sorted(SBOX), list(range(256)))
        for a in range(256):
            self.assertEqual(INV_SBOX[SBOX[a]], a)


class TestRoundSteps(unittest.TestCase):
    """Her adımın tersiyle birlikte kimlik dönüşümü verdiğini kontrol eder."""

    def test_inverses(self):
        state = list(secrets.token_bytes(16))
        self.assertEqual(inv_shift_rows(shift_rows(state)), state)
        self.assertEqual(inv_mix_columns(mix_columns(state)), state)


class TestKeyExpansion(unittest.TestCase):
    """FIPS-197 Ek A.1."""

    def test_round_keys(self):
        aes = AES128(h("2b7e151628aed2a6abf7158809cf4f3c"))
        self.assertEqual(bytes(aes.round_keys[0]).hex(), "2b7e151628aed2a6abf7158809cf4f3c")
        self.assertEqual(bytes(aes.round_keys[1]).hex(), "a0fafe1788542cb123a339392a6c7605")
        self.assertEqual(bytes(aes.round_keys[10]).hex(), "d014f9a8c9ee2589e13f0cc8b6630ca6")


class TestAES128Vectors(unittest.TestCase):

    def test_fips197_appendix_b(self):
        aes = AES128(h("2b7e151628aed2a6abf7158809cf4f3c"))
        pt = h("3243f6a8885a308d313198a2e0370734")
        ct = h("3925841d02dc09fbdc118597196a0b32")
        self.assertEqual(aes.encrypt_block(pt), ct)
        self.assertEqual(aes.decrypt_block(ct), pt)

    def test_fips197_appendix_c1(self):
        aes = AES128(h("000102030405060708090a0b0c0d0e0f"))
        pt = h("00112233445566778899aabbccddeeff")
        ct = h("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes.encrypt_block(pt), ct)
        self.assertEqual(aes.decrypt_block(ct), pt)

    def test_fips197_appendix_c1_first_round_trace(self):
        """1. turun ara değerleri (FIPS-197 Ek C.1 'round[1]' satırları)."""
        aes = AES128(h("000102030405060708090a0b0c0d0e0f"))
        trace: list = []
        aes.encrypt_block(h("00112233445566778899aabbccddeeff"), trace=trace)
        steps = {(r, s): v for r, s, v in trace}
        self.assertEqual(steps[(0, "add_round_key")], "00102030405060708090a0b0c0d0e0f0")
        self.assertEqual(steps[(1, "sub_bytes")], "63cab7040953d051cd60e0e7ba70e18c")
        self.assertEqual(steps[(1, "shift_rows")], "6353e08c0960e104cd70b751bacad0e7")
        self.assertEqual(steps[(1, "mix_columns")], "5f72641557f5bc92f7be3b291db9f91a")

    def test_sp800_38a_ecb_vectors(self):
        aes = AES128(h("2b7e151628aed2a6abf7158809cf4f3c"))
        vectors = [
            ("6bc1bee22e409f96e93d7e117393172a", "3ad77bb40d7a3660a89ecaf32466ef97"),
            ("ae2d8a571e03ac9c9eb76fac45af8e51", "f5d3d58503b9699de785895a96fdbaaf"),
            ("30c81c46a35ce411e5fbc1191a0a52ef", "43b1cd7f598ece23881b00e3ed030688"),
            ("f69f2445df4f9b17ad2b417be66c3710", "7b0c785e27e8ad3f8223207104725dd4"),
        ]
        for pt, ct in vectors:
            with self.subTest(pt=pt):
                self.assertEqual(aes.encrypt_block(h(pt)).hex(), ct)
                self.assertEqual(aes.decrypt_block(h(ct)).hex(), pt)

    def test_random_round_trip(self):
        """Rastgele anahtar ve bloklarla şifrele → çöz = orijinal."""
        for _ in range(50):
            aes = AES128(secrets.token_bytes(16))
            block = secrets.token_bytes(16)
            self.assertEqual(aes.decrypt_block(aes.encrypt_block(block)), block)


class TestInputValidation(unittest.TestCase):

    def test_wrong_key_length(self):
        with self.assertRaises(ValueError):
            AES128(b"kisa")

    def test_wrong_block_length(self):
        aes = AES128(bytes(16))
        with self.assertRaises(ValueError):
            aes.encrypt_block(b"15 bayt blok...")
        with self.assertRaises(ValueError):
            aes.decrypt_block(bytes(17))


if __name__ == "__main__":
    unittest.main()
