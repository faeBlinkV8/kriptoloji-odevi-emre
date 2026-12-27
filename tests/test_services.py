"""
Hibrit şifreleme servisi testleri.

En önemli test: TestThreeUserIsolation – A, B ve C kullanıcılarıyla Kriter 2
ve Kriter 3'teki senaryonun kriptografi katmanında doğrulanması.
"""

import unittest

from crypto import rsa
from crypto import services as svc
from crypto.modes import DecryptionError
from crypto.random_util import random_bytes

FAST_ITERATIONS = 10   # testleri hızlandırmak için (uygulama 10.000 kullanır)
FAST_KEY_BITS = 1024   # testleri hızlandırmak için (uygulama 2048 kullanır)


class TestAuthenticatedCipher(unittest.TestCase):

    def setUp(self):
        self.cipher = svc.AuthenticatedCipher(random_bytes(16), random_bytes(32))

    def test_round_trip(self):
        payload = self.cipher.encrypt(b"veri", b"ek")
        self.assertEqual(self.cipher.decrypt(payload, b"ek"), b"veri")

    def test_tampering_detected(self):
        payload = self.cipher.encrypt(b"Hesaba 1000 TL aktar")
        flip = lambda b: bytes([b[0] ^ 1]) + b[1:]
        variants = [
            svc.EncryptedPayload(flip(payload.iv), payload.ciphertext, payload.tag),
            svc.EncryptedPayload(payload.iv, flip(payload.ciphertext), payload.tag),
            svc.EncryptedPayload(payload.iv, payload.ciphertext, flip(payload.tag)),
        ]
        for tampered in variants:
            with self.assertRaises(svc.IntegrityError):
                self.cipher.decrypt(tampered)

    def test_associated_data_mismatch(self):
        payload = self.cipher.encrypt(b"veri", b"konusma-1")
        with self.assertRaises(svc.IntegrityError):
            self.cipher.decrypt(payload, b"konusma-2")

    def test_payload_serialization(self):
        payload = self.cipher.encrypt(b"veri")
        self.assertEqual(svc.EncryptedPayload.from_dict(payload.to_dict()), payload)


class TestAccount(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.bundle, cls.private_key = svc.create_account(
            "ayse", "Ayşe-Parola-1", iterations=FAST_ITERATIONS, key_bits=FAST_KEY_BITS)

    def test_correct_password_logs_in_and_unlocks_key(self):
        keys = svc.derive_user_keys("Ayşe-Parola-1", self.bundle.salt, self.bundle.iterations)
        self.assertTrue(svc.verify_auth_key(keys.auth_key, self.bundle.verifier))
        unlocked = svc.unlock_private_key(self.bundle.encrypted_private_key, keys, "ayse")
        self.assertEqual(unlocked, self.private_key)

    def test_wrong_password_rejected(self):
        keys = svc.derive_user_keys("yanlis", self.bundle.salt, self.bundle.iterations)
        self.assertFalse(svc.verify_auth_key(keys.auth_key, self.bundle.verifier))
        with self.assertRaises(svc.IntegrityError):
            svc.unlock_private_key(self.bundle.encrypted_private_key, keys, "ayse")

    def test_bundle_contains_no_secrets_in_clear(self):
        """Sunucuya giden pakette parola ve özel anahtar (d) açık halde yok."""
        stored = (repr(self.bundle).encode("utf-8")
                  + self.bundle.encrypted_private_key.ciphertext)
        self.assertNotIn("Ayşe-Parola-1".encode("utf-8"), stored)
        self.assertNotIn(format(self.private_key.d, "x").encode(), stored)
        self.assertNotIn(self.private_key.d.to_bytes(128, "big"), stored)

    def test_private_key_bound_to_username(self):
        """Başka bir kullanıcının adıyla aynı şifreli anahtar açılamaz."""
        keys = svc.derive_user_keys("Ayşe-Parola-1", self.bundle.salt, self.bundle.iterations)
        with self.assertRaises(svc.IntegrityError):
            svc.unlock_private_key(self.bundle.encrypted_private_key, keys, "mehmet")


class TestThreeUserIsolation(unittest.TestCase):
    """A–B, A–C, B–C için ayrı anahtarlar; üçüncü kişi yalnızca şifreli metin görür."""

    @classmethod
    def setUpClass(cls):
        cls.priv = {}
        cls.pub = {}
        for name in ("A", "B", "C"):
            bundle, private_key = svc.create_account(
                name, f"{name}-parola", iterations=FAST_ITERATIONS, key_bits=FAST_KEY_BITS)
            cls.priv[name] = private_key
            cls.pub[name] = bundle.public_key

        # Her ikili için ayrı oturum sırrı ve iki şifreli kopya (sunucuda saklanacak)
        cls.wrapped = {}
        cls.secrets = {}
        for x, y in (("A", "B"), ("A", "C"), ("B", "C")):
            secret, for_x, for_y = svc.create_conversation_keys(cls.pub[x], cls.pub[y])
            cls.secrets[x + y] = secret
            cls.wrapped[(x + y, x)] = for_x
            cls.wrapped[(x + y, y)] = for_y

    def _secret_as_seen_by(self, pair: str, user: str) -> bytes:
        return svc.unwrap_session_secret(self.wrapped[(pair, user)], self.priv[user])

    def test_each_pair_has_distinct_key(self):
        self.assertEqual(len(set(self.secrets.values())), 3)

    def test_both_participants_recover_same_secret(self):
        for pair in ("AB", "AC", "BC"):
            x, y = pair
            self.assertEqual(self._secret_as_seen_by(pair, x), self.secrets[pair])
            self.assertEqual(self._secret_as_seen_by(pair, y), self.secrets[pair])

    def test_third_party_cannot_unwrap_pair_key(self):
        """C, A–B konuşmasının anahtar kopyalarından hiçbirini kendi özel anahtarıyla çözemez."""
        for pair, outsider in (("AB", "C"), ("AC", "B"), ("BC", "A")):
            for participant in pair:
                wrapped = self.wrapped[(pair, participant)]
                with self.subTest(pair=pair, outsider=outsider, copy_of=participant):
                    try:
                        result = svc.unwrap_session_secret(wrapped, self.priv[outsider])
                        self.assertNotEqual(result, self.secrets[pair])
                    except DecryptionError:
                        pass  # beklenen sonuç

    def test_message_flow_and_isolation(self):
        """A → B mesajı: B okur; C kendi anahtarlarıyla okuyamaz."""
        a_side = svc.ConversationCipher(self._secret_as_seen_by("AB", "A"), "AB")
        payload = a_side.encrypt_message("Merhaba B, yarın 10'da görüşelim.", sender="A")

        # Sunucuda/veritabanında görünen: yalnızca şifreli baytlar
        self.assertNotIn("Merhaba".encode(), payload.ciphertext)

        b_side = svc.ConversationCipher(self._secret_as_seen_by("AB", "B"), "AB")
        self.assertEqual(b_side.decrypt_message(payload, sender="A"),
                         "Merhaba B, yarın 10'da görüşelim.")

        # C'nin elindeki anahtarlar: A–C ve B–C oturum sırları
        for pair in ("AC", "BC"):
            c_side = svc.ConversationCipher(self._secret_as_seen_by(pair, "C"), "AB")
            with self.assertRaises(svc.IntegrityError):
                c_side.decrypt_message(payload, sender="A")

    def test_message_cannot_be_moved_or_resent_as_other_sender(self):
        """Etiket konuşmaya ve gönderene bağlı: mesaj taşınamaz, gönderen değiştirilemez."""
        secret = self.secrets["AB"]
        payload = svc.ConversationCipher(secret, "AB").encrypt_message("selam", "A")
        with self.assertRaises(svc.IntegrityError):
            svc.ConversationCipher(secret, "AB").decrypt_message(payload, sender="B")
        with self.assertRaises(svc.IntegrityError):
            svc.ConversationCipher(secret, "AC").decrypt_message(payload, sender="A")

    def test_same_message_twice_differs(self):
        cipher = svc.ConversationCipher(self.secrets["BC"], "BC")
        p1 = cipher.encrypt_message("tamam", "B")
        p2 = cipher.encrypt_message("tamam", "B")
        self.assertNotEqual(p1.ciphertext, p2.ciphertext)



class TestIdentity(unittest.TestCase):
    """Parmak izi ve konuşma anahtarı imzası (ortadaki adam saldırısına karşı)."""

    @classmethod
    def setUpClass(cls):
        cls.a = rsa.generate_keypair(1024)
        cls.b = rsa.generate_keypair(1024)
        cls.server = rsa.generate_keypair(1024)

    def test_fingerprint_format_and_uniqueness(self):
        fp_a = svc.public_key_fingerprint(self.a.public_key)
        self.assertEqual(len(fp_a), 32)
        self.assertEqual(fp_a, svc.public_key_fingerprint(self.a.public_key))
        self.assertNotEqual(fp_a, svc.public_key_fingerprint(self.b.public_key))
        text = svc.format_fingerprint(fp_a)
        self.assertEqual(len(text.split()), 16)
        self.assertTrue(all(len(g) == 4 for g in text.split()))

    def _package(self):
        _, wa, wb = svc.create_conversation_keys(self.a.public_key, self.b.public_key)
        return wa, wb

    def test_signed_package_verifies(self):
        wa, wb = self._package()
        sig = svc.sign_conversation_keys(self.a, "A", "B", wa, wb)
        self.assertTrue(svc.verify_conversation_keys(self.a.public_key, "A", "B", wa, wb, sig))

    def test_server_signature_rejected(self):
        """Sunucunun kendi anahtarıyla attığı imza, A'nın anahtarıyla doğrulanmaz."""
        wa, wb = self._package()
        sig = svc.sign_conversation_keys(self.server, "A", "B", wa, wb)
        self.assertFalse(svc.verify_conversation_keys(self.a.public_key, "A", "B", wa, wb, sig))

    def test_any_change_to_package_rejected(self):
        wa, wb = self._package()
        sig = svc.sign_conversation_keys(self.a, "A", "B", wa, wb)
        other_wa, other_wb = self._package()
        pub = self.a.public_key
        self.assertFalse(svc.verify_conversation_keys(pub, "A", "C", wa, wb, sig))      # kişi
        self.assertFalse(svc.verify_conversation_keys(pub, "B", "A", wa, wb, sig))      # yön
        self.assertFalse(svc.verify_conversation_keys(pub, "A", "B", other_wa, wb, sig))
        self.assertFalse(svc.verify_conversation_keys(pub, "A", "B", wa, other_wb, sig))
        self.assertFalse(svc.verify_conversation_keys(pub, "A", "B", wb, wa, sig))      # yer değiştirme


if __name__ == "__main__":
    unittest.main()
