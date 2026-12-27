"""
Uçtan uca entegrasyon testi: gerçek PostgreSQL + gerçek HTTP sunucusu + istemci.

Gerçek verilere dokunmamak için veritabanında geçici bir şema (test_xxxx)
oluşturulur ve test sonunda silinir. Sunucu rastgele bir portta, ayrı bir
iş parçacığında çalıştırılır.

Doğrulanan kriterler:
    - Kriter 2: A–B konuşurken C mesajı yalnızca şifreli görür
    - Kriter 3: veritabanında ve backend logunda mesajlar şifreli
    - Kriter 3: her ikili için ayrı anahtar
    - Ortadaki adam (MITM): kötü niyetli sunucunun açık anahtarı değiştirmesi
      ya da sahte konuşma anahtarı uydurması istemcide yakalanır
"""

import logging
import os
import shutil
import tempfile
import threading
import unittest
from pathlib import Path

from client.api_client import ApiClient, ApiError
from client.chat_session import TRUST_CHANGED, TRUST_UNVERIFIED, TRUST_VERIFIED, ChatSession, SecurityError
from client.trust_store import TrustStore, TrustStoreError
from crypto import rsa
from crypto import services as svc
from crypto.random_util import random_bytes
from server.api import ChatAPI
from server.config import CONFIG_PATH, load_config
from server.db import Database
from server.http_server import make_server
from server.sessions import SessionStore

FAST_ITERATIONS = 10   # testleri hızlandırmak için (uygulama 10.000 kullanır)
FAST_KEY_BITS = 1024   # testleri hızlandırmak için (uygulama 2048 kullanır)
PASSWORDS = {"A": "A-parola-ş", "B": "B-parola-ğ", "C": "C-parola-ü"}


class _ServerEnvironment(unittest.TestCase):
    """Geçici şema + gerçek sunucu + geçici istemci veri klasörü kuran ortak taban sınıf."""

    @classmethod
    def setUpClass(cls):
        cls.db = Database(load_config()["db"], schema="test_" + random_bytes(4).hex())
        cls.db.init_schema()
        cls.data_dir = Path(tempfile.mkdtemp(prefix="kripto_client_"))

        # Sunucu logunu geçici bir dosyaya yönlendir
        fd, path = tempfile.mkstemp(suffix=".log")
        os.close(fd)  # Windows'ta açık kalan tanıtıcı dosyanın silinmesini engeller
        cls.log_file = Path(path)
        cls.log_handler = logging.FileHandler(cls.log_file, encoding="utf-8")
        cls.logger = logging.getLogger("kripto.server")
        cls.logger.setLevel(logging.INFO)
        cls.logger.addHandler(cls.log_handler)

        cls.server = make_server(ChatAPI(cls.db, SessionStore()), "127.0.0.1", 0)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        try:
            cls.db.drop_schema()  # test şeması her durumda silinsin
        finally:
            cls.logger.removeHandler(cls.log_handler)
            cls.log_handler.close()
            cls.log_file.unlink(missing_ok=True)
            shutil.rmtree(cls.data_dir, ignore_errors=True)

    @classmethod
    def register_and_login(cls, name: str, password: str) -> ChatSession:
        ChatSession.register(ApiClient(cls.base_url), name, password,
                             iterations=FAST_ITERATIONS, key_bits=FAST_KEY_BITS)
        return cls.login(name, password)

    @classmethod
    def login(cls, name: str, password: str, api: ApiClient | None = None) -> ChatSession:
        return ChatSession.login(api or ApiClient(cls.base_url), name, password,
                                 data_dir=cls.data_dir)

    @staticmethod
    def peer_of(session: ChatSession, name: str):
        return next(p for p in session.peers() if p.username == name)


@unittest.skipUnless(CONFIG_PATH.exists(), "config.local.json yok (veritabanı kurulmamış)")
class TestEndToEnd(_ServerEnvironment):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.sessions = {name: cls.register_and_login(name, password)
                        for name, password in PASSWORDS.items()}

    # --- yardımcılar ----------------------------------------------------------

    def peer(self, viewer: str, name: str):
        return self.peer_of(self.sessions[viewer], name)

    def send(self, sender: str, receiver: str, text: str) -> int:
        return self.sessions[sender].send_message(self.peer(sender, receiver), text)["id"]

    def all_db_bytes(self) -> bytes:
        """Mesaj ve kullanıcı tablolarındaki tüm verilerin birleşimi."""
        with self.db.connect() as conn:
            rows = conn.execute("SELECT iv, ciphertext, tag FROM messages").fetchall()
            rows += conn.execute("SELECT * FROM users").fetchall()
        out = bytearray()
        for row in rows:
            for value in row:
                out += bytes(value) if isinstance(value, (bytes, memoryview)) else str(value).encode()
        return bytes(out)

    # --- testler --------------------------------------------------------------

    def test_duplicate_registration_rejected(self):
        with self.assertRaises(ApiError) as cm:
            ChatSession.register(ApiClient(self.base_url), "A", "baska",
                                 iterations=FAST_ITERATIONS, key_bits=FAST_KEY_BITS)
        self.assertEqual(cm.exception.status, 409)

    def test_wrong_password_rejected(self):
        with self.assertRaises(ApiError) as cm:
            self.login("A", "yanlis-parola")
        self.assertEqual(cm.exception.status, 401)

    def test_unknown_user_gets_consistent_fake_salt(self):
        """Var olmayan kullanıcı için de tuz döner: kullanıcı adı varlığı sızmaz."""
        api = ApiClient(self.base_url)
        salt1, it1 = api.get_salt("olmayan_kullanici")
        salt2, _ = api.get_salt("olmayan_kullanici")
        self.assertEqual(len(salt1), 16)
        self.assertEqual(salt1, salt2)
        self.assertEqual(it1, 10_000)

    def test_unauthenticated_requests_rejected(self):
        with self.assertRaises(ApiError) as cm:
            ApiClient(self.base_url).list_users()
        self.assertEqual(cm.exception.status, 401)

    def test_message_delivery_and_third_party_isolation(self):
        text = "A'dan B'ye gizli mesaj: yarın 10:00 – " + random_bytes(4).hex()
        msg_id = self.send("A", "B", text)

        # B mesajı okuyabilir
        received = self.sessions["B"].get_messages(self.peer("B", "A"))
        self.assertIn(text, [m.text for m in received])

        # C 'Tüm Trafik' görünümünde mesajı görür ama yalnızca şifreli
        traffic_c = {e.id: e for e in self.sessions["C"].get_traffic()}
        self.assertIn(msg_id, traffic_c)
        self.assertIsNone(traffic_c[msg_id].plaintext)
        self.assertTrue(traffic_c[msg_id].ciphertext_hex)
        self.assertNotIn(text.encode().hex(), traffic_c[msg_id].ciphertext_hex)

        # A aynı görünümde kendi mesajını çözülmüş görür
        traffic_a = {e.id: e for e in self.sessions["A"].get_traffic()}
        self.assertEqual(traffic_a[msg_id].plaintext, text)

        # C, A–B konuşmasının mesajlarını doğrudan isteyemez
        conv_id = traffic_c[msg_id].conversation_id
        with self.assertRaises(ApiError) as cm:
            self.sessions["C"].api.get_messages(conv_id)
        self.assertEqual(cm.exception.status, 403)

    def test_each_pair_has_separate_key(self):
        self.send("A", "B", "ab")
        self.send("A", "C", "ac")
        self.send("B", "C", "bc")
        with self.db.connect() as conn:
            conversations = conn.execute("SELECT count(*) FROM conversations").fetchone()[0]
            keys = [bytes(r[0]) for r in conn.execute(
                "SELECT wrapped_key FROM conversation_keys").fetchall()]
        self.assertEqual(conversations, 3)
        self.assertEqual(len(keys), 6)            # her konuşma için 2 kopya
        self.assertEqual(len(set(keys)), 6)       # hepsi birbirinden farklı

    def test_conversations_are_signed_by_creator(self):
        """Her konuşmanın anahtar paketi başlatan kişi tarafından imzalanmış olmalı."""
        self.send("A", "C", "imza kontrolu")
        with self.db.connect() as conn:
            rows = conn.execute("SELECT creator_id, key_signature FROM conversations").fetchall()
        self.assertTrue(rows)
        for creator_id, signature in rows:
            self.assertIsNotNone(creator_id)
            self.assertEqual(len(bytes(signature)), FAST_KEY_BITS // 8)

    def test_database_contains_no_plaintext(self):
        text = "Veritabaninda gorunmemesi gereken metin " + random_bytes(4).hex()
        self.send("B", "C", text)
        stored = self.all_db_bytes()
        self.assertNotIn(text.encode("utf-8"), stored)
        for password in PASSWORDS.values():
            self.assertNotIn(password.encode("utf-8"), stored)

    def test_server_log_contains_only_ciphertext(self):
        text = "Logda gorunmemesi gereken metin " + random_bytes(4).hex()
        self.send("C", "A", text)
        self.log_handler.flush()
        log = self.log_file.read_text(encoding="utf-8")
        self.assertNotIn(text, log)
        self.assertNotIn(text.encode().hex(), log)
        self.assertIn("sifreli_metin=", log)
        for password in PASSWORDS.values():
            self.assertNotIn(password, log)

    def test_logout_invalidates_token(self):
        api = ApiClient(self.base_url)
        session = self.login("B", PASSWORDS["B"], api)
        token = api.token
        session.logout()
        api.token = token  # eski token'la tekrar denensin
        with self.assertRaises(ApiError) as cm:
            api.list_users()
        self.assertEqual(cm.exception.status, 401)



@unittest.skipUnless(CONFIG_PATH.exists(), "config.local.json yok (veritabanı kurulmamış)")
class TestManInTheMiddle(_ServerEnvironment):
    """Kötü niyetli sunucu senaryoları: sunucu veritabanını istediği gibi değiştirebilir."""

    def new_pair(self, tag: str):
        a_name, b_name = f"{tag}_a", f"{tag}_b"
        a = self.register_and_login(a_name, "parola-a")
        b = self.register_and_login(b_name, "parola-b")
        return a, b

    def replace_public_key(self, username: str, key: rsa.RSAPublicKey) -> None:
        with self.db.connect() as conn:
            conn.execute("UPDATE users SET rsa_public_n = %s, rsa_public_e = %s WHERE username = %s",
                         (format(key.n, "x"), format(key.e, "x"), username))

    def user_id(self, username: str) -> int:
        with self.db.connect() as conn:
            return conn.execute("SELECT id FROM users WHERE username = %s",
                                (username,)).fetchone()[0]

    def test_fingerprints_match_when_no_attack(self):
        """Saldırı yokken iki tarafın gördüğü güvenlik kodları aynıdır."""
        a, b = self.new_pair("fp")
        self.assertEqual(self.peer_of(a, b.username).fingerprint, b.own_fingerprint)
        self.assertEqual(self.peer_of(b, a.username).fingerprint, a.own_fingerprint)
        self.assertEqual(self.peer_of(a, b.username).trust, TRUST_UNVERIFIED)

    def test_substituted_public_key_is_detected(self):
        """Sunucu, sabitlenmiş bir kişinin anahtarını kendi anahtarıyla değiştirir."""
        a, b = self.new_pair("swap")
        self.peer_of(a, b.username)                     # A, B'nin anahtarını sabitler
        attacker = rsa.generate_keypair(FAST_KEY_BITS)
        self.replace_public_key(b.username, attacker.public_key)

        peer = self.peer_of(a, b.username)
        self.assertEqual(peer.trust, TRUST_CHANGED)
        self.assertNotEqual(peer.fingerprint, b.own_fingerprint)
        with self.assertRaises(SecurityError):
            a.send_message(peer, "Bu mesaj gönderilmemeli")
        with self.db.connect() as conn:
            sent = conn.execute("SELECT count(*) FROM messages WHERE sender_id = %s",
                                (self.user_id(a.username),)).fetchone()[0]
            created = conn.execute("SELECT count(*) FROM conversations WHERE creator_id = %s",
                                   (self.user_id(a.username),)).fetchone()[0]
        self.assertEqual((sent, created), (0, 0))  # ne mesaj ne konuşma oluştu

    def test_substitution_before_first_contact_visible_in_fingerprint(self):
        """İlk temastan ÖNCE değiştirilen anahtar otomatik yakalanamaz (TOFU sınırı);
        ancak güvenlik kodları karşılaştırılınca fark ortaya çıkar."""
        a, b = self.new_pair("early")
        attacker = rsa.generate_keypair(FAST_KEY_BITS)
        self.replace_public_key(b.username, attacker.public_key)
        peer = self.peer_of(a, b.username)
        self.assertEqual(peer.trust, TRUST_UNVERIFIED)
        self.assertNotEqual(peer.fingerprint, b.own_fingerprint)  # kodlar uyuşmaz

    def test_server_cannot_forge_conversation_keys(self):
        """Sunucu kendi oturum sırrını iki tarafın GERÇEK açık anahtarıyla şifreleyip
        sahte bir konuşma oluşturur; imzası olmadığı/geçersiz olduğu için reddedilir."""
        for variant in ("imzasiz", "sahte_imza"):
            with self.subTest(variant=variant):
                a, b = self.new_pair(variant)
                secret, wrapped_a, wrapped_b = svc.create_conversation_keys(
                    self.peer_of(b, a.username).public_key, self.peer_of(a, b.username).public_key)
                signature = None
                if variant == "sahte_imza":
                    attacker = rsa.generate_keypair(FAST_KEY_BITS)
                    signature = svc.sign_conversation_keys(attacker, a.username, b.username,
                                                           wrapped_a, wrapped_b)
                a_id, b_id = self.user_id(a.username), self.user_id(b.username)
                fake = svc.ConversationCipher(secret, "0")
                with self.db.connect() as conn:
                    conv_id = conn.execute(
                        "INSERT INTO conversations (user_low_id, user_high_id, creator_id, key_signature) "
                        "VALUES (%s, %s, %s, %s) RETURNING id",
                        (min(a_id, b_id), max(a_id, b_id), a_id, signature)).fetchone()[0]
                    conn.execute("INSERT INTO conversation_keys VALUES (%s, %s, %s), (%s, %s, %s)",
                                 (conv_id, a_id, wrapped_a, conv_id, b_id, wrapped_b))
                    fake = svc.ConversationCipher(secret, str(conv_id))
                    p = fake.encrypt_message("Sunucunun sahte mesajı", sender=a.username)
                    conn.execute("INSERT INTO messages (conversation_id, sender_id, iv, ciphertext, tag) "
                                 "VALUES (%s, %s, %s, %s, %s)",
                                 (conv_id, a_id, p.iv, p.ciphertext, p.tag))

                peer = self.peer_of(b, a.username)
                with self.assertRaises(SecurityError):
                    b.get_messages(peer)
                with self.assertRaises(SecurityError):
                    b.send_message(peer, "Bu mesaj sahte konuşmaya gitmemeli")
                self.assertIsNotNone(b.conversation_problem(peer))
                for entry in b.get_traffic():
                    self.assertIsNone(entry.plaintext)  # sahte mesaj "çözülmüş" görünmez

    def test_mark_verified_persists_across_logins(self):
        a, b = self.new_pair("verify")
        a.mark_verified(self.peer_of(a, b.username))
        a.logout()
        again = self.login(a.username, "parola-a")
        self.assertEqual(self.peer_of(again, b.username).trust, TRUST_VERIFIED)

    def test_trust_store_tampering_detected(self):
        """Güvenilen kişiler dosyası değiştirilirse giriş sırasında fark edilir."""
        a, b = self.new_pair("tamper")
        self.peer_of(a, b.username)
        path = TrustStore.path_for(self.data_dir, a.username)
        data = bytearray(path.read_bytes())
        i = data.index(b'"ciphertext": "') + 20
        data[i] = ord("0") if data[i] != ord("0") else ord("1")
        path.write_bytes(bytes(data))
        with self.assertRaises(TrustStoreError):
            self.login(a.username, "parola-a")

    def test_unsigned_conversation_rejected_by_api(self):
        a, b = self.new_pair("api")
        peer = self.peer_of(a, b.username)
        _, wa, wb = svc.create_conversation_keys(peer.public_key, peer.public_key)
        with self.assertRaises(ApiError) as cm:
            a.api._request("POST", "/api/conversations", {
                "peer_id": peer.id, "wrapped_key_self": wa.hex(), "wrapped_key_peer": wb.hex()})
        self.assertEqual(cm.exception.status, 400)

    def test_normal_conversation_still_works(self):
        a, b = self.new_pair("normal")
        a.send_message(self.peer_of(a, b.username), "imzalı konuşma")
        self.assertEqual([m.text for m in b.get_messages(self.peer_of(b, a.username))],
                         ["imzalı konuşma"])


if __name__ == "__main__":
    unittest.main()
