"""
Kriptografi katmanının ortak arayüzleri.

Çalışma modları (CBC vb.) belirli bir algoritmaya değil bu soyut sınıfa
bağımlıdır. Böylece AES yerine başka bir blok şifre takılabilir
(SOLID – Bağımlılıkların Tersine Çevrilmesi ilkesi).
"""

from abc import ABC, abstractmethod


class BlockCipher(ABC):
    """Sabit uzunluktaki tek bir bloğu şifreleyen/çözen algoritmaların ortak arayüzü."""

    #: Blok uzunluğu (bayt cinsinden). Alt sınıflar belirler.
    block_size: int

    @abstractmethod
    def encrypt_block(self, block: bytes) -> bytes:
        """Tek bir açık metin bloğunu şifreler."""

    @abstractmethod
    def decrypt_block(self, block: bytes) -> bytes:
        """Tek bir şifreli metin bloğunu çözer."""
