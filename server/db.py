"""
PostgreSQL bağlantısı ve şema kurulumu.
"""

from pathlib import Path

import psycopg
from psycopg import sql

SCHEMA_FILE = Path(__file__).resolve().parent / "schema.sql"


class Database:
    """Veritabanı bağlantılarını üreten nesne.

    schema: verilirse tüm tablolar bu PostgreSQL şemasında (namespace) oluşturulur.
            Testler, gerçek verilere dokunmamak için geçici bir şema kullanır.
    """

    def __init__(self, params: dict, schema: str | None = None) -> None:
        self._params = dict(params)
        self.schema = schema

    def connect(self) -> psycopg.Connection:
        """Yeni bir bağlantı açar.

        `with db.connect() as conn:` bloğu hatasız biterse işlem (transaction)
        onaylanır (commit), hata olursa geri alınır (rollback).
        """
        params = dict(self._params)
        if self.schema:
            params["options"] = f"-c search_path={self.schema}"
        return psycopg.connect(**params)

    def init_schema(self) -> None:
        """Tabloları oluşturur (zaten varsa dokunmaz)."""
        with self.connect() as conn:
            if self.schema:
                conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(
                    sql.Identifier(self.schema)))
            conn.execute(SCHEMA_FILE.read_text(encoding="utf-8"))

    def drop_schema(self) -> None:
        """Test şemasını tüm tablolarıyla siler (yalnızca testlerde kullanılır)."""
        if not self.schema:
            raise RuntimeError("Varsayılan şema silinemez.")
        with psycopg.connect(**self._params) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                sql.Identifier(self.schema)))
