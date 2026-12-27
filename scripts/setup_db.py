"""
Veritabanı kurulum betiği (tek seferlik).

Ne yapar?
  1. PostgreSQL yönetici (postgres) parolasını ekranda göstermeden sorar.
  2. Uygulamaya özel bir veritabanı kullanıcısı (kripto_app) oluşturur.
  3. Uygulamanın veritabanını (kripto_chat) oluşturur.
  4. Bağlantı bilgilerini config.local.json dosyasına yazar.
     (Bu dosya .gitignore içinde olduğu için git'e eklenmez.)

Yönetici parolası hiçbir yere kaydedilmez; yalnızca bu betik çalışırken kullanılır.
Betik tekrar çalıştırılırsa mevcut kullanıcının parolasını yeniler, veritabanını silmez.

Çalıştırma (proje klasöründe):
    .venv\\Scripts\\python scripts\\setup_db.py
"""

import getpass
import json
import secrets
from pathlib import Path

import psycopg
from psycopg import sql

HOST = "localhost"
PORT = 5432
APP_USER = "kripto_app"
APP_DB = "kripto_chat"
CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.local.json"


def main() -> None:
    admin_password = getpass.getpass("PostgreSQL 'postgres' kullanıcısının parolası: ")

    # Uygulama kullanıcısı için rastgele parola (veritabanı erişim parolası,
    # mesaj şifrelemesiyle ilgisi yok).
    app_password = secrets.token_urlsafe(24)

    # CREATE DATABASE bir işlem (transaction) içinde çalışamaz → autocommit.
    with psycopg.connect(
        host=HOST, port=PORT, user="postgres", password=admin_password,
        dbname="postgres", autocommit=True,
    ) as conn:
        role_exists = conn.execute(
            "SELECT 1 FROM pg_roles WHERE rolname = %s", (APP_USER,)
        ).fetchone()
        if role_exists:
            conn.execute(sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(
                sql.Identifier(APP_USER), sql.Literal(app_password)))
            print(f"Kullanıcı '{APP_USER}' zaten vardı, parolası yenilendi.")
        else:
            conn.execute(sql.SQL("CREATE ROLE {} WITH LOGIN PASSWORD {}").format(
                sql.Identifier(APP_USER), sql.Literal(app_password)))
            print(f"Kullanıcı '{APP_USER}' oluşturuldu.")

        db_exists = conn.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s", (APP_DB,)
        ).fetchone()
        if db_exists:
            print(f"Veritabanı '{APP_DB}' zaten var, dokunulmadı.")
        else:
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER {} ENCODING 'UTF8'").format(
                sql.Identifier(APP_DB), sql.Identifier(APP_USER)))
            print(f"Veritabanı '{APP_DB}' oluşturuldu.")

    config = {
        "db": {
            "host": HOST,
            "port": PORT,
            "user": APP_USER,
            "password": app_password,
            "dbname": APP_DB,
        }
    }
    CONFIG_PATH.write_text(json.dumps(config, indent=2), encoding="utf-8")
    print(f"Bağlantı bilgileri yazıldı: {CONFIG_PATH}")

    # Kontrol: uygulama kullanıcısıyla bağlanılabiliyor mu?
    with psycopg.connect(**config["db"]) as conn:
        user, db = conn.execute("SELECT current_user, current_database()").fetchone()
    print(f"Bağlantı testi başarılı: kullanıcı={user}, veritabanı={db}")


if __name__ == "__main__":
    try:
        main()
    except psycopg.OperationalError as exc:
        print("Bağlantı hatası (parola yanlış olabilir):", exc)
