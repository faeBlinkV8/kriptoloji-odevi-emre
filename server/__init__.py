"""
KriptoChat sunucusu (backend).

Katmanlar:
    http_server.py  → HTTP isteklerini karşılar, JSON'a çevirir, oturumu doğrular
    api.py          → iş kuralları (kayıt, giriş, mesaj gönderme…) ve doğrulamalar
    repositories.py → SQL sorguları (veritabanı erişimi)
    db.py           → PostgreSQL bağlantısı ve şema kurulumu

Sunucu mesajların düz halini HİÇBİR ZAMAN görmez: şifreleme ve çözme
istemcide yapılır. Sunucu yalnızca şifreli veriyi saklar ve iletir.
"""
