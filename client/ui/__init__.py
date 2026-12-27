"""
PyQt6 arayüzü.

    main_window.py → ana pencere; giriş ekranı ile sohbet ekranı arasında geçiş
    login_page.py  → giriş ve kayıt formları
    chat_page.py   → sohbet sekmesi ve "Tüm Trafik" sekmesi
    worker.py      → uzun süren işleri arka planda çalıştırma yardımcısı

Arayüz şifreleme yapmaz; tüm işlemler için ChatSession'ı çağırır.
"""
