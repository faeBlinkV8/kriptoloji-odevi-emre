"""
KriptoChat istemcisi (frontend).

Katmanlar:
    api_client.py   → sunucuyla HTTP/JSON konuşur (şifreleme bilmez)
    chat_session.py → oturum yönetimi; şifreleme/çözme burada, kripto katmanı
                      (crypto.services) çağrılarak yapılır
    ui/             → PyQt6 arayüzü (yalnızca chat_session'ı kullanır)
"""
