# Vektör

Çok kiracılı, kimlik doğrulamalı güvenlik tarama ve bulgu yönetim platformu. FastAPI + SQLAlchemy (SQLite/PostgreSQL) + tek sayfa web arayüzü + CLI.

> **Yetki:** Yalnızca sahibi olduğunuz veya yazılı izin aldığınız sistemleri test edin. Modüller hedefe standart HTTP/TCP/DNS istekleri gönderir ve herkese açık kaynakları sorgular. Kapsam listeleri (izinli/yasaklı) ve kapsam dışı işaretleme ile yanlış hedefe istek gitmesini engelleyebilirsiniz. Sömürü (exploit), kalıcılık, veri sızdırma ve hizmet dışı bırakma (DoS) modülleri yoktur.

## Ortam değişkenleri

| Değişken | Açıklama |
|---|---|
| `VEKTOR_DATA_DIR` | Veritabanı, rapor, kanıt ve anahtar dosyalarının kök klasörü (varsayılan `./data`) |
| `VEKTOR_DB_URL` | Veritabanı adresi (`sqlite:///...` veya `postgresql+psycopg://...`; varsayılan SQLite) |
| `VEKTOR_SECRET_KEY` | JWT ve şifreleme anahtarı (boşsa her açılışta rastgele üretilir; kalıcı oturum için sabitleyin) |
| `VEKTOR_ADMIN_EMAIL`, `VEKTOR_ADMIN_PASSWORD`, `VEKTOR_ADMIN_NAME`, `VEKTOR_ORG_NAME` | İlk yönetici hesabı |
| `VEKTOR_PROXY` | HTTP + TCP/DNS proxy (`http://...`; TCP'de HTTP CONNECT, DNS'te DoH) |
| `VEKTOR_OZEL_AG_IZIN` | `true` ise özel/yerel IP'lere izin verilir (SSRF koruması kapanır; yalnızca test) |
| `VEKTOR_PLUGIN_DIR` | Eklenti klasörü (varsayılan `eklentiler/`) |
| `VEKTOR_SMTP_HOST`, `VEKTOR_SMTP_PORT`, `VEKTOR_SMTP_USER`, `VEKTOR_SMTP_PASSWORD`, `VEKTOR_SMTP_FROM`, `VEKTOR_SMTP_TLS`, `VEKTOR_NOTIFY_EMAIL` | E-posta bildirimi (SMTP) |
| `VEKTOR_TELEGRAM_TOKEN`, `VEKTOR_TELEGRAM_CHAT_ID` | Telegram bot bildirimi |
| `VEKTOR_AI_URL`, `VEKTOR_AI_KEY`, `VEKTOR_AI_MODEL` | OpenAI uyumlu AI analisti (boşsa yerel kural tabanlı analiz) |
