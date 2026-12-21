# Vektör

Çok kiracılı, kimlik doğrulamalı güvenlik tarama ve bulgu yönetim platformu. FastAPI + SQLAlchemy (SQLite/PostgreSQL) + tek sayfa web arayüzü + CLI.

> **Yetki:** Yalnızca sahibi olduğunuz veya yazılı izin aldığınız sistemleri test edin. Modüller hedefe standart HTTP/TCP/DNS istekleri gönderir ve herkese açık kaynakları sorgular. Kapsam listeleri (izinli/yasaklı) ve kapsam dışı işaretleme ile yanlış hedefe istek gitmesini engelleyebilirsiniz. Sömürü (exploit), kalıcılık, veri sızdırma ve hizmet dışı bırakma (DoS) modülleri yoktur.

## Hızlı başlangıç

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export VEKTOR_ADMIN_EMAIL=admin@vektor.local
export VEKTOR_ADMIN_PASSWORD='Guclu!BirSifre2026'
# Opsiyonel: export VEKTOR_SECRET_KEY='uzun-rastgele-anahtar'
uvicorn main:app --host 0.0.0.0 --port 8000
```

Aç: `http://localhost:8000` → giriş ekranı.

`VEKTOR_ADMIN_PASSWORD` verilmezse ilk açılışta güçlü bir şifre üretilir ve `data/ilk_sifre.txt` dosyasına yazılır; dosyayı okuyup silin.

Render'da çalıştırmak için: Build `pip install -r requirements.txt`, Start `uvicorn main:app --host 0.0.0.0 --port $PORT`, disk `/var/data` → `VEKTOR_DATA_DIR=/var/data`. Zorunlu değişkenler: `VEKTOR_SECRET_KEY`, `VEKTOR_ADMIN_EMAIL`, `VEKTOR_ADMIN_PASSWORD`.

## Ortam değişkenleri

| Değişken | Açıklama |
|---|---|
| `VEKTOR_DATA_DIR` | Veritabanı, rapor, kanıt ve anahtar dosyalarının kök klasörü (varsayılan `./data`) |
| `VEKTOR_DB_URL` | Veritabanı adresi (`sqlite:///...` veya `postgresql+psycopg://...`; varsayılan SQLite) |
| `VEKTOR_SECRET_KEY` | JWT ve şifreleme anahtarı (boşsa her açılışta rastgele üretilir; kalıcı oturum için sabitleyin) |
| `VEKTOR_ADMIN_EMAIL`, `VEKTOR_ADMIN_PASSWORD`, `VEKTOR_ADMIN_NAME`, `VEKTOR_ORG_NAME` | İlk yönetici hesabı |
| `VEKTOR_PROXY` | HTTP istekleri + TCP/DNS modülleri için proxy (`http://...`; TCP'de HTTP CONNECT, DNS'te DoH kullanılır) |
| `VEKTOR_OZEL_AG_IZIN` | `true` ise özel/yerel IP'lere izin verilir (SSRF koruması kapanır; yalnızca test) |
| `VEKTOR_ERISIM_DAKIKA`, `VEKTOR_YENILEME_GUN` | Erişim ve yenileme tokenı süreleri |
| `VEKTOR_API_HIZ_LIMIT` | Kullanıcı/token başına dakikalık API isteği sınırı (varsayılan 1000) |
| `VEKTOR_LOG_SEVIYE` | Günlük seviyesi (varsayılan `INFO`) |
| `VEKTOR_CONFIG` | `config.yaml` yolu |
| `VEKTOR_PLUGIN_DIR` | Eklenti klasörü (varsayılan `eklentiler/`) |
| `VEKTOR_SMTP_HOST`, `VEKTOR_SMTP_PORT`, `VEKTOR_SMTP_USER`, `VEKTOR_SMTP_PASSWORD`, `VEKTOR_SMTP_FROM`, `VEKTOR_SMTP_TLS` | E-posta bildirimi (SMTP; 465'te SSL, diğer portlarda STARTTLS) |
| `VEKTOR_NOTIFY_EMAIL` | Bildirim e-postası alıcıları (virgülle); SMTP host ile birlikte e-posta bildirimini açar |
| `VEKTOR_TELEGRAM_TOKEN`, `VEKTOR_TELEGRAM_CHAT_ID` | Telegram bot bildirimi |
| `VEKTOR_AI_URL`, `VEKTOR_AI_KEY`, `VEKTOR_AI_MODEL` | OpenAI uyumlu AI analisti (`.../v1` veya `.../v1/chat/completions`; boşsa yerel kural tabanlı analiz) |

Diğer ayarlar (`config.yaml`): eşzamanlılık, zaman aşımları, port listesi, alt alan sözlüğü.
