# Vektör

Çok kiracılı, kimlik doğrulamalı güvenlik tarama ve bulgu yönetim platformu. FastAPI + SQLAlchemy (SQLite/PostgreSQL) + tek sayfa web arayüzü + CLI.

> **Yetki:** Yalnızca sahibi olduğunuz veya yazılı izin aldığınız sistemleri test edin. Modüller hedefe standart HTTP/TCP/DNS istekleri gönderir ve herkese açık kaynakları sorgular. Kapsam listeleri (izinli/yasaklı) ve kapsam dışı işaretleme ile yanlış hedefe istek gitmesini engelleyebilirsiniz. Sömürü (exploit), kalıcılık, veri sızdırma ve hizmet dışı bırakma (DoS) modülleri yoktur; `sqli`, `xss`, `ssrf`, `webshell` modülleri yalnızca zararsız tespit yapar.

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
| `VEKTOR_GIRIS_HIZ_LIMIT` | IP başına dakikalık giriş isteği sınırı (varsayılan 120) |
| `VEKTOR_LOG_SEVIYE` | Günlük seviyesi (varsayılan `INFO`) |
| `VEKTOR_CONFIG` | `config.yaml` yolu |
| `VEKTOR_PLUGIN_DIR` | Eklenti klasörü (varsayılan `eklentiler/`) |
| `VEKTOR_SMTP_HOST`, `VEKTOR_SMTP_PORT`, `VEKTOR_SMTP_USER`, `VEKTOR_SMTP_PASSWORD`, `VEKTOR_SMTP_FROM`, `VEKTOR_SMTP_TLS` | E-posta bildirimi (SMTP; 465'te SSL, diğer portlarda STARTTLS) |
| `VEKTOR_NOTIFY_EMAIL` | Bildirim e-postası alıcıları (virgülle); SMTP host ile birlikte e-posta bildirimini açar |
| `VEKTOR_TELEGRAM_TOKEN`, `VEKTOR_TELEGRAM_CHAT_ID` | Telegram bot bildirimi |
| `VEKTOR_AI_URL`, `VEKTOR_AI_KEY`, `VEKTOR_AI_MODEL` | OpenAI uyumlu AI analisti (`.../v1` veya `.../v1/chat/completions`; boşsa yerel kural tabanlı analiz) |

Diğer ayarlar (`config.yaml`): eşzamanlılık, zaman aşımları, port listesi, alt alan sözlüğü.

## Özellikler

**Kimlik ve erişim**
- JWT erişim (15 dk) + yenileme (7 gün) tokenı, yenileme rotasyonu, HttpOnly çerez
- Erişim tokenı oturuma bağlıdır (`sid`): çıkışta, oturum iptalinde veya şifre değişince anında geçersiz olur
- Giriş denemesi koruması: aynı IP + e-posta için 5 dakikada 5 hatalı denemeden sonra geçici kilit (HTTP 429); IP başına giriş isteği hız sınırı
- Roller: `viewer`, `test_expert`, `tenant_admin`, `admin`
- 2FA (TOTP) + tek kullanımlık yedek kodlar
- Oturum yönetimi: aktif oturum listesi, tek tek veya tümünü iptal; şifre değişince diğer oturumlar kapanır, mevcut oturum açık kalır
- API anahtarı: `vk_` önekli, bcrypt hash, önek gösterimi, süre, iptal
- Şifre politikası, şifre değiştirme
- Güvenlik başlıkları (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy; HTTPS'te HSTS) ve ters vekil arkasında `X-Forwarded-Proto` ile `Secure` çerez

**Varlıklar**
- Proje, hedef (URL / alan adı / IP / CIDR), etiket, öncelik, not, sürüm no
- Kapsam listeleri: izinli/yasaklı (alan adı, IP, CIDR, URL); yasaklı her zaman önce gelir
- Tarama profilleri (mod + modül seçimi)
- Zamanlanmış taramalar (dakika aralığıyla)

**Tarama motoru ve modüller (19 yerleşik + eklentiler)**
- Pasif: `dns` (kayıtlar + gerçek AXFR), `tls` (sertifika, kalan gün, zayıf protokol), `whois`, `ct` (crt.sh), `asn` (Team Cymru), `hibp` (alan adı ihlalleri), `cloud` (S3 öbek adları + CNAME bulut tespiti)
- Kapsam gerektiren: `headers` (güvenlik başlıkları), `subdomain` (CT + sözlük çözümleme), `port` (TCP bağlantı taraması), `ad` (LDAP/LDAPS/Kerberos portları + anonim LDAP bağlaması), `iot` (MQTT anonim bağlantı, telnet banner'ı, RTSP), `mobil` (assetlinks.json + apple-app-site-association), `wireless` (UniFi/Omada denetleyici portları ve giriş sayfası; radyo taraması yapmaz), `sqli` (hata tabanlı ve mantıksal SQL enjeksiyonu şüphesi; tırnak + `1=1`/`1=2` karşılaştırması, veri çekmez), `xss` (yansıyan XSS şüphesi; işaretleyici + çalışmayan `<vktx>` etiketi, betik çalıştırmaz), `ssrf` (URL benzeri parametrelerde ad getirme hatası arayarak SSRF şüphesi), `webshell` (mevcut webshell dosyası tespiti; bilinen dosya adlarına yalnızca GET atar ve yanıt gövdesinde webshell imzası arar; dosya yüklemez, komut çalıştırmaz, içerik dışarı aktarmaz). `sqli`, `xss`, `ssrf` yalnızca URL sorgu parametreleri, GET formları ve sayfadaki aynı alan adına giden parametreli bağlantıları dener; POST formlarına ve silme/çıkış gibi riskli bağlantılara dokunmaz, istek sayısını sınırlar.
- Eklenti sistemi: `eklentiler/` klasöründeki `.py` dosyaları (veya `VEKTOR_PLUGIN_DIR`) açılışta modül olarak yüklenir; örnek: `robots` (`robots.txt` + `security.txt` denetimi)
- Modül başına zaman aşımı, eşzamanlılık sınırı, hata izolasyonu, iptal
- Modül açma/kapama ve öncelik ayarı (panelden, sonraki taramada geçerli)
- SSRF koruması: şema, port, özel/ayrılmış IP denetimi; HTTP istemcisi her bağlantıda adı çözüp yalnızca güvenli IP'lere bağlanır (`GuvenliCozucu`), TCP modülleri de doğrulanmış IP'ye bağlanır
- Kapsam dışı hedefte standart tarama reddedilir; pasif mod izinli liste aramaz
- Proxy: HTTP modülleri `VEKTOR_PROXY` kullanır; TCP modülleri HTTP CONNECT tüneli, DNS modülü DoH (dns.google) kullanır

**Bulgu yönetimi**
- Durum akışı: yeni → inceleniyor → onaylandı → yanlış alarm → çözüldü → ertelendi → istismar edildi → ele geçirildi
- Önem: critical/high/medium/low/info, CVSS/CWE/OWASP/MITRE alanları
- Parmak izi ile aynı taramada yinelenen bulgu engeli
- SLA politikaları ve geciken bulgu işareti
- Toplu durum/önem/etiket güncelleme, yorumlar
- Retest: hemen (bulgunun modülünü yeniden çalıştırır) veya planlı (`scheduled_at`; zamanlayıcı sırası gelince taramayı başlatır); bulunursa `onaylandı`, bulunmazsa `inceleniyor` + bildirim
- Tarama karşılaştırma: yeni / kapanan / değişen bulgular
- Dışa aktarma: DefectDojo Generic Findings JSON, Jira CSV (`/api/export/findings?format=...`)

**AI analisti**
- Bulgu detayında "AI analiz" düğmesi (`POST /api/findings/{id}/ai-analiz`)
- `VEKTOR_AI_URL` tanımlıysa OpenAI uyumlu uç noktaya sorar; tanımlı değilse veya servis hata verirse yerel kural tabanlı analiz (etki, öncelik, adımlar) üretir
- Prompt yalnızca etki/öncelik/düzeltme ister; sömürü adımı istemez

**Kanıt**
- Otomatik kanıt (modül çıktısı) + manuel kanıt (not + en çok 5 MB dosya)
- Hash zinciri: SHA-256 + prev_hash; `/api/evidence/verify` zinciri doğrular, kurcalamayı yakalar
- Yasal tutma işareti; saklama süresi dolan kanıtlar saatlik temizlikle silinir

**Raporlar**
- JSON, CSV, HTML, Markdown, PDF (harici bağımlılık olmadan üretilir; Türkçe karakterler PDF'te ASCII'ye sadeleştirilir)
- SHA-256 özet + RSA-PSS-SHA256 imza (anahtar `data/anahtarlar/rapor_imza.pem`, ilk raporda üretilir; açık anahtar `GET /api/report-signing-key`)
- Doğrulama: hash + imza birlikte denetlenir (`GET /api/reports/{id}/verify`)
- 24 saat geçerli tokenlı indirme bağlantısı

**Canlı akış ve olaylar**
- WebSocket kanalları: `system` (yalnızca admin), `scan:{id}`, `finding:{id}`, `user:{id}`; token + kanal yetkisi + aktif oturum denetimi, mesaj hız sınırı
- Outbox tablosu + arka plan göndericisi: olaylar önce DB'ye yazılır, sonra HMAC-SHA256 imzalı webhook'lara, e-postaya (SMTP) ve Telegram'a iletilir; başarısızlıkta ölü mektup kuyruğu
- Olaylar: `finding.created`, `scan.completed`, `scan.error`, `retest.completed`, `webhook.test`

**Yönetim ve denetim**
- Denetim kaydı salt-okunur (SQLite tetikleyicisi / PostgreSQL kuralı güncelleme ve silmeyi engeller); filtre, sayfalama, CSV/JSON dışa aktarma
- Ayarlar (modül ayarları), SLA politikaları, saklama politikaları
- Modül sağlığı (çalışma sayısı, başarı oranı, ortalama süre)
- `/health`, `/metrics` (Prometheus metni), `/docs`, `/redoc`

**Arayüz (`arayuz/index.html`)**
- Giriş (2FA destekli), koyu/açık tema, mobil uyumlu
- Panel, projeler, hedefler, taramalar + canlı zaman çizelgesi, bulgular + kanıt görüntüleyici + AI analiz + planlı retest + dışa aktarma, raporlar (PDF dahil), profiller, kapsam, zamanlanmış taramalar, hesap/2FA/oturumlar, kullanıcılar, denetim kaydı, ayarlar

**CLI (`python -m vektor.cli`)**
- `saglik`, `moduller`, `hedefler`, `tara <hedef_id> [--izle] [--moduller dns,tls]`, `tarama <id>`, `bulgular [--onem high]`, `rapor <tarama_id> --bicim pdf --cikti dosya.pdf`, `denetim`
- Kimlik: `--anahtar vk_...` veya `--eposta/--sifre` (ortam: `VEKTOR_URL`, `VEKTOR_API_KEY`, `VEKTOR_EMAIL`, `VEKTOR_PASSWORD`)

## API özeti

Tüm `/api/*` uçları oturum çerezi, `Authorization: Bearer <erişim tokenı>` veya `X-API-Key: vk_...` ister. `/health`, `/healthz`, `/metrics`, `/`, `/docs` açıktır.

- Auth: `POST /api/auth/login`, `/refresh`, `/logout`, `GET /me`, `POST /change-password`, `POST /2fa/setup`, `/2fa/verify`, `/2fa/disable`, `GET/DELETE /sessions`
- Kullanıcılar: `GET/POST /api/users`, `PATCH/DELETE /api/users/{id}`
- Projeler: `GET/POST /api/projects`, `GET/PATCH/DELETE /api/projects/{id}`
- Hedefler: `GET/POST /api/targets`, `POST /api/targets/bulk`, `PATCH/DELETE /api/targets/{id}`
- Kapsam: `GET/POST /api/scope-lists`, `DELETE /api/scope-lists/{id}`
- Profiller: `GET/POST /api/profiles`, `PATCH/DELETE /api/profiles/{id}`
- Taramalar: `POST/GET /api/scans`, `GET /api/scans/{id}`, `/timeline`, `POST /api/scans/{id}/cancel`, `GET /api/scans/compare?a=&b=`
- Bulgular: `GET /api/findings`, `GET/PATCH /api/findings/{id}`, `POST /api/findings/bulk`, `POST /api/findings/{id}/comments`, `POST /api/findings/{id}/retest` (`scheduled_at` ile planlı), `GET/POST /api/findings/{id}/evidence`, `POST /api/findings/{id}/ai-analiz`
- Dışa aktarma: `GET /api/export/findings?format=defectdojo|jira`
- Kanıt doğrulama: `GET /api/evidence/verify?finding_id=`
- Raporlar: `POST/GET /api/reports`, `GET /api/reports/{id}`, `/token`, `/download`, `/verify`, `GET /api/report-signing-key`
- Zamanlanmış: `GET/POST /api/scheduled-scans`, `PATCH/DELETE /api/scheduled-scans/{id}`
- Bildirimler: `GET /api/notifications`, `POST /api/notifications/{id}/read`, `/read-all`, `GET/PUT /api/notifications/prefs`
- Webhook: `GET/POST /api/webhooks`, `DELETE /api/webhooks/{id}`, `POST /api/webhooks/{id}/test`
- Yönetim: `GET /api/admin/audit-logs`, `/export`, `GET/POST/DELETE /api/admin/api-keys`, `GET /api/admin/settings`, `PUT /api/admin/settings/{key}`, `GET/PUT /api/admin/sla-policies`, `GET/PUT /api/admin/retention-policies`, `GET /api/admin/dead-letters`, `GET /api/admin/modules-health`
- Sistem: `GET /api/modules`, `GET /api/dashboard`, `GET /api/health`, `WS /ws?kanal=...`, `GET /health`, `/metrics`, `/docs`

## Veritabanı

Tüm kimlikler UUID (v4). Tablolar: `organizations`, `users`, `projects`, `targets`, `scope_lists`, `scan_profiles`, `scheduled_scans`, `scans`, `scan_timeline`, `findings`, `evidence`, `comments`, `retests`, `reports`, `audit_logs`, `api_keys`, `settings`, `notifications`, `user_notification_prefs`, `webhooks`, `outbox`, `dead_letter_queue`, `active_sessions`, `sla_policies`, `retention_policies`, `finding_relations`.

SQLite varsayılanı WAL modu ve yabancı anahtar kısıtları açık olarak çalışır. PostgreSQL için `pip install "psycopg[binary]"` ve `VEKTOR_DB_URL=postgresql+psycopg://...` yeterlidir. Eski `reports` tablosuna `signature` kolonu açılışta otomatik eklenir.

## Test

```bash
pip install -r requirements-dev.txt
pytest
```

34 test: kapsam/SSRF, güvenlik (şifre, JWT, 2FA, API anahtarı), kanıt zinciri kurcalama tespiti, denetim salt-okunurluğu, motor (bulgu, tekrar engeli, iptal, zaman aşımı, hata izolasyonu, retest), webhook/outbox/ölü mektup, zamanlanmış tarama + planlı retest + saklama temizliği, PDF rapor + RSA imza doğrulama, AI yerel analizi, modül/eklenti yükleme, güvenli TCP (SSRF), dışa aktarma uçları, API uçtan uca akış, RBAC, WebSocket yetkisi. Testler gerçek internet hedefine istek atmaz; yerel sahte sunucu kullanılır.

## Mimari notu ve bilinen sınırlar

- Tek süreçte asyncio görevleri + outbox döngüsü + zamanlayıcı çalışır. Celery/RabbitMQ/MinIO/Kubernetes kullanılmaz; yatay ölçek için görevleri ayrı işçilere taşımak gerekir.
- Sömürü (SQLi/XSS/SSRF istismarı yazma), kalıcılık, yanal hareket, veri sızdırma, hizmet dışı bırakma (DoS), kimlik bilgisi kırma modülleri yoktur; bunlar etik sınır dışında bırakılmıştır. `sqli`, `xss`, `ssrf` yalnızca tespit yapar: veri çekmez, sorgu yığmaz, betik veya olay işleyici göndermez, gecikme tabanlı test yapmaz, POST formlarına dokunmaz.
- Kablosuz modülü radyo seviyesinde tarama yapmaz (sunucunun telsizi yoktur); internetten görünen denetleyici portlarını/arayüzlerini denetler. Mobil modülü uygulama paketi (APK/IPA) analiz etmez; derin bağlantı dosyalarını denetler. AD modülü anonim LDAP bağlaması ve port denetimiyle sınırlıdır; parola/kimlik kırma yapmaz.
- PDF raporu harici kütüphane kullanmaz; Turkce karakterler ASCII'ye sadeleştirilir. Rapor imzası RSA-PSS-SHA256'dır; imzalama anahtarı sunucuda (`data/anahtarlar/rapor_imza.pem`) tutulur ve yedeklenmelidir.
- SSRF koruması her bağlantıda ad çözümlemesini denetler (`GuvenliCozucu`, doğrulanmış IP'ye TCP bağlantısı); proxy kullanılırken hedef doğrulaması çözümleme anında yapılır. Tam güvence için ağ seviyesinde çıkış filtresi önerilir.
- TCP modülleri proxy için yalnızca HTTP/HTTPS CONNECT destekler; SOCKS proxy desteklenmez. Proxy etkinken DNS modülü AXFR denemez.
- E-posta/Telegram bildirimleri genel ayardır (kiracı bazlı değil); alıcılar ortam değişkenleriyle belirlenir.
- `port` modülü yalnızca `config.yaml` içindeki port listesini dener; IoT/AD/kablosuz modüllerinin kendi sabit port listeleri vardır.
