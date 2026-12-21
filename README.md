# vulnscan-auto

FastAPI tabanlı, modüler ve kimlik doğrulamalı zafiyet tarama paneli. 25 modül, SQLite (WAL) kayıt, WebSocket canlı akış, JSON/CSV/HTML rapor, SSRF korumalı hedef doğrulama ve yapılandırılabilir tarama motoru içerir.

> **Yetki:** Bu aracı yalnızca sahibi olduğunuz veya yazılı izin aldığınız sistemleri test etmek için kullanın. Modüller hedefe gerçek HTTP/TCP istekleri gönderir.

## Hızlı başlangıç

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export ADMIN_USER=admin ADMIN_PASS=guclu-bir-sifre
uvicorn main:app --host 0.0.0.0 --port 8000
```

Aç: `http://localhost:8000` → giriş ekranı. Şifre `ADMIN_PASS` ile verilir (varsayılan `admin`, değiştirin!).

## Ortam değişkenleri

| Değişken | Açıklama |
|---|---|
| `ADMIN_USER`, `ADMIN_PASS` | Panele giriş için kullanıcı adı/şifre |
| `API_TOKEN` | API ve WebSocket için token (`X-API-Token` başlığı veya `Authorization: Bearer`) |
| `SECRET_KEY` | Oturum çerezi imza anahtarı (boşsa şifreden türetilir) |
| `DATA_DIR` | Veritabanı ve raporların kök klasörü (varsayılan `.`) |
| `DB_PATH` | SQLite dosya yolu (varsayılan `DATA_DIR/tarama.db`) |
| `PROXY`, `TOR_PROXY` | HTTP isteklerinde kullanılacak proxy (`TOR_PROXY` önceliklidir) |
| `PROXY_ZORUNLU` | `true` ise proxy tanımlı değilken tarama başlamaz |
| `ESZAMANLI_LIMIT` | Aynı anda çalışacak modül sayısı (varsayılan 20) |
| `MODUL_ZAMAN_ASIMI` | Modül başına saniye (varsayılan 30) |
| `OZEL_AG_IZIN` | `true` ise SSRF koruması kapanır (sadece test için) |
| `KESIF_ACIK`, `KESIF_HEDEF_SAYISI` | DuckDuckGo ile otomatik hedef keşfi (varsayılan kapalı) |
| `TG_TOKEN`, `TG_CHAT`, `TG_GROUP_CHAT` | Telegram bildirimi |
| `OPENAI_KEY` | LLM öneri modülü |
| `CONFIG_PATH` | `config.yaml` yolu |

Diğer ayarlar `config.yaml` dosyasındadır: eşzamanlılık, zaman aşımları, deneme sayısı, port listeleri, modül açma/kapama (`moduller.acik`), modül önceliği (`moduller.oncelik`), keşif sorguları.

## Mimari

```
main.py              FastAPI rotaları, oturum/API token doğrulaması, WebSocket
cekirdek/
  ayar.py            config.yaml + ortam değişkenleri
  loglama.py         JSON satırı yapılandırılmış log (modul/hedef/tarama_id alanlı)
  db.py              SQLite: WAL, yazma kilidi, eski şemadan otomatik göç
  kayit.py           modül kayıt defteri
  ws.py              WebSocket yayın yöneticisi
  onbellek.py        TTL'li sayfa önbelleği, tek uçuş (single-flight)
  hedef.py           URL normalleştirme + SSRF koruması (özel IP/port/şema engeli)
  istemci.py         HTTP istemcisi: proxy, zaman aşımı, üstel geri çekilmeli yeniden deneme
  baglam.py          modül bağlamı (istek, önbellekli sayfa, bulgu kaydı, atlandı durumu)
  motor.py           tarama motoru: hedef sırası, öncelikli modüller, iptal, durum kaydı
  auth.py            HMAC imzalı oturum çerezi, API token
  raporlama.py       JSON/CSV/HTML rapor biçimlendirme (HTML kaçışlı)
moduller/            25 modül (aşağıda)
arayuz/index.html    Tek sayfa panel: giriş, canlı log, modül durumları, bulgu tablosu
tests/               pytest birim + entegrasyon testleri (yerel sahte sunucu, aioresponses)
```

### Modüller ve öncelikler

Düşük `ONCELIK` değeri önce çalışır (config: `moduller.oncelik`).

| Öncelik | Modüller |
|---|---|
| 10 | `dizin`, `port` |
| 20 | `kimlik`, `jwt`, `dns`, `tls`, `web_zafiyet`, `cors`, `hostheader`, `oauth`, `graphql`, `waf`, `cve`, `konteyner`, `s3` |
| 30 | `crawler`, `dlp`, `yara`, `ratelimit`, `wayback`, `hibp`, `kesif` |
| 50 | `llm` |
| 90 | `rapor` (hedefin JSON + HTML rapor dosyasını yazar) |
| 95 | `bildirim` |

Notlar:
- `kimlik`: çerez `HttpOnly`/`Secure` bayraklarını Morsel üzerinden okur.
- `jwt`: token'ın **başlık** parçasını base64url çözer, `alg:none`/imzasız token'ı yakalar.
- `dns`: NS kayıtlarını bulur, yetkili sunucuya **gerçek TCP/53 AXFR** dener (`dns.query.xfr`, ayrı iş parçacığında).
- `tls`: sertifika ve kalan gün bilgisini `asyncio.to_thread` ile bloklamadan alır; konu alanını okunaklı yazar.
- `dizin`: 200 → hassasiyete göre kritik/yüksek; 301/302/401/403 → düşük önem.
- `ratelimit`: `429`, `Retry-After`, `X-RateLimit-*` başlıklarını kontrol eder; yoksa "belirgin rate limit tespit edilmedi" (düşük) yazar.
- `hibp`: alan adı için `breaches?domain=` uç noktasını kullanır; 401'de anahtar gerektiğini loglar.
- `dns`, `tls`, `port`, `konteyner` gibi TCP tabanlı modüller HTTP proxy'yi kullanamaz (yalnızca HTTP modülleri `PROXY`/`TOR_PROXY` üzerinden gider).
- `bildirim`/`llm`: yapılandırma yoksa modül durumu `atlandi` olarak kaydedilir, sessizce yutulmaz.
- `kesif`: hedef verilmezse DuckDuckGo'dan hedef arar (config: `kesif.acik`, varsayılan kapalı). Sonuç yoksa sabit test adreslerine düşmez.

## API

Tüm uç noktalar oturum çerezi (`POST /api/login`) veya `X-API-Token` / `Authorization: Bearer` ister. `GET /healthz` ve `GET /` herkese açıktır.

| Uç nokta | Açıklama |
|---|---|
| `POST /api/login` | `{kullanici, sifre}` → HttpOnly oturum çerezi |
| `POST /api/logout` | Çıkış |
| `GET /api/durum` | Motor durumu, son bulgular, modül durumları |
| `POST /api/scan` | `{hedefler: [...]}` (boşsa keşif açıksa otomatik) |
| `POST /api/scan/iptal` | Çalışan modül görevlerini keser |
| `GET /api/report?format=json\|csv\|html` | Rapor dışa aktarma (son veya `tarama_id` verilen tarama) |
| `GET /api/report/{json,csv,html}` | Kısayollar |
| `GET /api/moduller` | Modül listesi, öncelik, açık/kapalı |
| `GET /api/modul-durumlari` | Modül başına `tamam/hata/zaman_asimi/atlandi/iptal` |
| `GET /api/taramalar` | Tarama geçmişi |
| `GET /api/audit` | Denetim kaydı (kim, ne zaman, ne yaptı) |
| `WS /ws` | Canlı akış; bağlanınca `durum`, `bulgular`, `modul_durumlari` gönderir |

## Veritabanı

`tarama.db` (WAL modu, `busy_timeout=15s`, süreç içi yazma kilidi). Tablolar: `taramalar`, `sonuclar` (tarama_id, hedef, url, modül, kategori, tip, bulgu, kanıt, önem, zaman), `modul_durumlari`, `audit`. Eski şema açılışta otomatik güncellenir.

## Test

```bash
pip install -r requirements-dev.txt
pytest
```

Testler gerçek internet hedeflerine istek atmaz: yerel aiohttp sahte sunucusu ve `aioresponses` kullanılır. Kapsanan başlıklar: SSRF/URL doğrulama, kimlik doğrulama, JWT başlık ayrıştırma, çerez Morsel okuma, dizin önem seviyeleri, LFI/XSS, DNS AXFR (açık/kapalı), TLS konu biçimi, CORS/Host/GraphQL/OAuth, rate limit, port/konteyner, DLP/YARA (maskeli kanıt), S3/HIBP/Wayback/Telegram/OpenAI, keşif ayrıştırma, sayfa önbelleği, iptal/zaman aşımı/hata izolasyonu, modül önceliği, API/WS uçları, raporlama.

## Sınırlamalar

- PDF dışa aktarma yoktur; JSON, CSV ve HTML vardır.
- SSRF koruması hedefin çözümlenen IP'lerini denetler; DNS rebinding'e karşı tam koruma için ağ seviyesinde çıkış filtresi önerilir.
- TCP modülleri HTTP proxy kullanmaz; IP gizliliği zorunluysa bu modülleri `moduller.acik` ile kapatın veya tüm çıkışı ağ seviyesinde proxy'leyin.
- `rate limit` ve `hibp` sonuçları sezgiseldir; kanıt alanındaki açıklamalara bakın.
