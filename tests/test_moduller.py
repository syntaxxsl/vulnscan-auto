# -*- coding: utf-8 -*-
import base64
import json
import re
from http.cookies import SimpleCookie

import dns.exception
import pytest
from aioresponses import aioresponses

from cekirdek import db
from cekirdek.loglama import logger_al
from moduller import (
    bildirim,
    cors,
    crawler,
    cve,
    dizin,
    dlp,
    dns,
    graphql,
    hibp,
    hostheader,
    jwt,
    kesif,
    kimlik,
    konteyner,
    llm,
    oauth,
    port,
    rapor,
    ratelimit,
    s3,
    tls,
    waf,
    wayback,
    web_zafiyet,
    yara,
)


def satirlar(tarama_id="t1", modul=None):
    kayitlar = db.db_rapor(tarama_id)
    if modul:
        kayitlar = [k for k in kayitlar if k["modul"] == modul]
    return kayitlar


def bulgu_metinleri(tarama_id="t1", modul=None):
    return [k["bulgu"] for k in satirlar(tarama_id, modul)]


def test_cerez_oznitelik_morsel():
    cerez = SimpleCookie()
    cerez.load("a=1; HttpOnly; Secure")
    morsel = cerez["a"]
    assert kimlik.cerez_oznitelik(morsel, "httponly") is True
    assert kimlik.cerez_oznitelik(morsel, "secure") is True
    duz = SimpleCookie()
    duz.load("b=2")
    assert kimlik.cerez_oznitelik(duz["b"], "httponly") is False
    assert kimlik.cerez_oznitelik(duz["b"], "secure") is False
    assert kimlik.cerez_oznitelik(duz["b"], "samesite") is False


async def test_kimlik_httponly_eksik(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"]
    ctx = baglam(hedef, kimlik)
    await kimlik.calistir(hedef, ctx)
    metinler = bulgu_metinleri(modul="kimlik")
    assert "Çerez HttpOnly eksik: oturum" in metinler
    satir = satirlar(modul="kimlik")[0]
    assert satir["onem"] == "orta" and satir["kategori"] == "web"
    # http hedefte Secure bulgusu üretilmez
    assert not any("Secure eksik" in m for m in metinler)


async def test_jwt_alg_none_baslıktan_okunur(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"]
    ctx = baglam(hedef, jwt)
    await jwt.calistir(hedef, ctx)
    kritik = [k for k in satirlar(modul="jwt") if k["onem"] == "kritik"]
    assert len(kritik) == 1
    assert "alg:none" in kritik[0]["bulgu"] and "jeton" in kritik[0]["bulgu"]
    assert '"alg": "none"' in kritik[0]["kanit"]


async def test_jwt_hs256_yanlis_pozitif_vermez(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"] + "/hs256"
    ctx = baglam(hedef, jwt)
    await jwt.calistir(hedef, ctx)
    kritik = [k for k in satirlar(modul="jwt") if k["onem"] == "kritik"]
    assert kritik == []
    assert any("HS256" in m for m in bulgu_metinleri(modul="jwt"))


async def test_dizin_403_dusuk_onem(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"]
    ctx = baglam(hedef, dizin)
    await dizin.calistir(hedef, ctx)
    kayitlar = {k["bulgu"]: k for k in satirlar(modul="dizin")}
    assert kayitlar["Açık yol: /.env"]["onem"] == "kritik"
    assert "erişilemez: /admin" in " ".join(kayitlar)
    admin = [k for b, k in kayitlar.items() if "erişilemez: /admin" in b][0]
    assert admin["onem"] == "dusuk" and "HTTP 403" in admin["kanit"]
    yonlendirme = [k for b, k in kayitlar.items() if "yönlendiriyor: /wp-admin" in b][0]
    assert yonlendirme["onem"] == "dusuk"
    assert "backup.sql" not in " ".join(kayitlar)


async def test_web_zafiyet_lfi_xss(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"]
    ctx = baglam(hedef, web_zafiyet)
    await web_zafiyet.calistir(hedef, ctx)
    kayitlar = {k["bulgu"]: k["onem"] for k in satirlar(modul="web_zafiyet")}
    assert kayitlar["LFI (yerel dosya okuma) tespit edildi"] == "kritik"
    assert kayitlar["Yansımalı XSS tespit edildi"] == "yuksek"


async def test_cors(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"] + "/cors"
    ctx = baglam(hedef, cors)
    await cors.calistir(hedef, ctx)
    kayitlar = satirlar(modul="cors")
    assert len(kayitlar) == 1 and kayitlar[0]["onem"] == "yuksek"
    assert "evil.example" in kayitlar[0]["kanit"]


async def test_hostheader(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"]
    ctx = baglam(hedef, hostheader)
    await hostheader.calistir(hedef, ctx)
    kayitlar = satirlar(modul="hostheader")
    assert len(kayitlar) == 1 and kayitlar[0]["onem"] == "yuksek"


async def test_graphql(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"]
    ctx = baglam(hedef, graphql)
    await graphql.calistir(hedef, ctx)
    kayitlar = satirlar(modul="graphql")
    assert len(kayitlar) == 1 and kayitlar[0]["onem"] == "orta"


async def test_oauth(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"]
    ctx = baglam(hedef, oauth)
    await oauth.calistir(hedef, ctx)
    kayitlar = satirlar(modul="oauth")
    assert len(kayitlar) == 1 and kayitlar[0]["onem"] == "kritik"
    assert "evil.example" in kayitlar[0]["kanit"]


async def test_crawler(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"]
    ctx = baglam(hedef, crawler)
    await crawler.calistir(hedef, ctx)
    kayitlar = satirlar(modul="crawler")
    assert len(kayitlar) == 1 and "1 bağlantı" in kayitlar[0]["bulgu"]
    assert "/hakkinda" in kayitlar[0]["kanit"]


async def test_dlp_ve_yara(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"] + "/sizinti"
    ctx = baglam(hedef, dlp)
    await dlp.calistir(hedef, ctx)
    dlp_metin = " ".join(bulgu_metinleri(modul="dlp"))
    assert "Özel anahtar sızıntısı" in dlp_metin and "Google API anahtarı" in dlp_metin
    assert ("AIza" + "A" * 35) not in " ".join(k["kanit"] for k in satirlar(modul="dlp"))

    ctx = baglam(hedef, yara)
    await yara.calistir(hedef, ctx)
    yara_metin = " ".join(bulgu_metinleri(modul="yara"))
    assert "Kredi kartı" in yara_metin and "kimlik numarası" in yara_metin
    assert "4111 1111 1111 1111" not in " ".join(k["kanit"] for k in satirlar(modul="yara"))
    assert "******" in " ".join(k["kanit"] for k in satirlar(modul="yara"))


async def test_waf_ve_cve_aioresponses(baglam):
    with aioresponses() as m:
        m.get("http://waf.test/", status=200, body="x", headers={"Server": "cloudflare"})
        ctx = baglam("http://waf.test/", waf)
        await waf.calistir("http://waf.test/", ctx)
        m.get("http://cve.test/", status=200, body="x", headers={"Server": "Apache/2.4.49 (Unix)"})
        ctx = baglam("http://cve.test/", cve)
        await cve.calistir("http://cve.test/", ctx)
    assert satirlar(modul="waf")[0]["onem"] == "bilgi"
    assert satirlar(modul="cve")[0]["onem"] == "kritik" and "CVE-2021-41773" in satirlar(modul="cve")[0]["bulgu"]


async def test_ratelimit_429_ve_basliksiz(yerel_sunucu, baglam, ayar):
    ayar.rate_limit_istek = 3
    hedef = yerel_sunucu["url"] + "/sinirli"
    ctx = baglam(hedef, ratelimit)
    await ratelimit.calistir(hedef, ctx)
    kayitlar = satirlar(modul="ratelimit")
    assert len(kayitlar) == 1 and kayitlar[0]["onem"] == "bilgi"
    assert "429" in kayitlar[0]["bulgu"] and "retry-after" in kayitlar[0]["kanit"]

    hedef2 = yerel_sunucu["url"]
    ctx = baglam(hedef2, ratelimit, tarama_id="t2")
    await ratelimit.calistir(hedef2, ctx)
    kayitlar2 = satirlar("t2", "ratelimit")
    assert kayitlar2[0]["onem"] == "dusuk"
    assert "temel kontrol" in kayitlar2[0]["kanit"]


async def test_port_ve_konteyner(yerel_sunucu, baglam, ayar):
    hedef = yerel_sunucu["url"]
    ayar.portlar = [yerel_sunucu["port"], 1]
    ctx = baglam(hedef, port)
    await port.calistir(hedef, ctx)
    kayitlar = satirlar(modul="port")
    assert len(kayitlar) == 1 and f"Açık port: {yerel_sunucu['port']}" in kayitlar[0]["bulgu"]

    ayar.konteyner_portlari = [yerel_sunucu["port"]]
    ctx = baglam(hedef, konteyner)
    await konteyner.calistir(hedef, ctx)
    kayitlar = satirlar(modul="konteyner")
    assert len(kayitlar) == 1 and kayitlar[0]["onem"] == "kritik"


async def test_tls_http_atlanir_ve_konu_bicimi(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"]
    ctx = baglam(hedef, tls)
    await tls.calistir(hedef, ctx)
    assert satirlar(modul="tls") == []
    assert tls.konu_metni((("commonName", "ornek.com"), ("organizationName", "Ornek"))) == "commonName=ornek.com, organizationName=Ornek"
    assert tls.konu_metni(None) == "bilinmiyor"


async def test_rapor_modulu_dosya_uretir(yerel_sunucu, baglam, ayar, tmp_path):
    hedef = yerel_sunucu["url"]
    db.db_yaz(hedef, "dizin", "web", "Açık yol: /.env", "kanıt <b>", "kritik", "bulgu", "t1", hedef + "/.env")
    ctx = baglam(hedef, rapor)
    await rapor.calistir(hedef, ctx)
    klasor = tmp_path / "raporlar" / "t1"
    dosyalar = list(klasor.iterdir())
    assert any(d.suffix == ".json" for d in dosyalar) and any(d.suffix == ".html" for d in dosyalar)
    json_dosya = [d for d in dosyalar if d.suffix == ".json"][0]
    veri = json.loads(json_dosya.read_text(encoding="utf-8"))
    assert veri["tarama"]["hedef"] == hedef and len(veri["bulgular"]) == 1
    kayit = satirlar(modul="rapor")
    assert len(kayit) == 1 and kayit[0]["tip"] == "bilgi"


async def test_dns_axfr_acik_ve_kapali(monkeypatch, baglam):
    class SahteCevap(list):
        pass

    class SahteResolver:
        timeout = 0
        lifetime = 0

        async def resolve(self, domain, rtype):
            return SahteCevap(["localhost."])

    cagrilar = []

    def sahte_xfr(ip, domain, timeout=None, lifetime=None, **kw):
        cagrilar.append((ip, domain))
        yield "ornek.test. 300 IN A 1.2.3.4"

    monkeypatch.setattr(dns.dns.asyncresolver, "Resolver", lambda: SahteResolver())
    monkeypatch.setattr(dns.dns.query, "xfr", sahte_xfr)
    hedef = "https://example.com/"
    ctx = baglam(hedef, dns)
    await dns.calistir(hedef, ctx)
    kayitlar = satirlar(modul="dns")
    assert len(kayitlar) == 1 and kayitlar[0]["onem"] == "yuksek"
    assert "AXFR" in kayitlar[0]["bulgu"] and cagrilar[0][1] == "example.com"

    def kapali_xfr(ip, domain, timeout=None, lifetime=None, **kw):
        raise dns.exception.DNSException("refused")
        yield ""

    monkeypatch.setattr(dns.dns.query, "xfr", kapali_xfr)
    ctx = baglam(hedef, dns, tarama_id="t2")
    await dns.calistir(hedef, ctx)
    assert satirlar("t2", "dns") == []


async def test_s3_hibp_wayback_aioresponses(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"]
    with aioresponses() as m:
        m.get("https://127-0-0-1.s3.amazonaws.com/", status=200, body="<ListBucketResult></ListBucketResult>")
        m.get("https://haveibeenpwned.com/api/v3/breaches?domain=127.0.0.1", status=200,
              payload=[{"Name": "OrnekIhlal"}])
        m.get("https://archive.org/wayback/available?url=127.0.0.1", status=200,
              payload={"archived_snapshots": {"closest": {"available": True, "url": "http://web.archive.org/x", "timestamp": "20200101"}}})
        for modul in (s3, hibp, wayback):
            ctx = baglam(hedef, modul)
            await modul.calistir(hedef, ctx)
    assert satirlar(modul="s3")[0]["onem"] == "kritik"
    assert "Veri ihlali kaydı: 1 ihlal" in satirlar(modul="hibp")[0]["bulgu"]
    assert "Wayback" in satirlar(modul="wayback")[0]["bulgu"]


async def test_hibp_401_bulgu_uretmez(yerel_sunucu, baglam):
    hedef = yerel_sunucu["url"]
    with aioresponses() as m:
        m.get("https://haveibeenpwned.com/api/v3/breaches?domain=127.0.0.1", status=401, body="yetkisiz")
        ctx = baglam(hedef, hibp)
        await hibp.calistir(hedef, ctx)
    assert satirlar(modul="hibp") == []


async def test_bildirim_eksik_yapilandirma(yerel_sunucu, baglam, ayar):
    hedef = yerel_sunucu["url"]
    ayar.tg_token = ""
    ayar.tg_chat = ""
    ctx = baglam(hedef, bildirim)
    await bildirim.calistir(hedef, ctx)
    assert ctx.durum == "atlandi" and "TG_TOKEN" in ctx.durum_mesaji

    ayar.tg_token = "123:abc"
    ayar.tg_chat = "42"
    with aioresponses() as m:
        m.post("https://api.telegram.org/bot123:abc/sendMessage", status=200, payload={"ok": True})
        ctx = baglam(hedef, bildirim, tarama_id="t2")
        await bildirim.calistir(hedef, ctx)
    assert ctx.durum == "tamam"


async def test_llm_eksik_anahtar_ve_basarili(yerel_sunucu, baglam, ayar):
    hedef = yerel_sunucu["url"]
    ayar.openai_key = ""
    ctx = baglam(hedef, llm)
    await llm.calistir(hedef, ctx)
    assert ctx.durum == "atlandi" and "OPENAI_KEY" in ctx.durum_mesaji
    assert satirlar(modul="llm") == []

    ayar.openai_key = "sk-test"
    with aioresponses() as m:
        m.post("https://api.openai.com/v1/chat/completions", status=200,
               payload={"choices": [{"message": {"content": "oneriler"}}]})
        ctx = baglam(hedef, llm, tarama_id="t2")
        await llm.calistir(hedef, ctx)
    assert satirlar("t2", "llm")[0]["bulgu"] == "AI test önerisi"


async def test_kesif_modulu_ve_osint(yerel_sunucu, baglam, ayar):
    hedef = yerel_sunucu["url"]
    ctx = baglam(hedef, kesif)
    await kesif.calistir(hedef, ctx)
    assert "listesine alındı" in bulgu_metinleri(modul="kesif")[0]

    html = (
        '<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Falpha.example%2Fadmin&rut=1">A</a>'
        '<a href="https://beta.example/yol">B</a>'
        '<a href="https://duckduckgo.com/settings">C</a>'
    )
    with aioresponses() as m:
        m.get(re.compile(r"https://html\.duckduckgo\.com/html/.*"), status=200, body=html, repeat=True)
        ayar.kesif_sorgulari = [".env dosya"]
        ayar.kesif_hedef_sayisi = 2
        hedefler = await kesif.hedefleri_kesfet(ayar, logger_al("test"))
    assert hedefler == ["https://alpha.example", "https://beta.example"]

    with aioresponses() as m:
        m.get(re.compile(r"https://html\.duckduckgo\.com/html/.*"), status=200, body="<html></html>", repeat=True)
        bos = await kesif.hedefleri_kesfet(ayar, logger_al("test"))
    assert bos == []
