# -*- coding: utf-8 -*-
"""SSRF şüphesi tespiti (zararsız): URL benzeri parametrelere çözülemeyen adres gönderir.

Hedef sunucunun bu adresi kendisinin getirmeye çalışıp çalışmadığını yanıt
farkından ve ağ hatası mesajlarından anlar. Hiçbir iç adrese veri gönderilmez;
yalnızca hedefe uygulama parametresi olarak zararsız kapalı/geçersiz adresler iletilir.
"""
from __future__ import annotations

import re

from ._web import baglanti_noktalari, baglam_ozeti, fark_orani, form_noktalari, normalize, nokta_url, url_noktalari

MODUL_ADI = "ssrf"
BASLIK = "SSRF şüphesi tespiti (zararsız)"
KATEGORI = "web"
ONCELIK = 40
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = ("URL benzeri ad taşıyan parametrelere çözülemeyen bir alan adı ve kapalı bir yerel adres "
            "gönderir; yanıtta ad getirme hatası veya belirgin fark arar. Veri sızdırmaz, iç servis taramaz.")

NOKTA_SINIRI = 4
ISTEK_SINIRI = 12
ZAMAN_ASIMI = 10

AD_DESENI = re.compile(
    r"(url|uri|link|src|dest|destination|redirect|next|return|callback|webhook|host|domain|target"
    r"|path|file|image|img|feed|proxy|site|fetch|load|remote|resource|endpoint|server|adres|hedef|dosya|resim)",
    re.I,
)
URL_GORUNUM = re.compile(r"^https?://", re.I)
HATA_IMZALARI = re.compile(
    r"(could not resolve host|getaddrinfo|name or service not known|temporary failure in name resolution"
    r"|connection refused|econnrefused|failed to connect|connect(ion)? timed out|no route to host"
    r"|invalid url|malformed url|unable to connect|errno -?\d+|enetunreach|host not found"
    r"|dns lookup failed|dial tcp|unable to resolve|error resolving|unknown host|cannot resolve"
    r"|failed to open stream|unable to load|not a valid url|geçersiz url|bağlantı kurulamadı)",
    re.I,
)

PROB_LAR = ("http://vktr-ssrf.invalid/", "http://127.0.0.1:1/")


def _ilgili_parametre(n: dict) -> bool:
    return bool(AD_DESENI.search(n["parametre"])) or bool(URL_GORUNUM.match((n["deger"] or "").strip()))


async def calistir(hedef, ctx):
    noktalar = url_noktalari(hedef, sinir=20)
    try:
        sayfa = await ctx.getir(hedef, timeout=ZAMAN_ASIMI)
    except Exception:
        sayfa = None
    noktalar += form_noktalari(sayfa, hedef, nokta_siniri=30)
    noktalar += baglanti_noktalari(sayfa, hedef, param_siniri=30)
    gorulen = set()
    adaylar = []
    for n in noktalar:
        if not _ilgili_parametre(n):
            continue
        anahtar = (n["taban"], n["parametre"])
        if anahtar in gorulen:
            continue
        gorulen.add(anahtar)
        adaylar.append(n)
    istek = 0

    for n in adaylar[:NOKTA_SINIRI]:
        if istek >= ISTEK_SINIRI:
            break
        parametre = n["parametre"]
        try:
            temel = await ctx.getir(n["taban"], timeout=ZAMAN_ASIMI)
        except Exception:
            continue
        istek += 1
        temel_metin = normalize(temel.metin[:60_000])
        temel_imza = HATA_IMZALARI.search(temel.metin)
        if temel_imza:
            # Sayfa zaten böyle hatalar gösteriyor; karşılaştırma güvenilir olmaz.
            continue
        for prob in PROB_LAR:
            if istek >= ISTEK_SINIRI:
                break
            deneme_url = nokta_url(n["taban"], parametre, prob)
            try:
                yanit = await ctx.getir(deneme_url, timeout=ZAMAN_ASIMI)
            except Exception:
                istek += 1
                continue
            istek += 1
            eslesme = HATA_IMZALARI.search(yanit.metin)
            if not eslesme:
                continue
            yanit_metin = normalize(yanit.metin[:60_000])
            farkli = yanit.durum != temel.durum or fark_orani(temel_metin, yanit_metin) >= 0.01
            if not farkli and eslesme.group(0).lower() in temel.metin.lower():
                continue
            ctx.bulgu(
                f"SSRF şüphesi: {parametre} parametresi sunucu tarafında adres getiriyor olabilir",
                aciklama=("URL benzeri parametreye çözülemeyen veya kapalı bir adres verildiğinde yanıt "
                          "ad getirme hatası içeriyor. Sunucu bu değeri kendisi çağırıyor olabilir. "
                          "Hata metni başka bir nedenden de gelebilir; elle doğrulayın."),
                kanit=(f"parametre={parametre} ({n['kaynak']}); gönderilen={prob}; durum={yanit.durum}; "
                       f"hata: {baglam_ozeti(yanit.metin, eslesme)}"),
                onem="medium",
                cozum=("Kullanıcıdan gelen adresleri izinli alan adı listesiyle sınırlayın; özel/ayrılmış IP'lere "
                       "ve yerel adlara yönlendirmeyi engelleyin (her yönlendirmede IP denetimi yapın) ve ayrıntılı hatayı gizleyin."),
                cwe="CWE-918",
                owasp="A10:2021 - Server-Side Request Forgery",
                url=deneme_url,
            )
            break
