# -*- coding: utf-8 -*-
"""Mobil uygulama bağlantı dosyaları: assetlinks.json ve apple-app-site-association."""
from __future__ import annotations

MODUL_ADI = "mobil"
BASLIK = "Mobil uygulama bağlantı dosyaları"
KATEGORI = "mobil"
ONCELIK = 60
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = "Android assetlinks.json ve iOS apple-app-site-association dosyalarını denetler; eksikliği ve aşırı geniş yapılandırmayı raporlar"


def _genis_yol_mu(veri) -> bool:
    if not isinstance(veri, dict):
        return False
    for ayrinti in veri.get("applinks", {}).get("details", []) or []:
        for bilesen in ayrinti.get("components", []) or []:
            if bilesen.get("/") in ("*", "/*"):
                return True
        if ayrinti.get("/") in ("*", "/*"):
            return True
        for yol in ayrinti.get("paths", []) or []:
            if yol in ("*", "/*"):
                return True
    return False


async def calistir(hedef, ctx):
    taban = f"{ctx.sema}://{ctx.domain}"
    if ctx.port and ctx.port not in (80, 443):
        taban += f":{ctx.port}"
    android_var = False
    ios_var = False
    for yol, ad in (("/.well-known/assetlinks.json", "assetlinks.json"),
                    ("/.well-known/apple-app-site-association", "apple-app-site-association")):
        url = taban + yol
        try:
            yanit = await ctx.getir(url, timeout=8)
        except Exception as hata:
            ctx.bulgu(f"{ad} alınamadı", kanit=f"{url}: {type(hata).__name__}", onem="info")
            continue
        if yanit.durum != 200:
            continue
        try:
            veri = yanit.json()
        except Exception:
            ctx.bulgu(
                f"{ad} geçersiz JSON döndürüyor",
                kanit=f"{url} -> 200; içerik türü: {yanit.baslik('content-type', 'yok')}; ilk 120 karakter: {yanit.metin[:120]}",
                onem="low",
                cwe="CWE-16",
                cozum=f"{ad} dosyasını geçerli JSON ve content-type: application/json ile yayınlayın.",
            )
            continue
        if yol.endswith("assetlinks.json"):
            android_var = True
            if isinstance(veri, list) and veri:
                ctx.bulgu("Android assetlinks.json yayınlanıyor", kanit=f"{url} -> 200; {len(veri)} ifade", onem="info")
            else:
                ctx.bulgu("Android assetlinks.json boş veya beklenmedik biçimde", kanit=f"{url} -> 200; içerik: {yanit.metin[:200]}", onem="low",
                          cozum="Dosya, uygulama parmak izlerini içeren bir JSON dizisi olmalıdır.")
        else:
            ios_var = True
            if _genis_yol_mu(veri):
                ctx.bulgu(
                    "iOS apple-app-site-association tüm yolları kapsıyor",
                    kanit=f"{url} -> 200; joker (*) bileşen tanımlı: {yanit.metin[:300]}",
                    onem="low",
                    cwe="CWE-16",
                    cozum="Evrensel bağlantıları yalnızca gereken yollarla sınırlandırın; joker yerine açık yol listesi kullanın.",
                )
            else:
                ctx.bulgu("iOS apple-app-site-association yayınlanıyor", kanit=f"{url} -> 200", onem="info")
    if not android_var and not ios_var:
        ctx.bulgu(
            "Mobil uygulama bağlantı dosyaları bulunamadı",
            kanit=f"{taban}/.well-known/assetlinks.json ve apple-app-site-association yanıt vermedi",
            onem="info",
            cozum="Mobil uygulamanız varsa derin bağlantılar için bu dosyaları yayınlayın.",
        )
