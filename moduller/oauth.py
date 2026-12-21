# -*- coding: utf-8 -*-
MODUL_ADI = "oauth"
KATEGORI = "kimlik"
ONCELIK = 20
ACIKLAMA = "OAuth redirect_uri yönlendirmesini yabancı alan adıyla sınar"

from urllib.parse import quote

from cekirdek.istemci import IstekHatasi

YABANCI_ALAN = "evil.example"


async def calistir(hedef, ctx):
    test_url = hedef.rstrip("/") + "/oauth/authorize?redirect_uri=" + quote("https://" + YABANCI_ALAN + "/cb")
    try:
        yanit = await ctx.getir(test_url, allow_redirects=False)
    except IstekHatasi as hata:
        ctx.log.info("OAuth isteği başarısız: %s", hata)
        return
    konum = yanit.baslik("location")
    if yanit.durum in (301, 302, 303, 307) and YABANCI_ALAN in konum:
        await ctx.bulgu(
            "OAuth redirect_uri manipülasyonu",
            kanit=f"GET {test_url} -> HTTP {yanit.durum}; Location: {konum}",
            onem="kritik",
            url=test_url,
        )
