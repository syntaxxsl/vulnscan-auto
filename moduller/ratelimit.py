# -*- coding: utf-8 -*-
MODUL_ADI = "ratelimit"
KATEGORI = "web"
ONCELIK = 30
ACIKLAMA = "Ardışık isteklerle 429 ve X-RateLimit-* başlıklarını kontrol eder"

from cekirdek.istemci import IstekHatasi


async def calistir(hedef, ctx):
    sayi = max(2, int(ctx.ayar.rate_limit_istek))
    kodlar = []
    basliklar = {}
    for _ in range(sayi):
        if ctx.iptal_mi:
            return
        try:
            yanit = await ctx.getir(hedef)
        except IstekHatasi as hata:
            ctx.log.info("Rate limit isteği başarısız: %s", hata)
            kodlar.append(0)
            continue
        kodlar.append(yanit.durum)
        for ad in ("x-ratelimit-limit", "x-ratelimit-remaining", "retry-after"):
            deger = yanit.baslik(ad)
            if deger:
                basliklar[ad] = deger
        if yanit.durum == 429:
            break
    if 429 in kodlar:
        await ctx.bulgu(
            "Rate limit uygulanıyor (HTTP 429)",
            kanit=f"{sayi} istek denendi; kodlar={kodlar}; başlıklar={basliklar}",
            onem="bilgi",
            tip="bilgi",
        )
    elif basliklar:
        await ctx.bulgu(
            "Rate limit başlıkları mevcut",
            kanit=f"Başlıklar: {basliklar}; kodlar={kodlar}",
            onem="bilgi",
            tip="bilgi",
        )
    else:
        await ctx.bulgu(
            "Belirgin rate limit tespit edilmedi",
            kanit=f"{sayi} ardışık istekte 429 yok, X-RateLimit-* başlığı yok (yalnızca temel kontrol; kodlar={kodlar})",
            onem="dusuk",
        )
