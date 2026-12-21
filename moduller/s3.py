# -*- coding: utf-8 -*-
MODUL_ADI = "s3"
KATEGORI = "bulut"
ONCELIK = 20
ACIKLAMA = "Alan adına karşılık gelen S3 kovasında liste erişimi arar"

from cekirdek.istemci import IstekHatasi


async def calistir(hedef, ctx):
    host = ctx.domain.replace(".", "-")
    if not host:
        return
    adres = f"https://{host}.s3.amazonaws.com/"
    try:
        yanit = await ctx.getir(adres, timeout=8)
    except IstekHatasi as hata:
        ctx.log.info("S3 isteği başarısız: %s", hata)
        return
    if "ListBucketResult" in yanit.metin:
        await ctx.bulgu(
            f"Açık S3 kovası: {host}",
            kanit=f"GET {adres} -> HTTP {yanit.durum}; yanıt ListBucketResult içeriyor",
            onem="kritik",
            url=adres,
        )
    elif yanit.durum == 403:
        ctx.log.info("S3 kovası var görünüyor ama liste erişimi kapalı (HTTP 403): %s", adres)
