# -*- coding: utf-8 -*-
MODUL_ADI = "hibp"
KATEGORI = "kesif"
ONCELIK = 30
ACIKLAMA = "Have I Been Pwned ihlal listesinde alan adını sorgular (domain endpoint)"

from urllib.parse import quote

from cekirdek.istemci import IstekHatasi


async def calistir(hedef, ctx):
    alan = ctx.domain
    if not alan or "." not in alan:
        return
    # HIBP: hesap sorgusu için e-posta, alan adı sorgusu için breaches?domain= uç noktası kullanılır
    adres = "https://haveibeenpwned.com/api/v3/breaches?domain=" + quote(alan, safe="")
    try:
        yanit = await ctx.getir(adres, timeout=12, headers={"User-Agent": "vulnscan-auto/2.0"})
    except IstekHatasi as hata:
        ctx.log.warning("HIBP isteği başarısız: %s", hata)
        return
    if yanit.durum == 200:
        try:
            ihlaller = yanit.json()
        except ValueError:
            ctx.log.warning("HIBP yanıtı JSON değil")
            return
        if isinstance(ihlaller, list) and ihlaller:
            adlar = [str(i.get("Name", "?")) for i in ihlaller if isinstance(i, dict)]
            await ctx.bulgu(
                f"Veri ihlali kaydı: {len(adlar)} ihlal",
                kanit="İhlaller: " + ", ".join(adlar[:10]),
                onem="bilgi",
                tip="bilgi",
            )
        else:
            ctx.log.info("HIBP: bu alan adı için ihlal kaydı yok")
    elif yanit.durum == 401:
        ctx.log.warning("HIBP HTTP 401: API anahtarı gerekli olabilir")
    elif yanit.durum == 429:
        ctx.log.warning("HIBP HTTP 429: istek sınırı aşıldı, sonra deneyin")
    else:
        ctx.log.warning("HIBP HTTP %s döndü", yanit.durum)
