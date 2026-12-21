# -*- coding: utf-8 -*-
MODUL_ADI = "dizin"
KATEGORI = "web"
ONCELIK = 10
ACIKLAMA = "Hassas dosya ve yönetim yollarını arar; 403/401 düşük önemli sayılır"

from cekirdek.istemci import IstekHatasi

# (yol, HTTP 200 durumunda önem)
YOLLAR = [
    ("/.env", "kritik"),
    ("/backup.sql", "kritik"),
    ("/.git/config", "kritik"),
    ("/admin", "yuksek"),
    ("/wp-admin", "yuksek"),
    ("/phpmyadmin", "yuksek"),
]
YONLENDIRME_KODLARI = (301, 302, 303, 307, 308)


async def calistir(hedef, ctx):
    taban = hedef.rstrip("/")
    for yol, onem in YOLLAR:
        if ctx.iptal_mi:
            return
        adres = taban + yol
        try:
            yanit = await ctx.getir(adres, allow_redirects=False)
        except IstekHatasi as hata:
            ctx.log.info("Dizin isteği başarısız (%s): %s", yol, hata)
            continue
        if yanit.durum == 200:
            await ctx.bulgu(
                f"Açık yol: {yol}",
                kanit=f"GET {adres} -> HTTP 200 ({len(yanit.ham)} bayt)",
                onem=onem,
                url=adres,
            )
        elif yanit.durum in YONLENDIRME_KODLARI:
            await ctx.bulgu(
                f"Yol yönlendiriyor: {yol}",
                kanit=f"GET {adres} -> HTTP {yanit.durum}; Location: {yanit.baslik('location')}",
                onem="dusuk",
                url=adres,
            )
        elif yanit.durum in (401, 403):
            await ctx.bulgu(
                f"Yol mevcut ama erişilemez: {yol}",
                kanit=f"GET {adres} -> HTTP {yanit.durum} (var olabilir, erişim engelli)",
                onem="dusuk",
                url=adres,
            )
