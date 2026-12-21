# -*- coding: utf-8 -*-
MODUL_ADI = "waf"
KATEGORI = "web"
ONCELIK = 20
ACIKLAMA = "Yanıt başlıklarından WAF/CDN varlığını tahmin eder"

from cekirdek.istemci import IstekHatasi

IZLER = ("cloudflare", "akamai", "modsecurity", "sucuri", "imperva", "incapsula", "f5", "big-ip", "aws waf")
BILINEN_BASLIKLAR = ("cf-ray", "x-sucuri-id", "x-cdn", "x-akamai-transformed", "x-iinfo")


async def calistir(hedef, ctx):
    try:
        yanit = await ctx.sayfa()
    except IstekHatasi as hata:
        ctx.log.warning("Ana sayfa alınamadı: %s", hata)
        return
    sunucu = yanit.baslik("server")
    izler = []
    if any(iz in sunucu.lower() for iz in IZLER):
        izler.append(f"Server: {sunucu}")
    for baslik in BILINEN_BASLIKLAR:
        if yanit.baslik(baslik):
            izler.append(f"{baslik}: {yanit.baslik(baslik)}")
    if izler:
        await ctx.bulgu("WAF/CDN tespit edildi", kanit="; ".join(izler), onem="bilgi", tip="bilgi")
