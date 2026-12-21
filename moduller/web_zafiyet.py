# -*- coding: utf-8 -*-
MODUL_ADI = "web_zafiyet"
KATEGORI = "web"
ONCELIK = 20
ACIKLAMA = "LFI ve yansımalı XSS için temel imza kontrolleri yapar"

from cekirdek.istemci import IstekHatasi
from moduller import payloadlar as P


async def calistir(hedef, ctx):
    taban = hedef.rstrip("/")
    for yol in P.LFI_YOLLARI:
        if ctx.iptal_mi:
            return
        adres = taban + yol
        try:
            yanit = await ctx.getir(adres, allow_redirects=False)
        except IstekHatasi as hata:
            ctx.log.info("LFI isteği başarısız: %s", hata)
            continue
        if P.LFI_IMZASI in yanit.metin:
            await ctx.bulgu(
                "LFI (yerel dosya okuma) tespit edildi",
                kanit=f"GET {adres} -> HTTP {yanit.durum}; yanıt passwd dosyası imzası içeriyor",
                onem="kritik",
                url=adres,
            )
    for yol in P.XSS_YOLLARI:
        if ctx.iptal_mi:
            return
        adres = taban + yol
        try:
            yanit = await ctx.getir(adres, allow_redirects=False)
        except IstekHatasi as hata:
            ctx.log.info("XSS isteği başarısız: %s", hata)
            continue
        if P.XSS_IMZASI in yanit.metin:
            await ctx.bulgu(
                "Yansımalı XSS tespit edildi",
                kanit=f"GET {adres} -> HTTP {yanit.durum}; gönderilen betik yanıtta değişmeden dönüyor",
                onem="yuksek",
                url=adres,
            )
