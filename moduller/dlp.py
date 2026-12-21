# -*- coding: utf-8 -*-
MODUL_ADI = "dlp"
KATEGORI = "analiz"
ONCELIK = 30
ACIKLAMA = "Ana sayfada özel anahtar ve Google API anahtarı kalıpları arar"

import re

from cekirdek.istemci import IstekHatasi

OZEL_ANAHTAR_IMZALARI = ("BEGIN RSA PRIVATE KEY", "BEGIN PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY", "BEGIN EC PRIVATE KEY")
GOOGLE_ANAHTAR = re.compile(r"AIza[0-9A-Za-z\-_]{35}")


async def calistir(hedef, ctx):
    try:
        yanit = await ctx.sayfa()
    except IstekHatasi as hata:
        ctx.log.warning("Ana sayfa alınamadı: %s", hata)
        return
    metin = yanit.metin
    for imza in OZEL_ANAHTAR_IMZALARI:
        if imza in metin:
            await ctx.bulgu(
                "Özel anahtar sızıntısı olabilir",
                kanit=f"Sayfa gövdesinde '{imza}' bloğu bulundu",
                onem="kritik",
            )
            break
    if GOOGLE_ANAHTAR.search(metin):
        await ctx.bulgu(
            "Google API anahtarı olabilir",
            kanit="Sayfa gövdesinde AIza ile başlayan 39 karakterlik anahtar kalıbı bulundu (değer saklanmadı)",
            onem="orta",
        )
