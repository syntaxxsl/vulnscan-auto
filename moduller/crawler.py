# -*- coding: utf-8 -*-
MODUL_ADI = "crawler"
KATEGORI = "web"
ONCELIK = 30
ACIKLAMA = "Ana sayfadaki bağlantı ve formları özetler (önbellekteki sayfayı kullanır)"

import re

from cekirdek.istemci import IstekHatasi

BAGLANTI_KALIBI = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)
FORM_KALIBI = re.compile(r'<form[^>]*action=["\']([^"\']*)["\']', re.IGNORECASE)


def _temizle(liste):
    sonuc = []
    for oge in liste:
        oge = (oge or "").strip()
        if not oge or oge.startswith(("#", "javascript:", "mailto:", "data:", "tel:")):
            continue
        if oge not in sonuc:
            sonuc.append(oge)
    return sonuc


async def calistir(hedef, ctx):
    try:
        yanit = await ctx.sayfa()
    except IstekHatasi as hata:
        ctx.log.warning("Ana sayfa alınamadı: %s", hata)
        return
    baglantilar = _temizle(BAGLANTI_KALIBI.findall(yanit.metin))[:20]
    formlar = _temizle(FORM_KALIBI.findall(yanit.metin))
    if not baglantilar and not formlar:
        return
    await ctx.bulgu(
        f"Sayfa yapısı: {len(baglantilar)} bağlantı, {len(formlar)} form",
        kanit="Bağlantılar: " + ", ".join(baglantilar[:10]) + (" | Formlar: " + ", ".join(formlar[:10]) if formlar else ""),
        onem="bilgi",
        tip="bilgi",
    )
