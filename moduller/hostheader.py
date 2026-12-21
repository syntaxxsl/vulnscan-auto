# -*- coding: utf-8 -*-
MODUL_ADI = "hostheader"
KATEGORI = "web"
ONCELIK = 20
ACIKLAMA = "Host başlığı enjeksiyonunu temel yanıt karşılaştırmasıyla sınar"

from cekirdek.istemci import IstekHatasi

YABANCI_HOST = "evil.example"


async def calistir(hedef, ctx):
    try:
        normal = await ctx.sayfa()
    except IstekHatasi as hata:
        ctx.log.warning("Temel yanıt alınamadı: %s", hata)
        return
    try:
        yanit = await ctx.getir(hedef, headers={"Host": YABANCI_HOST})
    except IstekHatasi as hata:
        ctx.log.warning("Host başlığı isteği başarısız: %s", hata)
        return
    if YABANCI_HOST in yanit.metin and YABANCI_HOST not in normal.metin:
        await ctx.bulgu(
            "Host başlığı enjeksiyonu (yanıta yansıyor)",
            kanit=f"Host: {YABANCI_HOST} gönderildi; yanıt gövdesinde yabancı host görüldü (HTTP {yanit.durum})",
            onem="yuksek",
        )
