# -*- coding: utf-8 -*-
MODUL_ADI = "wayback"
KATEGORI = "kesif"
ONCELIK = 30
ACIKLAMA = "Wayback Machine arşivinde hedefin kaydını arar"

from urllib.parse import quote

from cekirdek.istemci import IstekHatasi


async def calistir(hedef, ctx):
    alan = ctx.domain
    if not alan:
        return
    adres = "https://archive.org/wayback/available?url=" + quote(alan, safe="")
    try:
        yanit = await ctx.getir(adres, timeout=10)
    except IstekHatasi as hata:
        ctx.log.warning("Wayback isteği başarısız: %s", hata)
        return
    if yanit.durum != 200:
        ctx.log.warning("Wayback HTTP %s döndü", yanit.durum)
        return
    try:
        veri = yanit.json()
    except ValueError:
        ctx.log.warning("Wayback yanıtı JSON değil")
        return
    en_yakin = (veri.get("archived_snapshots") or {}).get("closest") or {}
    if en_yakin.get("available") and en_yakin.get("url"):
        await ctx.bulgu(
            "Wayback Machine arşiv kaydı bulundu",
            kanit=f"Arşiv URL: {en_yakin.get('url')}; zaman: {en_yakin.get('timestamp', '')}",
            onem="bilgi",
            tip="bilgi",
            url=en_yakin.get("url"),
        )
