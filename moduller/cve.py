# -*- coding: utf-8 -*-
MODUL_ADI = "cve"
KATEGORI = "ag"
ONCELIK = 20
ACIKLAMA = "Server başlığındaki Apache sürümünü bilinen CVE ile karşılaştırır"

from cekirdek.istemci import IstekHatasi

ZAFIYETLI = {
    "Apache/2.4.49": "CVE-2021-41773 (Apache 2.4.49 path traversal)",
    "Apache/2.4.50": "CVE-2021-42013 (Apache 2.4.50 path traversal)",
}


async def calistir(hedef, ctx):
    try:
        yanit = await ctx.sayfa()
    except IstekHatasi as hata:
        ctx.log.warning("Ana sayfa alınamadı: %s", hata)
        return
    sunucu = yanit.baslik("server")
    for surum, cve in ZAFIYETLI.items():
        if surum in sunucu:
            await ctx.bulgu(
                f"Bilinen zafiyetli sunucu sürümü: {cve}",
                kanit=f"Server: {sunucu}",
                onem="kritik",
            )
