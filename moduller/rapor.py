# -*- coding: utf-8 -*-
MODUL_ADI = "rapor"
KATEGORI = "rapor"
ONCELIK = 90
ACIKLAMA = "Hedefin bulgularını JSON ve HTML rapor dosyası olarak yazar"

import asyncio
import os
import re

from cekirdek import db, raporlama


async def calistir(hedef, ctx):
    satirlar = await asyncio.to_thread(db.db_hedef_sonuclari, ctx.tarama_id, hedef)
    klasor = os.path.join(ctx.ayar.rapor_dizini, ctx.tarama_id)
    os.makedirs(klasor, exist_ok=True)
    ad = re.sub(r"[^A-Za-z0-9._-]+", "_", hedef).strip("_")[:80] or "hedef"
    json_yolu = os.path.join(klasor, ad + ".json")
    html_yolu = os.path.join(klasor, ad + ".html")
    json_metni = raporlama.rapor_json(satirlar, {"hedef": hedef, "tarama_id": ctx.tarama_id})
    html_metni = raporlama.rapor_html(satirlar, f"Rapor: {hedef}")
    await asyncio.to_thread(_yaz, json_yolu, json_metni)
    await asyncio.to_thread(_yaz, html_yolu, html_metni)
    await ctx.bulgu(
        "Hedef raporu oluşturuldu",
        kanit=f"JSON: {json_yolu}; HTML: {html_yolu}; kayıt: {len(satirlar)}",
        onem="bilgi",
        tip="bilgi",
    )


def _yaz(yol, icerik):
    with open(yol, "w", encoding="utf-8") as dosya:
        dosya.write(icerik)
