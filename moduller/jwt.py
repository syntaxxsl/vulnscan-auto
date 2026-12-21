# -*- coding: utf-8 -*-
MODUL_ADI = "jwt"
KATEGORI = "kimlik"
ONCELIK = 20
ACIKLAMA = "Çerezlerdeki JWT token başlığını (alg) denetler"

import base64
import json

from cekirdek.istemci import IstekHatasi


def jwt_coz(parca: str):
    return json.loads(base64.urlsafe_b64decode(parca + "=" * (-len(parca) % 4)))


async def calistir(hedef, ctx):
    try:
        yanit = await ctx.sayfa()
    except IstekHatasi as hata:
        ctx.log.warning("Ana sayfa alınamadı: %s", hata)
        return
    for cerez in yanit.cerezler:
        deger = str(getattr(cerez, "value", ""))
        if deger.count(".") != 2:
            continue
        bas, govde, imza = deger.split(".")
        try:
            baslik = jwt_coz(bas)
        except (ValueError, UnicodeDecodeError) as hata:
            ctx.log.warning("JWT başlığı çözülemedi: %s", hata)
            continue
        if not isinstance(baslik, dict):
            continue
        alg = str(baslik.get("alg", ""))
        ad = getattr(cerez, "key", None) or "cerez"
        if alg.lower() == "none" or not imza:
            await ctx.bulgu(
                f"JWT alg:none veya imzasız token: {ad}",
                kanit=f"header={json.dumps(baslik, ensure_ascii=False)}; imza={'var' if imza else 'yok'}",
                onem="kritik",
            )
        else:
            await ctx.bulgu(
                f"JWT token bulundu ({alg}): {ad}",
                kanit=f"header={json.dumps(baslik, ensure_ascii=False)}",
                onem="bilgi",
                tip="bilgi",
            )
