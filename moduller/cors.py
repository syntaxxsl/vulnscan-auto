# -*- coding: utf-8 -*-
MODUL_ADI = "cors"
KATEGORI = "web"
ONCELIK = 20
ACIKLAMA = "CORS yapılandırmasını yabancı Origin ile sınar"

from cekirdek.istemci import IstekHatasi

YABANCI_ORIGIN = "https://evil.example"


async def calistir(hedef, ctx):
    try:
        yanit = await ctx.getir(hedef, headers={"Origin": YABANCI_ORIGIN})
    except IstekHatasi as hata:
        ctx.log.warning("CORS isteği başarısız: %s", hata)
        return
    acao = yanit.baslik("access-control-allow-origin").strip()
    acac = yanit.baslik("access-control-allow-credentials").strip().lower() == "true"
    if not acao:
        return
    if acao == "*":
        onem = "yuksek" if acac else "orta"
        await ctx.bulgu(
            "CORS joker origin izni" + (" (kimlik bilgileriyle)" if acac else ""),
            kanit=f"Origin: {YABANCI_ORIGIN} -> Access-Control-Allow-Origin: {acao}; Credentials: {acac}",
            onem=onem,
        )
    elif "evil.example" in acao:
        await ctx.bulgu(
            "CORS yabancı origin yansıtıyor",
            kanit=f"Origin: {YABANCI_ORIGIN} -> Access-Control-Allow-Origin: {acao}; Credentials: {acac}",
            onem="yuksek",
        )
