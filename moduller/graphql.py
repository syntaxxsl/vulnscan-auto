# -*- coding: utf-8 -*-
MODUL_ADI = "graphql"
KATEGORI = "web"
ONCELIK = 20
ACIKLAMA = "GraphQL introspection açık mı diye bakar"

from cekirdek.istemci import IstekHatasi

SORGU = {"query": "{__schema{types{name}}}"}


async def calistir(hedef, ctx):
    adres = hedef.rstrip("/") + "/graphql"
    try:
        yanit = await ctx.istek("POST", adres, json=SORGU)
    except IstekHatasi as hata:
        ctx.log.info("GraphQL isteği başarısız: %s", hata)
        return
    icerik = yanit.metin
    if yanit.durum == 200 and "__schema" in icerik and '"types"' in icerik:
        await ctx.bulgu(
            "GraphQL introspection açık",
            kanit=f"POST {adres} -> HTTP 200; yanıt şema türlerini içeriyor",
            onem="orta",
            url=adres,
        )
