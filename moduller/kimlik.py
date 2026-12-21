# -*- coding: utf-8 -*-
MODUL_ADI = "kimlik"
KATEGORI = "web"
ONCELIK = 20
ACIKLAMA = "Çerez HttpOnly/Secure özniteliklerini denetler"

from cekirdek.istemci import IstekHatasi


def cerez_oznitelik(cerez, ad: str) -> bool:
    """Morsel nesnesinden öznitelik okur (aiohttp çerezleri Morsel'dir)."""
    try:
        return bool(cerez[ad])
    except KeyError:
        return bool(getattr(cerez, ad, False))


async def calistir(hedef, ctx):
    try:
        yanit = await ctx.sayfa()
    except IstekHatasi as hata:
        ctx.log.warning("Ana sayfa alınamadı: %s", hata)
        return
    if not yanit.cerezler:
        ctx.log.info("Çerez yok; denetlenecek öznitelik bulunamadı")
        return
    for cerez in yanit.cerezler:
        ad = getattr(cerez, "key", None) or "cerez"
        if not cerez_oznitelik(cerez, "httponly"):
            await ctx.bulgu(
                f"Çerez HttpOnly eksik: {ad}",
                kanit=f"Set-Cookie: {ad}=<gizli>; HttpOnly yok; Secure={cerez_oznitelik(cerez, 'secure')}",
                onem="orta",
            )
        if ctx.sema == "https" and not cerez_oznitelik(cerez, "secure"):
            await ctx.bulgu(
                f"Çerez Secure eksik: {ad}",
                kanit=f"Set-Cookie: {ad}=<gizli>; HTTPS üzerinde Secure bayrağı yok",
                onem="dusuk",
            )
