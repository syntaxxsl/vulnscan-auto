# -*- coding: utf-8 -*-
"""Bulut depolama ve sağlayıcı denetimi: herkese açık S3 öbekleri + CNAME tespiti."""
from __future__ import annotations

MODUL_ADI = "cloud"
BASLIK = "Bulut depolama ve sağlayıcı denetimi"
KATEGORI = "bulut"
ONCELIK = 40
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = "Alan adından türetilen S3 öbek adlarının herkese açık listeleme verip vermediğini ve bulut CNAME'lerini denetler"

SAGLAYICI_ISARETLERI = {
    "cloudfront.net": "AWS CloudFront",
    "amazonaws.com": "AWS",
    "azurewebsites.net": "Azure Web Apps",
    "azureedge.net": "Azure CDN",
    "cloudapp.azure.com": "Azure",
    "googleusercontent.com": "Google Cloud",
    "googlehosted.com": "Google Cloud",
    "cdn.cloudflare.net": "Cloudflare",
    "vercel-dns.com": "Vercel",
    "netlify.app": "Netlify",
    "herokudns.com": "Heroku",
}


async def calistir(hedef, ctx):
    domain = ctx.domain
    if not domain:
        return
    kok = domain.split(".")[0].lower()
    adaylar = sorted({kok, domain.replace(".", "-"), f"{kok}-backup", f"{kok}-assets", f"{kok}-static", f"{kok}-media"})
    denenen = adaylar[:6]
    bulunan = []
    for ad in denenen:
        url = f"https://{ad}.s3.amazonaws.com/?list-type=2&max-keys=5"
        try:
            yanit = await ctx.getir(url, timeout=6)
        except Exception as hata:
            if ctx.iptal is not None and ctx.iptal():
                return
            ctx.bulgu("S3 öbek adı denenemedi", kanit=f"{ad}: {type(hata).__name__}", onem="info")
            continue
        if yanit.durum == 200 and "ListBucketResult" in yanit.metin:
            bulunan.append(ad)
            ctx.bulgu(
                f"Herkese açık S3 öbeği: {ad}",
                aciklama="S3 öbeği kimlik doğrulaması olmadan içerik listesini döndürüyor.",
                kanit=f"GET {url} -> 200; yanıt örneği: {yanit.metin[:400]}",
                onem="high",
                cwe="CWE-284",
                cozum="Öbek politikasında s3:ListBucket iznini kaldırın ve hesap düzeyinde Block Public Access'i açın.",
            )
        elif yanit.durum == 403 and "AccessDenied" in yanit.metin:
            ctx.bulgu(f"S3 öbeği var, liste erişimi kapalı: {ad}", kanit=f"GET {url} -> 403 AccessDenied", onem="info")
    if not bulunan:
        ctx.bulgu("Herkese açık S3 öbeği bulunamadı", kanit=f"denenen adlar: {', '.join(denenen)}", onem="info")

    hedefler: list[str] = []
    try:
        import dns.asyncresolver

        cozucu = dns.asyncresolver.Resolver()
        cozucu.timeout = 3
        cozucu.lifetime = 6
        cevap = await cozucu.resolve(domain, "CNAME")
        hedefler = [str(kayit).rstrip(".").lower() for kayit in cevap]
    except Exception:
        hedefler = []
    saglayici = None
    for cname in hedefler:
        for desen, ad in SAGLAYICI_ISARETLERI.items():
            if desen in cname:
                saglayici = ad
                break
        if saglayici:
            break
    if saglayici:
        ctx.bulgu("Bulut sağlayıcısı tespit edildi", kanit=f"CNAME: {', '.join(hedefler)}; sağlayıcı: {saglayici}", onem="info")
    elif hedefler:
        ctx.bulgu("CNAME kayıtları", kanit=", ".join(hedefler), onem="info")
