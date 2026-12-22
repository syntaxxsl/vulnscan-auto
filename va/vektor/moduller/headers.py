# -*- coding: utf-8 -*-
"""HTTP güvenlik başlıkları ve sunucu bilgisi denetimi."""
MODUL_ADI = "headers"
BASLIK = "Güvenlik başlıkları denetimi"
KATEGORI = "web"
ONCELIK = 20
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = "HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy ve Server başlıklarını denetler"


async def calistir(hedef, ctx):
    try:
        yanit = await ctx.getir(hedef)
    except Exception as hata:
        ctx.bulgu("Ana sayfaya ulaşılamadı", kanit=str(hata), onem="info")
        return
    basliklar = yanit.basliklar
    ctx.bulgu(
        "HTTP yanıt özeti",
        kanit=f"durum={yanit.durum}; sunucu={basliklar.get('server', 'yok')}; içerik türü={basliklar.get('content-type', 'yok')}",
        onem="info",
    )
    kontroller = [
        ("strict-transport-security", "HSTS başlığı yok", "medium",
         "Strict-Transport-Security başlığını ekleyin: max-age=31536000; includeSubDomains.", "CWE-319"),
        ("content-security-policy", "Content-Security-Policy başlığı yok", "low",
         "Kaynakları kısıtlayan bir Content-Security-Policy politikası tanımlayın.", "CWE-1021"),
        ("x-frame-options", "X-Frame-Options başlığı yok", "low",
         "X-Frame-Options: DENY veya CSP frame-ancestors ekleyin.", "CWE-1021"),
        ("x-content-type-options", "X-Content-Type-Options başlığı yok", "low",
         "X-Content-Type-Options: nosniff başlığını ekleyin.", "CWE-436"),
        ("referrer-policy", "Referrer-Policy başlığı yok", "low",
         "Referrer-Policy: strict-origin-when-cross-origin ekleyin.", "CWE-200"),
    ]
    for ad, baslik, onem, cozum, cwe in kontroller:
        if ad == "strict-transport-security" and ctx.sema != "https":
            continue
        if ad not in basliklar:
            ctx.bulgu(baslik, kanit=f"Yanıt başlıklarında {ad} bulunamadı", onem=onem, cozum=cozum, cwe=cwe)
    server = basliklar.get("server", "")
    if server and any(k.isdigit() for k in server):
        ctx.bulgu(
            "Sunucu sürümü başlıkta açıklanıyor",
            kanit=f"Server: {server}", onem="low",
            cozum="Server başlığından sürüm bilgisini kaldırın.", cwe="CWE-200",
        )
    x_powered = basliklar.get("x-powered-by", "")
    if x_powered:
        ctx.bulgu(
            "X-Powered-By başlığı teknoloji bilgisini açıklıyor",
            kanit=f"X-Powered-By: {x_powered}", onem="low",
            cozum="X-Powered-By başlığını kaldırın.", cwe="CWE-200",
        )
