# -*- coding: utf-8 -*-
"""Örnek Vektör eklentisi: /robots.txt ve /.well-known/security.txt denetimi.

Bu dosyayı başka bir adla kopyalayıp MODUL_ADI ve calistir() yazarak kendi modülünüzü ekleyebilirsiniz.
Kurallar: MODUL_ADI, BASLIK, calistir(hedef, ctx) zorunlu; KATEGORI, ONCELIK, PASIF, KAPSAM_GEREKLI isteğe bağlı.
"""
from __future__ import annotations

MODUL_ADI = "robots"
BASLIK = "robots.txt ve security.txt denetimi (örnek eklenti)"
KATEGORI = "web"
ONCELIK = 45
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = "/robots.txt ve /.well-known/security.txt dosyalarını denetler; hassas yol ipuçlarını raporlar"


async def calistir(hedef, ctx):
    taban = f"{ctx.sema}://{ctx.domain}"
    if ctx.port and ctx.port not in (80, 443):
        taban += f":{ctx.port}"
    try:
        robots = await ctx.getir(taban + "/robots.txt", timeout=8)
    except Exception as hata:
        ctx.bulgu("robots.txt alınamadı", kanit=str(hata), onem="info")
        robots = None
    if robots is not None:
        if robots.durum == 200:
            yasaklar = [satir.strip() for satir in robots.metin.splitlines() if satir.strip().lower().startswith("disallow:")]
            hassas = [y for y in yasaklar if any(k in y.lower() for k in ("admin", "backup", "config", "gizli", "secret", "db", "sql"))]
            if hassas:
                ctx.bulgu(
                    "robots.txt hassas yolları listeliyor",
                    kanit="\n".join(hassas[:10]),
                    onem="low",
                    cwe="CWE-200",
                    cozum="Hassas yolları robots.txt ile gizlemeyin; erişimi kimlik doğrulamasıyla kısıtlayın.",
                )
            else:
                ctx.bulgu("robots.txt yayınlanıyor", kanit=f"{len(yasaklar)} Disallow kuralı", onem="info")
        elif robots.durum in (401, 403):
            ctx.bulgu("robots.txt erişimi kısıtlı", kanit=f"HTTP {robots.durum}", onem="info")
    try:
        guvenlik = await ctx.getir(taban + "/.well-known/security.txt", timeout=8)
    except Exception:
        guvenlik = None
    if guvenlik is not None and guvenlik.durum == 200 and "contact" in guvenlik.metin.lower():
        ctx.bulgu("security.txt yayınlanıyor", kanit=guvenlik.metin[:300], onem="info")
    else:
        ctx.bulgu(
            "security.txt bulunamadı",
            kanit=f"{taban}/.well-known/security.txt yanıt vermedi",
            onem="low",
            cwe="CWE-1059",
            cozum="Güvenlik açığı bildirimi için /.well-known/security.txt dosyası yayınlayın (RFC 9116).",
        )
