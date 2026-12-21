# -*- coding: utf-8 -*-
"""Kablosuz ağ yönetim arayüzü denetimi: denetleyici portları ve giriş sayfası."""
from __future__ import annotations

import asyncio

MODUL_ADI = "wireless"
BASLIK = "Kablosuz ağ yönetim arayüzü denetimi"
KATEGORI = "kablosuz"
ONCELIK = 65
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = "UniFi (8443, 8843, 8080), Omada (8043) gibi kablosuz denetleyici portlarını ve yönetim giriş sayfasını denetler; radyo taraması yapmaz"

DENETLEYICI_PORTLARI = {8443: "UniFi HTTPS", 8843: "UniFi HTTPS (yedek)", 8043: "TP-Link Omada", 8080: "HTTP alternatif"}
DENETLEYICI_ISARETLERI = ("unifi", "omada", "tp-link", "ubiquiti", "aruba", "meraki", "ruijie", "cambium")


async def _port_acik(ctx, port: int) -> bool:
    try:
        okuyucu, yazici = await ctx.baglan(port, 2.0)
        yazici.close()
        try:
            await yazici.wait_closed()
        except Exception:
            pass
        return True
    except asyncio.CancelledError:
        raise
    except Exception:
        return False


async def calistir(hedef, ctx):
    acik = []
    for port in DENETLEYICI_PORTLARI:
        if await _port_acik(ctx, port):
            acik.append(port)
    if not acik:
        ctx.bulgu("Kablosuz denetleyici portu açık değil", kanit="denenen portlar: 8443, 8843, 8043, 8080", onem="info")
        return
    bulunan_denetleyici = ""
    for port in acik:
        sema = "http" if port == 8080 else "https"
        url = f"{sema}://{ctx.domain}:{port}/"
        try:
            yanit = await ctx.getir(url, timeout=6, ssl=False)
        except asyncio.CancelledError:
            raise
        except Exception:
            continue
        metin = (yanit.metin[:4000] + " " + " ".join(yanit.basliklar.values())).lower()
        for isaret in DENETLEYICI_ISARETLERI:
            if isaret in metin:
                bulunan_denetleyici = isaret
                ctx.bulgu(
                    "Kablosuz denetleyici arayüzü açık",
                    aciklama="Kablosuz ağ denetleyicisinin yönetim arayüzü internete açık görünüyor.",
                    kanit=f"GET {url} -> {yanit.durum}; eşleşen işaret: {isaret}",
                    onem="medium",
                    cwe="CWE-284",
                    cozum="Denetleyici arayüzünü yalnızca yönetim ağına/VPN'e açın ve 2FA ile güçlendirin.",
                    url=url,
                )
                break
        if bulunan_denetleyici:
            break
    if not bulunan_denetleyici:
        ctx.bulgu(
            "Kablosuz yönetim portları açık",
            kanit=f"{ctx.domain}: " + ", ".join(f"{p}/{DENETLEYICI_PORTLARI[p]}" for p in acik),
            onem="low",
            cwe="CWE-284",
            cozum="Bu portların yalnızca yönetim ağından erişilebilir olduğunu doğrulayın.",
        )
