# -*- coding: utf-8 -*-
"""TCP port taraması (bağlantı tabanlı, düşük etkili)."""
from __future__ import annotations

import asyncio
import ipaddress

MODUL_ADI = "port"
BASLIK = "Port taraması"
KATEGORI = "ag"
ONCELIK = 30
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = "Yapılandırılmış port listesini asenkron TCP bağlantısıyla sınar (VEKTOR_PROXY varsa HTTP CONNECT tüneli kullanır)"

RISKLI = {
    3306: ("MySQL portu açık", "medium"),
    5432: ("PostgreSQL portu açık", "medium"),
    6379: ("Redis portu açık", "high"),
    2375: ("Docker API portu açık", "high"),
    10250: ("Kubelet API portu açık", "high"),
    21: ("FTP portu açık", "low"),
    22: ("SSH portu açık", "info"),
    8080: ("Alternatif HTTP portu açık", "info"),
    8443: ("Alternatif HTTPS portu açık", "info"),
}


async def _port_dene(ctx, port: int, zaman_asimi: float):
    try:
        okuyucu, yazici = await ctx.baglan(port, zaman_asimi)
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
    host = ctx.domain
    if not host:
        return
    portlar = [int(p) for p in ctx.ayar.portlar]
    gorevler = [asyncio.create_task(_port_dene(ctx, p, 2.0)) for p in portlar]
    acik = []
    try:
        for port, gorev in zip(portlar, gorevler):
            if await gorev:
                acik.append(port)
    finally:
        for gorev in gorevler:
            if not gorev.done():
                gorev.cancel()

    if not acik:
        ctx.bulgu("Açık TCP portu bulunamadı", kanit=f"denenen portlar: {portlar}", onem="info")
        return
    ctx.bulgu("Açık TCP portları", kanit=f"{host}: {', '.join(map(str, acik))}", onem="info")
    for port in acik:
        if port in RISKLI:
            baslik, onem = RISKLI[port]
            ctx.bulgu(
                baslik,
                kanit=f"{host}:{port} TCP bağlantısı kabul ediyor",
                onem=onem,
                cozum="Bu portu güvenlik duvarıyla iç ağa kısıtlayın veya yalnızca gerekli kaynaklara açın.",
                cwe="CWE-284",
            )
