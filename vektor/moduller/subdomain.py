# -*- coding: utf-8 -*-
"""Alt alan adı keşfi: CT kayıtları + küçük sözlük çözümlemesi."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import socket

MODUL_ADI = "subdomain"
BASLIK = "Alt alan adı keşfi"
KATEGORI = "kesif"
ONCELIK = 30
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = "CT kayıtları ve sözlük denemesiyle alt alan adlarını bulur"

HASSAS_ADLAR = ("admin", "dev", "test", "staging", "intranet", "vpn", "jenkins", "git", "backup")


async def _ct_alt_alanlar(ctx, domain: str) -> list[str]:
    if "ct_alt_alanlar" in ctx.paylasim:
        return ctx.paylasim["ct_alt_alanlar"]
    try:
        yanit = await ctx.getir(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=20, deneme=1)
        veri = yanit.json() if yanit.durum == 200 else []
    except Exception:
        veri = []
    bulunan = set()
    for kayit in veri if isinstance(veri, list) else []:
        if not isinstance(kayit, dict):
            continue
        for ad in str(kayit.get("name_value", "")).splitlines():
            ad = ad.strip().lower().lstrip("*.").rstrip(".")
            if ad == domain or ad.endswith("." + domain):
                bulunan.add(ad)
    ctx.paylasim["ct_alt_alanlar"] = sorted(bulunan)
    return ctx.paylasim["ct_alt_alanlar"]


async def _coz(ad: str) -> str | None:
    try:
        bilgi = await asyncio.get_running_loop().getaddrinfo(ad, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return None
    return bilgi[0][4][0] if bilgi else None


async def calistir(hedef, ctx):
    domain = ctx.domain
    if not domain:
        return
    try:
        ipaddress.ip_address(domain)
        return
    except ValueError:
        pass

    adaylar = set(await _ct_alt_alanlar(ctx, domain))
    for kelime in ctx.ayar.alt_alan_kelimeleri:
        adaylar.add(f"{kelime}.{domain}")
    adaylar.discard(domain)

    sonuclar = []
    gorevler = [asyncio.create_task(_coz(ad)) for ad in sorted(adaylar)]
    try:
        for ad, gorev in zip(sorted(adaylar), gorevler):
            ip = await gorev
            if ip:
                sonuclar.append((ad, ip))
    finally:
        for gorev in gorevler:
            if not gorev.done():
                gorev.cancel()

    if not sonuclar:
        ctx.bulgu("Alt alan adı bulunamadı", kanit=f"{domain} için çözümlenen alt alan adı yok", onem="info")
        return

    ctx.bulgu(
        "Alt alan adları",
        kanit="; ".join(f"{ad} -> {ip}" for ad, ip in sonuclar[:50]),
        onem="info",
    )
    hassas = [(ad, ip) for ad, ip in sonuclar if ad.split(".")[0] in HASSAS_ADLAR]
    if hassas:
        ctx.bulgu(
            "Dışarıya açık hassas görünen alt alan adları",
            aciklama="Geliştirme, test veya yönetim amacıyla kullanılan alt alan adları internete açık.",
            kanit="; ".join(f"{ad} -> {ip}" for ad, ip in hassas),
            onem="low",
            cozum="Yalnızca gerekiyorsa yayına alın; erişimi kimlik doğrulama ve IP kısıtıyla sınırlayın.",
            cwe="CWE-200",
        )
