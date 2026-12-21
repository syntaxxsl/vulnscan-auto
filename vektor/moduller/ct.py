# -*- coding: utf-8 -*-
"""Certificate Transparency (crt.sh) kayıtları."""
from __future__ import annotations

import ipaddress
import json

MODUL_ADI = "ct"
BASLIK = "CT kayıtları (crt.sh)"
KATEGORI = "kesif"
ONCELIK = 20
PASIF = True
KAPSAM_GEREKLI = False
ACIKLAMA = "crt.sh üzerinden hedef alan adına verilmiş sertifikaları ve alt alan adlarını listeler"


def _alt_alanlari_ayikla(domain: str, kayitlar) -> list[str]:
    bulunan = set()
    for kayit in kayitlar or []:
        if not isinstance(kayit, dict):
            continue
        for ad in str(kayit.get("name_value", "")).splitlines():
            ad = ad.strip().lower().lstrip("*.").rstrip(".")
            if not ad or " " in ad:
                continue
            if ad == domain or ad.endswith("." + domain):
                bulunan.add(ad)
    return sorted(bulunan)


async def calistir(hedef, ctx):
    domain = ctx.domain
    if not domain:
        return
    try:
        ipaddress.ip_address(domain)
        return
    except ValueError:
        pass
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        yanit = await ctx.getir(url, timeout=20, deneme=1)
    except Exception as hata:
        ctx.bulgu("CT sorgusu yapılamadı", kanit=str(hata), onem="info")
        return
    if yanit.durum != 200:
        ctx.bulgu("CT sorgusu yanıt vermedi", kanit=f"crt.sh HTTP {yanit.durum}", onem="info")
        return
    try:
        kayitlar = yanit.json()
    except (json.JSONDecodeError, ValueError):
        ctx.bulgu("CT yanıtı okunamadı", kanit=yanit.metin[:300], onem="info")
        return
    if not isinstance(kayitlar, list):
        kayitlar = []
    alt_alanlar = _alt_alanlari_ayikla(domain, kayitlar)
    ctx.paylasim["ct_alt_alanlar"] = alt_alanlar
    ctx.bulgu(
        "CT kayıtları",
        kanit=f"{len(kayitlar)} sertifika kaydı; {len(alt_alanlar)} farklı ad: {', '.join(alt_alanlar[:30])}",
        onem="info",
    )
