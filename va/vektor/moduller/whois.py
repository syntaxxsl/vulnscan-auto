# -*- coding: utf-8 -*-
"""WHOIS sorgusu (port 43)."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket

MODUL_ADI = "whois"
BASLIK = "WHOIS bilgisi"
KATEGORI = "kesif"
ONCELIK = 20
PASIF = True
KAPSAM_GEREKLI = False
ACIKLAMA = "Alan adının kayıt tarihi, kayıt firması ve bitiş tarihini WHOIS üzerinden okur"

SUNUCULAR = {
    "com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com",
    "org": "whois.publicinterestregistry.org", "io": "whois.nic.io",
    "dev": "whois.nic.google", "app": "whois.nic.google",
    "tr": "whois.trabis.gov.tr", "de": "whois.denic.de", "co": "whois.nic.co",
    "info": "whois.afilias.net", "xyz": "whois.nic.xyz",
}


def _sorgu(sunucu: str, sorgu: str, zaman_asimi: float = 6.0) -> str:
    with socket.create_connection((sunucu, 43), timeout=zaman_asimi) as bag:
        bag.sendall((sorgu + "\r\n").encode("ascii", errors="ignore"))
        parcalar = []
        while True:
            veri = bag.recv(4096)
            if not veri:
                break
            parcalar.append(veri)
            if sum(len(p) for p in parcalar) > 60_000:
                break
    return b"".join(parcalar).decode("utf-8", errors="replace")


def _alan_sec(metin: str) -> str:
    desenler = [
        r"(?im)^\s*(?:registry expiry date|registrar registration expiration date|expiry date|expiration date|paid-till|renewal date)\s*:\s*(.+)$",
        r"(?im)^\s*(?:registrar|sponsoring registrar|kayıt firması)\s*:\s*(.+)$",
        r"(?im)^\s*(?:creation date|created|registration time|kayıt tarihi|created on)\s*:\s*(.+)$",
    ]
    parcalar = []
    for desen in desenler:
        eslesme = re.search(desen, metin)
        if eslesme:
            parcalar.append(eslesme.group(1).strip())
    return "; ".join(dict.fromkeys(parcalar))


async def calistir(hedef, ctx):
    domain = ctx.domain
    if not domain:
        return
    try:
        ipaddress.ip_address(domain)
        return
    except ValueError:
        pass
    uzanti = domain.rsplit(".", 1)[-1].lower()
    sunucu = SUNUCULAR.get(uzanti, "whois.iana.org")
    try:
        metin = await asyncio.wait_for(asyncio.to_thread(_sorgu, sunucu, domain), timeout=10)
    except Exception as hata:
        ctx.bulgu("WHOIS sorgusu yapılamadı", kanit=f"{sunucu}: {type(hata).__name__}: {hata}", onem="info")
        return
    if sunucu == "whois.iana.org":
        yonlendirme = re.search(r"(?im)^whois:\s*(\S+)", metin)
        if yonlendirme:
            sunucu = yonlendirme.group(1).strip()
            try:
                metin = await asyncio.wait_for(asyncio.to_thread(_sorgu, sunucu, domain), timeout=10)
            except Exception as hata:
                ctx.bulgu("WHOIS sorgusu yapılamadı", kanit=f"{sunucu}: {hata}", onem="info")
                return
    ozet = _alan_sec(metin)
    if not ozet:
        ctx.bulgu("WHOIS bilgisi bulunamadı", kanit=f"{sunucu} yanıtında özet alan yok", onem="info")
        return
    ctx.bulgu("WHOIS kaydı", kanit=f"sunucu={sunucu}; {ozet}", onem="info")
