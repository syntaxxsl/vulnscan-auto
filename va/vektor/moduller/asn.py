# -*- coding: utf-8 -*-
"""ASN ve ağ sahibi keşfi (Team Cymru DNS)."""
from __future__ import annotations

import asyncio
import ipaddress
import socket

import dns.asyncresolver

MODUL_ADI = "asn"
BASLIK = "ASN ve ağ sahibi keşfi"
KATEGORI = "kesif"
ONCELIK = 20
PASIF = True
KAPSAM_GEREKLI = False
ACIKLAMA = "Hedefin IP adresinin hangi ozerk sisteme (ASN) ait olduğunu DNS üzerinden bulur"


def _txt_sorgu(ad: str) -> str:
    import dns.resolver
    cozucu = dns.resolver.Resolver()
    cozucu.timeout = 3
    cozucu.lifetime = 6
    cevap = cozucu.resolve(ad, "TXT")
    return " ".join(str(k).strip('"') for k in cevap)


async def calistir(hedef, ctx):
    host = ctx.domain
    if not host:
        return
    ip = None
    try:
        ip = str(ipaddress.ip_address(host))
    except ValueError:
        try:
            bilgi = await asyncio.get_running_loop().getaddrinfo(host, 80, type=socket.SOCK_STREAM)
            ip = bilgi[0][4][0]
        except (socket.gaierror, OSError, IndexError):
            ctx.bulgu("ASN: hedef çözümlenemedi", kanit=host, onem="info")
            return
    adres = ipaddress.ip_address(ip)
    if adres.version == 6:
        ctx.bulgu("ASN: IPv6 için sorgu atlandı", kanit=ip, onem="info")
        return
    if adres.is_private or adres.is_loopback or adres.is_link_local:
        return
    ters = ".".join(reversed(ip.split(".")))
    try:
        cevap = await asyncio.to_thread(_txt_sorgu, f"{ters}.origin.asn.cymru.com")
    except Exception as hata:
        ctx.bulgu("ASN sorgusu yapılamadı", kanit=str(hata), onem="info")
        return
    # Biçim: "ASN | prefix | country | registry | allocated"
    parcalar = [p.strip() for p in cevap.split("|")]
    asn = parcalar[0].replace("AS", "") if parcalar else ""
    ayrinti = f"ip={ip}; AS{asn}; {cevap}"
    if asn and asn.isdigit():
        try:
            sahip = await asyncio.to_thread(_txt_sorgu, f"AS{asn}.asn.cymru.com")
            ayrinti += f"; sahip={sahip}"
        except Exception:
            pass
    ctx.bulgu("ASN bilgisi", kanit=ayrinti, onem="info")
