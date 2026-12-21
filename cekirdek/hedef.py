# -*- coding: utf-8 -*-
"""Hedef URL doğrulama ve SSRF koruması."""
from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit

YASAK_SONEKLER = (".local", ".localhost", ".internal", ".home.arpa", ".lan")
YASAK_ADLAR = {"localhost", "metadata", "metadata.google.internal", "instance-data"}
IZINLI_PORTLAR = {80, 443, 8080, 8443}


class HedefHatasi(ValueError):
    pass


def ip_guvenli(ip_metni: str, ozel_ag_izin: bool = False) -> bool:
    ip = ipaddress.ip_address(ip_metni)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ozel_ag_izin:
        return True
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _ip_dene(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def url_normallestir(ham: str, ozel_ag_izin: bool = False) -> str:
    """URL'yi denetler, şema/host/port kurallarını uygular ve normal biçime çevirir."""
    ham = (ham or "").strip()
    if not ham:
        raise HedefHatasi("boş hedef")
    if len(ham) > 2048:
        raise HedefHatasi(f"hedef çok uzun: {len(ham)} karakter")
    if "://" not in ham:
        ham = "https://" + ham
    parca = urlsplit(ham)
    if parca.scheme not in ("http", "https"):
        raise HedefHatasi(f"desteklenmeyen şema: {parca.scheme}")
    if parca.username or parca.password:
        raise HedefHatasi("URL içinde kullanıcı bilgisi olamaz")
    host = (parca.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise HedefHatasi("hedef adı boş")
    try:
        port = parca.port
    except ValueError:
        raise HedefHatasi("geçersiz port")
    if not ozel_ag_izin and port and port not in IZINLI_PORTLAR:
        raise HedefHatasi(f"port izinli listede değil: {port}")
    ad_ip = _ip_dene(host)
    if ad_ip is None:
        if host in YASAK_ADLAR or host.endswith(YASAK_SONEKLER):
            raise HedefHatasi(f"yerel/özel ağ adı engellendi: {host}")
    elif not ip_guvenli(str(ad_ip), ozel_ag_izin):
        raise HedefHatasi(f"özel veya ayrılmış IP engellendi: {host}")
    if ":" in host and ad_ip is not None:
        host_yazim = f"[{host}]"
    else:
        host_yazim = host
    netloc = f"{host_yazim}:{port}" if port else host_yazim
    yol = parca.path or "/"
    return urlunsplit((parca.scheme, netloc, yol, "", ""))


async def dogrula(ham: str, ayar) -> str:
    """Hedefi normalleştirir ve çözümlenen tüm IP'lerin genel ağda olduğunu doğrular."""
    url = url_normallestir(ham, ayar.ozel_ag_izin)
    parca = urlsplit(url)
    host = parca.hostname
    ad_ip = _ip_dene(host)
    if ad_ip is not None:
        return url
    dongu = asyncio.get_running_loop()
    try:
        adresler = await dongu.getaddrinfo(host, parca.port or (443 if parca.scheme == "https" else 80),
                                           type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError) as hata:
        raise HedefHatasi(f"hedef çözümlenemedi ({host}): {hata}")
    ipler = sorted({bilgi[4][0] for bilgi in adresler})
    if not ipler:
        raise HedefHatasi(f"hedef için IP bulunamadı: {host}")
    for ip in ipler:
        try:
            guvenli = ip_guvenli(ip, ayar.ozel_ag_izin)
        except ValueError:
            guvenli = False
        if not guvenli:
            raise HedefHatasi(f"hedef özel/ayrılmış IP'ye çözümleniyor ({host} -> {ip})")
    return url


def host_ayikla(hedef: str) -> str:
    return urlsplit(hedef).hostname or ""
