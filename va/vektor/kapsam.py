# -*- coding: utf-8 -*-
"""Hedef doğrulama, SSRF koruması ve kapsam (allow/deny) kuralları."""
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
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def _ip_dene(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _host_dogrula(host: str, ozel_ag_izin: bool):
    if not host:
        raise HedefHatasi("hedef adı boş")
    if len(host) > 253:
        raise HedefHatasi("hedef adı çok uzun")
    ad_ip = _ip_dene(host)
    if ad_ip is not None:
        if not ip_guvenli(str(ad_ip), ozel_ag_izin):
            raise HedefHatasi(f"özel veya ayrılmış IP engellendi: {host}")
        return ad_ip
    if "/" in host or " " in host or "@" in host:
        raise HedefHatasi(f"geçersiz hedef adı: {host}")
    if host in YASAK_ADLAR or host.endswith(YASAK_SONEKLER):
        raise HedefHatasi(f"yerel/özel ağ adı engellendi: {host}")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise HedefHatasi(f"geçersiz uluslararası ad: {host}")
    if "." not in ascii_host:
        raise HedefHatasi(f"tam alan adı gerekli: {host}")
    return None


def url_normallestir(ham: str, ozel_ag_izin: bool = False) -> str:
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
    _host_dogrula(host, ozel_ag_izin)
    try:
        port = parca.port
    except ValueError:
        raise HedefHatasi("geçersiz port")
    if not ozel_ag_izin and port and port not in IZINLI_PORTLAR:
        raise HedefHatasi(f"port izinli listede değil: {port}")
    ad_ip = _ip_dene(host)
    host_yazim = f"[{host}]" if (":" in host and ad_ip is not None) else host
    netloc = f"{host_yazim}:{port}" if port else host_yazim
    yol = parca.path or "/"
    return urlunsplit((parca.scheme, netloc, yol, "", ""))


async def dogrula(ham: str, ozel_ag_izin: bool = False) -> str:
    url = url_normallestir(ham, ozel_ag_izin)
    parca = urlsplit(url)
    host = parca.hostname
    if _ip_dene(host) is not None:
        return url
    dongu = asyncio.get_running_loop()
    try:
        adresler = await dongu.getaddrinfo(host, parca.port or (443 if parca.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError) as hata:
        raise HedefHatasi(f"hedef çözümlenemedi ({host}): {hata}")
    ipler = sorted({bilgi[4][0] for bilgi in adresler})
    if not ipler:
        raise HedefHatasi(f"hedef için IP bulunamadı: {host}")
    for ip in ipler:
        try:
            guvenli = ip_guvenli(ip, ozel_ag_izin)
        except ValueError:
            guvenli = False
        if not guvenli:
            raise HedefHatasi(f"hedef özel/ayrılmış IP'ye çözümleniyor ({host} -> {ip})")
    return url


def host_ayikla(hedef: str) -> str:
    return (urlsplit(hedef).hostname or "").lower()


def hedef_duzenle(tur: str, deger: str, ozel_ag_izin: bool = False) -> dict:
    """Hedefi türüne göre doğrular; {tur, deger, url, host} döndürür."""
    tur = (tur or "url").strip().lower()
    deger = (deger or "").strip()
    if not deger:
        raise HedefHatasi("hedef değeri boş")
    if tur == "domain":
        ham = deger
        if "://" in ham:
            ham = urlsplit(ham).hostname or ""
        host = ham.lower().rstrip(".")
        _host_dogrula(host, ozel_ag_izin)
        if _ip_dene(host) is not None:
            raise HedefHatasi("alan adı alanına IP yazılamaz; ip türünü seçin")
        return {"tur": "domain", "deger": host, "host": host, "url": f"https://{host}/"}
    if tur == "ip":
        try:
            ip = ipaddress.ip_address(deger)
        except ValueError:
            raise HedefHatasi(f"geçersiz IP adresi: {deger}")
        if not ip_guvenli(str(ip), ozel_ag_izin):
            raise HedefHatasi(f"özel veya ayrılmış IP engellendi: {deger}")
        host = str(ip)
        return {"tur": "ip", "deger": host, "host": host, "url": f"https://{host}/"}
    if tur == "cidr":
        try:
            ag = ipaddress.ip_network(deger, strict=False)
        except ValueError:
            raise HedefHatasi(f"geçersiz CIDR: {deger}")
        if not ozel_ag_izin and (ag.is_private or ag.is_loopback or ag.is_link_local or ag.is_reserved):
            raise HedefHatasi(f"özel veya ayrılmış ağ engellendi: {deger}")
        return {"tur": "cidr", "deger": str(ag), "host": str(ag.network_address), "url": f"https://{ag.network_address}/"}
    if tur == "url":
        url = url_normallestir(deger, ozel_ag_izin)
        host = urlsplit(url).hostname
        return {"tur": "url", "deger": url, "host": host, "url": url}
    raise HedefHatasi("desteklenmeyen hedef türü (domain/ip/url/cidr)")


def kapsam_eslesir(girdi_tipi: str, girdi_degeri: str, host: str, ip: str | None = None) -> bool:
    """Bir kapsam girdisinin hedefe uyup uymadığını söyler."""
    deger = (girdi_degeri or "").strip().lower()
    host = (host or "").strip().lower().rstrip(".")
    if not deger:
        return False
    try:
        if girdi_tipi == "cidr":
            ag = ipaddress.ip_network(deger, strict=False)
            return bool(ip) and ipaddress.ip_address(ip) in ag
        if girdi_tipi == "ip":
            return host == deger or (bool(ip) and ip == deger)
        if girdi_tipi == "domain":
            d = deger.lstrip(".")
            return host == d or host.endswith("." + d)
        if girdi_tipi == "url":
            d = (urlsplit(deger).hostname or "").lower().rstrip(".")
            return bool(d) and (host == d or host.endswith("." + d))
    except ValueError:
        return False
    return False


def kapsam_denetle(host: str, allow: list, deny: list, ip: str | None = None) -> tuple[bool, str]:
    """(izinli_mi, gerekçe). deny her zaman kazanır; allow boşsa izinli sayılır."""
    for girdi in deny:
        if kapsam_eslesir(girdi.get("target_type", ""), girdi.get("value", ""), host, ip):
            return False, f"hedef yasaklı listede: {girdi.get('value')}"
    if allow:
        for girdi in allow:
            if kapsam_eslesir(girdi.get("target_type", ""), girdi.get("value", ""), host, ip):
                return True, "kapsam listesinde"
        return False, f"hedef izinli kapsam listesinde değil: {host}"
    return True, "allow listesi boş; onaylı hedef"
