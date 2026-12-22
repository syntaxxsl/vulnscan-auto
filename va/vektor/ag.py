# -*- coding: utf-8 -*-
"""Güvenli TCP bağlantısı: IP doğrulama (SSRF) + HTTP CONNECT proxy desteği."""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import socket
from urllib.parse import urlsplit

from .kapsam import ip_guvenli


class BaglantiHatasi(OSError):
    pass


async def _guvenli_ip(host: str, port: int, ozel_ag_izin: bool) -> str:
    """Hedefi çözer ve yalnızca güvenli (özel olmayan) IP döndürür."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not ip_guvenli(host, ozel_ag_izin):
            raise BaglantiHatasi(f"özel veya ayrılmış IP engellendi: {host}")
        return host
    dongu = asyncio.get_running_loop()
    try:
        bilgiler = await dongu.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError) as hata:
        raise BaglantiHatasi(f"hedef çözümlenemedi ({host}): {hata}")
    guvenli_ipler = []
    for bilgi in bilgiler:
        ip = bilgi[4][0]
        try:
            if ip_guvenli(ip, ozel_ag_izin):
                guvenli_ipler.append(ip)
        except ValueError:
            continue
    if not guvenli_ipler:
        raise BaglantiHatasi(f"hedef yalnızca özel/ayrılmış IP'lere çözümleniyor: {host}")
    return guvenli_ipler[0]


async def tcp_baglan(ayar, host: str, port: int, timeout: float = 2.0):
    """(reader, writer) döndürür. ayar.etkin_proxy varsa HTTP CONNECT tüneli kullanır."""
    ip = await _guvenli_ip(host, port, bool(getattr(ayar, "ozel_ag_izin", False)))
    proxy = getattr(ayar, "etkin_proxy", None)
    if proxy:
        parca = urlsplit(proxy if "://" in proxy else "http://" + proxy)
        if parca.scheme not in ("http", "https"):
            raise BaglantiHatasi(f"desteklenmeyen proxy şeması: {parca.scheme}")
        p_host = parca.hostname or ""
        p_port = parca.port or (443 if parca.scheme == "https" else 80)
        ssl = parca.scheme == "https"
        try:
            okuyucu, yazici = await asyncio.wait_for(
                asyncio.open_connection(p_host, p_port, ssl=ssl), timeout=timeout
            )
        except asyncio.TimeoutError:
            raise BaglantiHatasi("proxy bağlantısı zaman aşımına uğradı")
        except OSError as hata:
            raise BaglantiHatasi(f"proxy bağlantısı kurulamadı: {hata}")
        try:
            istek = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            if parca.username:
                kimlik = base64.b64encode(f"{parca.username}:{parca.password or ''}".encode("utf-8")).decode("ascii")
                istek += f"Proxy-Authorization: Basic {kimlik}\r\n"
            istek += "\r\n"
            yazici.write(istek.encode("ascii"))
            await asyncio.wait_for(yazici.drain(), timeout=timeout)
            satir = await asyncio.wait_for(okuyucu.readline(), timeout=timeout)
            parcalar = satir.decode("latin-1", errors="replace").split()
            if len(parcalar) < 2 or not parcalar[1].startswith("2"):
                raise BaglantiHatasi(f"proxy tüneli reddetti: {satir.decode('latin-1', errors='replace').strip()}")
        except asyncio.TimeoutError:
            yazici.close()
            raise BaglantiHatasi("proxy yanıtı zaman aşımına uğradı")
        except Exception:
            yazici.close()
            raise
        return okuyucu, yazici
    try:
        return await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except asyncio.TimeoutError:
        raise BaglantiHatasi(f"bağlantı zaman aşımı: {host}:{port}")
    except OSError as hata:
        raise BaglantiHatasi(f"bağlantı kurulamadı: {host}:{port}: {hata}")
