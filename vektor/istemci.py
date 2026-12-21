# -*- coding: utf-8 -*-
"""Basit async HTTP istemcisi: proxy, zaman aşımı, yeniden deneme, boyut sınırı."""
from __future__ import annotations

import asyncio
import json as json_mod
import random
import socket

import aiohttp

UA = "Vektor/1.0 (yetkili guvenlik taramasi)"
TEKRAR_KODLARI = (502, 503, 504)


class IstekHatasi(Exception):
    pass


class Yanit:
    def __init__(self, durum: int, basliklar: dict, ham: bytes, url: str):
        self.durum = int(durum)
        self.basliklar = {str(k).lower(): str(v) for k, v in (basliklar or {}).items()}
        self.ham = ham or b""
        self.url = url

    @property
    def metin(self) -> str:
        return self.ham.decode("utf-8", errors="replace")

    def baslik(self, ad: str, varsayilan: str = "") -> str:
        return self.basliklar.get(ad.lower(), varsayilan)

    def json(self):
        return json_mod.loads(self.metin)


async def istek_yap(session: aiohttp.ClientSession, ayar, method: str, url: str, *, proxy=None,
                    deneme: int | None = None, max_boyut: int = 2_000_000, **kw) -> Yanit:
    if proxy is None:
        proxy = ayar.etkin_proxy
    zaman_asimi = kw.pop("timeout", None) or ayar.istek_zaman_asimi
    basliklar = dict(kw.pop("headers", None) or {})
    basliklar.setdefault("User-Agent", UA)
    kw["headers"] = basliklar
    kw.setdefault("allow_redirects", True)
    toplam = max(1, int(deneme or ayar.deneme_sayisi))
    son_hata: Exception | None = None
    for sira in range(1, toplam + 1):
        try:
            async with session.request(method, url, proxy=proxy,
                                       timeout=aiohttp.ClientTimeout(total=zaman_asimi), **kw) as yanit:
                ham = await yanit.content.read(max_boyut)
                if yanit.status in TEKRAR_KODLARI and sira < toplam:
                    await asyncio.sleep(min(5.0, 0.4 * (2 ** (sira - 1)) + random.uniform(0, 0.2)))
                    continue
                return Yanit(yanit.status, dict(yanit.headers), ham, str(yanit.url))
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as hata:
            son_hata = hata
            if sira >= toplam:
                break
            await asyncio.sleep(min(5.0, 0.4 * (2 ** (sira - 1)) + random.uniform(0, 0.2)))
    raise IstekHatasi(f"{type(son_hata).__name__}: {son_hata}")


class GuvenliCozucu(aiohttp.abc.AbstractResolver):
    """Her bağlantıda adı çözer ve yalnızca güvenli (özel olmayan) IP'lere bağlanmaya izin verir."""

    def __init__(self, ozel_ag_izin: bool = False):
        self.ozel_ag_izin = bool(ozel_ag_izin)

    async def resolve(self, host, port=0, family=socket.AF_INET):
        from .kapsam import ip_guvenli
        dongu = asyncio.get_running_loop()
        try:
            bilgiler = await dongu.getaddrinfo(host, port or 0, family=family, type=socket.SOCK_STREAM)
        except (socket.gaierror, OSError) as hata:
            raise OSError(f"hedef çözümlenemedi ({host}): {hata}")
        sonuc = []
        for aile, tur, proto, _canon, adres in bilgiler:
            ip = adres[0]
            try:
                if not ip_guvenli(ip, self.ozel_ag_izin):
                    continue
            except ValueError:
                continue
            sonuc.append({"hostname": host, "host": ip, "port": port, "family": aile, "proto": tur, "flags": 0})
        if not sonuc:
            raise OSError(f"hedef özel/ayrılmış IP'ye çözümleniyor veya çözümlenemedi: {host}")
        return sonuc

    async def close(self):
        return None


def session_olustur(ayar=None) -> aiohttp.ClientSession:
    cozucu = None
    if ayar is not None and not ayar.etkin_proxy:
        cozucu = GuvenliCozucu(bool(getattr(ayar, "ozel_ag_izin", False)))
    baglayici = aiohttp.TCPConnector(resolver=cozucu)
    return aiohttp.ClientSession(connector=baglayici, timeout=aiohttp.ClientTimeout(total=None, sock_connect=15), trust_env=False)
