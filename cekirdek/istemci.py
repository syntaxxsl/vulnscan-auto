# -*- coding: utf-8 -*-
"""HTTP istemcisi: proxy, zaman aşımı, üstel geri çekilmeli yeniden deneme."""
from __future__ import annotations

import asyncio
import json as json_mod
import random
from typing import Optional

import aiohttp

from cekirdek.loglama import logger_al

log = logger_al("istemci")

TEKRAR_DENE_KODLARI = (502, 503, 504)
VARSAYILAN_UA = "vulnscan-auto/2.0 (+https://github.com/syntaxxsl/vulnscan-auto)"


class IstekHatasi(Exception):
    """Ağ, zaman aşımı veya protokol hatası."""

    def __init__(self, mesaj, durum=None):
        super().__init__(mesaj)
        self.durum = durum


class IptalHatasi(Exception):
    """Tarama iptal edildi."""


class Yanit:
    def __init__(self, durum: int, basliklar, ham: bytes, url: str, cerezler):
        self.durum = int(durum)
        self.basliklar = {str(k).lower(): v for k, v in basliklar.items()}
        self.ham = ham or b""
        self.url = url
        self.cerezler = list(cerezler or [])

    @property
    def metin(self) -> str:
        return self.ham.decode("utf-8", errors="replace")

    def baslik(self, ad: str, varsayilan: str = "") -> str:
        return self.basliklar.get(ad.lower(), varsayilan)

    def json(self):
        return json_mod.loads(self.metin)


def geri_cekilme_suresi(deneme: int, bekleme: float) -> float:
    """Üstel geri çekilme: bekleme * 2^(deneme-1) + küçük rastgelelik (en çok 10 sn)."""
    temel = bekleme * (2 ** (deneme - 1))
    return min(10.0, temel + random.uniform(0, bekleme))


def _proxy_sec(ayar, kw):
    if "proxy" in kw:
        return kw.pop("proxy")
    return ayar.etkin_proxy


async def istek_yap(session: aiohttp.ClientSession, ayar, iptal, modul, method: str, url: str, **kw) -> Yanit:
    """Tek bir HTTP isteği yapar; geçici hatalarda üstel geri çekilmeyle yeniden dener."""
    zaman_asimi = kw.pop("timeout", None) or ayar.istek_zaman_asimi
    proxy = _proxy_sec(ayar, kw)
    basliklar = dict(kw.pop("headers", None) or {})
    basliklar.setdefault("User-Agent", VARSAYILAN_UA)
    kw["headers"] = basliklar
    kw.setdefault("allow_redirects", True)
    deneme_sayisi = max(1, int(ayar.deneme_sayisi))
    son_hata: Optional[Exception] = None
    for deneme in range(1, deneme_sayisi + 1):
        if iptal is not None and iptal.is_set():
            raise IptalHatasi("tarama iptal edildi")
        try:
            async with session.request(
                method, url, proxy=proxy, timeout=aiohttp.ClientTimeout(total=zaman_asimi), **kw
            ) as yanit:
                ham = await yanit.content.read(ayar.max_yanit_boyutu)
                if yanit.status in TEKRAR_DENE_KODLARI and deneme < deneme_sayisi:
                    log.warning("Geçici HTTP %s; yeniden denenecek (%s/%s): %s",
                                yanit.status, deneme, deneme_sayisi, url,
                                extra={"modul": modul})
                    await asyncio.sleep(geri_cekilme_suresi(deneme, ayar.deneme_bekleme))
                    continue
                cerezler = list(yanit.cookies.values()) if yanit.cookies else []
                return Yanit(yanit.status, dict(yanit.headers), ham, str(yanit.url), cerezler)
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as hata:
            son_hata = hata
            if deneme >= deneme_sayisi:
                break
            bekle = geri_cekilme_suresi(deneme, ayar.deneme_bekleme)
            log.warning("İstek hatası (%s) %s; %.2f sn sonra yeniden denenecek (%s/%s)",
                        type(hata).__name__, url, bekle, deneme, deneme_sayisi,
                        extra={"modul": modul})
            await asyncio.sleep(bekle)
    raise IstekHatasi(f"{type(son_hata).__name__}: {son_hata}")
