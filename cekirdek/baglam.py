# -*- coding: utf-8 -*-
"""Modül çalışma bağlamı: HTTP, önbellek, bulgu yazımı, loglama."""
from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

from cekirdek.db import db_yaz
from cekirdek.istemci import istek_yap
from cekirdek.loglama import logger_al

GECERLI_ONEM = ("kritik", "yuksek", "orta", "dusuk", "bilgi")


class Baglam:
    def __init__(self, ayar, tarama_id, hedef, session, ws, onbellek, iptal):
        self.ayar = ayar
        self.tarama_id = tarama_id
        self.hedef = hedef
        self.session = session
        self.ws = ws
        self.onbellek = onbellek
        self.iptal = iptal
        self.modul = "genel"
        self.kategori = "genel"
        self.log = logger_al("genel")
        self.durum = "tamam"
        self.durum_mesaji = ""
        self.bulgu_sayisi = 0

    @property
    def iptal_mi(self) -> bool:
        return self.iptal.is_set()

    @property
    def domain(self) -> str:
        return (urlsplit(self.hedef).hostname or "").lower()

    @property
    def sema(self) -> str:
        return urlsplit(self.hedef).scheme

    def modul_ata(self, modul):
        self.modul = getattr(modul, "MODUL_ADI", "genel")
        self.kategori = getattr(modul, "KATEGORI", "genel")
        self.log = logger_al(self.modul)
        self.durum = "tamam"
        self.durum_mesaji = ""

    async def istek(self, method: str, url: str, **kw):
        return await istek_yap(self.session, self.ayar, self.iptal, self.modul, method, url, **kw)

    async def getir(self, url: str, **kw):
        return await self.istek("GET", url, **kw)

    async def sayfa(self, url: str = None, taze: bool = False):
        """Ana sayfayı (veya verilen URL'yi) önbellekten tek seferlik getirir."""
        hedef = url or self.hedef
        if taze:
            return await self.istek("GET", hedef)
        return await self.onbellek.al(("GET", hedef), lambda: self.istek("GET", hedef))

    async def bulgu(self, bulgu: str, kanit: str = "", onem: str = "bilgi", tip: str = "bulgu", url: str = None):
        if onem not in GECERLI_ONEM:
            onem = "bilgi"
        adres = url or self.hedef
        kanit_kisa = (kanit or "")[:4000]
        await asyncio.to_thread(
            db_yaz, self.hedef, self.modul, self.kategori, bulgu, kanit_kisa, onem, tip, self.tarama_id, adres
        )
        if tip == "bulgu":
            self.bulgu_sayisi += 1
        await self.ws.yayinla({
            "tip": "bulgu",
            "tarama_id": self.tarama_id,
            "hedef": self.hedef,
            "url": adres,
            "modul": self.modul,
            "kategori": self.kategori,
            "bulgu_tipi": tip,
            "bulgu": bulgu,
            "kanit": kanit_kisa,
            "onem": onem,
        })

    def atlandi(self, mesaj: str):
        """İsteğe bağlı modül yapılandırma eksikliği nedeniyle çalışmadı."""
        self.durum = "atlandi"
        self.durum_mesaji = mesaj
        self.log.info("Modül atlandı: %s", mesaj, extra={"modul": self.modul, "hedef": self.hedef})
