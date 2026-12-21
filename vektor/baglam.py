# -*- coding: utf-8 -*-
"""Modül çalışma bağlamı."""
from __future__ import annotations

import logging
from urllib.parse import urlsplit

from .istemci import istek_yap

GECERLI_ONEM = ("critical", "high", "medium", "low", "info")

log = logging.getLogger("vektor.modul")


class Baglam:
    def __init__(self, ayar, hedef: str, session, tarama_id: str = "", iptal=None, paylasim=None):
        self.ayar = ayar
        self.hedef = hedef
        self.session = session
        self.tarama_id = tarama_id
        self.iptal = iptal
        self.bulgular: list[dict] = []
        self.paylasim = paylasim if paylasim is not None else {}
        self.modul = "genel"

    @property
    def domain(self) -> str:
        return (urlsplit(self.hedef).hostname or "").lower()

    @property
    def sema(self) -> str:
        return urlsplit(self.hedef).scheme

    @property
    def port(self) -> int:
        return urlsplit(self.hedef).port or (443 if self.sema == "https" else 80)

    def bulgu(self, baslik: str, *, aciklama: str = "", kanit: str = "", onem: str = "info",
              cozum: str = "", cvss: float | None = None, cvss_vektor: str = "", cwe: str = "",
              owasp: str = "", mitre: str = "", url: str | None = None, veri: dict | None = None):
        if onem not in GECERLI_ONEM:
            onem = "info"
        self.bulgular.append({
            "title": baslik[:500],
            "description": aciklama,
            "evidence_text": (kanit or "")[:8000],
            "severity": onem,
            "remediation": cozum,
            "cvss_score": cvss,
            "cvss_vector": cvss_vektor,
            "cwe": cwe,
            "owasp": owasp,
            "mitre": mitre,
            "url": url or self.hedef,
            "veri": veri or {"baslik": baslik, "kanit": (kanit or "")[:4000], "url": url or self.hedef},
        })

    async def istek(self, method: str, url: str, **kw):
        return await istek_yap(self.session, self.ayar, method, url, **kw)

    async def getir(self, url: str, **kw):
        return await self.istek("GET", url, **kw)

    async def baglan(self, port: int, timeout: float = 2.0):
        """Güvenli TCP bağlantısı döndürür (SSRF IP denetimi + HTTP CONNECT proxy desteği)."""
        from .ag import tcp_baglan
        return await tcp_baglan(self.ayar, self.domain, port, timeout)


def modul_log(ad: str) -> logging.Logger:
    return logging.getLogger(f"vektor.modul.{ad}")
