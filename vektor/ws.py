# -*- coding: utf-8 -*-
"""WebSocket kanal yöneticisi: scan:{id}, finding:{id}, system, user:{id}."""
from __future__ import annotations

import asyncio
import logging

log = logging.getLogger("vektor.ws")


class WSYonetici:
    def __init__(self):
        self.kanallar: dict[str, set] = {}
        self._kilit = asyncio.Lock()

    async def bagla(self, ws, kanal: str):
        async with self._kilit:
            self.kanallar.setdefault(kanal, set()).add(ws)

    async def ayir(self, ws, kanal: str | None = None):
        async with self._kilit:
            if kanal:
                kume = self.kanallar.get(kanal)
                if kume:
                    kume.discard(ws)
                    if not kume:
                        self.kanallar.pop(kanal, None)
            else:
                for ad in list(self.kanallar):
                    self.kanallar[ad].discard(ws)
                    if not self.kanallar[ad]:
                        self.kanallar.pop(ad, None)

    async def yayinla(self, kanal: str, mesaj: dict):
        hedefler = list(self.kanallar.get(kanal, ()))
        for ws in hedefler:
            try:
                await ws.send_json(mesaj)
            except Exception as hata:
                log.info("WebSocket gönderilemedi (%s): %s", kanal, hata)
                await self.ayir(ws, kanal)

    def bagli_sayisi(self) -> int:
        return sum(len(k) for k in self.kanallar.values())
