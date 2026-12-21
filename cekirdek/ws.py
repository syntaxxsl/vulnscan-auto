# -*- coding: utf-8 -*-
"""WebSocket bağlantı yöneticisi."""
from __future__ import annotations

import asyncio
from typing import List

from fastapi import WebSocket

from cekirdek.loglama import logger_al

log = logger_al("ws")


class WSManager:
    def __init__(self):
        self.baglantilar: List[WebSocket] = []
        self._kilit = asyncio.Lock()

    async def bagla(self, ws: WebSocket):
        await ws.accept()
        async with self._kilit:
            self.baglantilar.append(ws)

    def ayir(self, ws: WebSocket):
        if ws in self.baglantilar:
            self.baglantilar.remove(ws)

    async def yayinla(self, mesaj: dict):
        for ws in list(self.baglantilar):
            try:
                await ws.send_json(mesaj)
            except Exception as hata:  # kopmuş bağlantı temizlenir
                log.debug("WebSocket gönderimi başarısız, bağlantı ayrılıyor: %s", hata)
                self.ayir(ws)

    def sayi(self) -> int:
        return len(self.baglantilar)


ws_manager = WSManager()
