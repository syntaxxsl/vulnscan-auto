# -*- coding: utf-8 -*-
"""Sayfa önbelleği: aynı URL için tek istek (single-flight), TTL'li."""
from __future__ import annotations

import asyncio
import time


class Onbellek:
    def __init__(self, ttl: float = 60.0, azami: int = 256):
        self.ttl = ttl
        self.azami = azami
        self._kayit = {}
        self._ucan = {}
        self.sorgu = 0
        self.isabet = 0

    async def al(self, anahtar, uretici):
        """anahtar için önbellekteki değeri döndürür; yoksa uretici() bir kez çalışır."""
        self.sorgu += 1
        simdi = time.monotonic()
        kayit = self._kayit.get(anahtar)
        if kayit and (simdi - kayit[0]) < self.ttl:
            self.isabet += 1
            return kayit[1]

        gorev = self._ucan.get(anahtar)
        if gorev is None or gorev.done():
            async def _sarmal():
                try:
                    return await uretici()
                except BaseException:
                    raise

            gorev = asyncio.ensure_future(_sarmal())
            self._ucan[anahtar] = gorev

            def _bitince(t, anahtar=anahtar):
                if self._ucan.get(anahtar) is t:
                    self._ucan.pop(anahtar, None)
                if not t.cancelled():
                    t.exception()  # "exception never retrieved" uyarısını önler

            gorev.add_done_callback(_bitince)
        else:
            # Aynı anda gelen diğer çağrılar uçuştaki isteği paylaşır
            self.isabet += 1

        # Paylaşılan görev iptal edilmesin; sadece bu çağrı beklemeyi bıraksın
        sonuc = await asyncio.shield(gorev)
        self._kayit[anahtar] = (time.monotonic(), sonuc)
        if len(self._kayit) > self.azami:
            eski = sorted(self._kayit.items(), key=lambda x: x[1][0])[: len(self._kayit) - self.azami]
            for ad, _ in eski:
                self._kayit.pop(ad, None)
        return sonuc

    def temizle(self):
        self._kayit.clear()
        self._ucan.clear()

    def istatistik(self) -> dict:
        return {"kayit": len(self._kayit), "ucan": len(self._ucan), "sorgu": self.sorgu, "isabet": self.isabet}
