# -*- coding: utf-8 -*-
"""Tarama motoru: hedef sırası, eşzamanlılık, iptal, modül yaşam döngüsü."""
from __future__ import annotations

import asyncio
import time
import uuid

import aiohttp

from cekirdek.baglam import Baglam
from cekirdek.db import (
    db_audit_yaz,
    db_modul_durumu,
    db_rapor,
    db_tarama_baslat,
    db_tarama_bitir,
)
from cekirdek.hedef import HedefHatasi, dogrula
from cekirdek.istemci import VARSAYILAN_UA
from cekirdek.kayit import MODULLER
from cekirdek.loglama import logger_al
from cekirdek.onbellek import Onbellek
from moduller.kesif import hedefleri_kesfet


class MotorHatasi(Exception):
    pass


class Motor:
    def __init__(self, ayar, ws):
        self.ayar = ayar
        self.ws = ws
        self.log = logger_al("motor")
        self.onbellek = Onbellek(ayar.onbellek_ttl)
        self._iptal = asyncio.Event()
        self._aktif_gorevler = set()
        self._gorev = None
        self._sem = asyncio.Semaphore(max(1, int(ayar.eszamanli_limit)))
        self.durum = self._bos_durum()

    @staticmethod
    def _bos_durum():
        return {
            "calisiyor": False,
            "tarama_id": None,
            "hedef": None,
            "hedef_sira": 0,
            "hedef_sayisi": 0,
            "aktor": None,
            "baslangic": None,
            "bulgu_sayisi": 0,
            "durum": "bekliyor",
            "modul_sayisi": 0,
        }

    def durum_bilgisi(self) -> dict:
        bilgi = dict(self.durum)
        bilgi["onbellek"] = self.onbellek.istatistik()
        return bilgi

    def iptal_et(self, aktor="sistem") -> bool:
        if not self.durum.get("calisiyor"):
            return False
        self._iptal.set()
        gorevler = list(self._aktif_gorevler)
        for gorev in gorevler:
            gorev.cancel()
        db_audit_yaz(aktor, "tarama_iptal", self.durum.get("tarama_id") or "")
        self.log.info("İptal istendi; %s etkin modül görevi kesiliyor", len(gorevler),
                      extra={"tarama_id": self.durum.get("tarama_id")})
        return True

    async def basla(self, hedefler=None, aktor="kullanici") -> dict:
        if self.durum.get("calisiyor"):
            raise MotorHatasi("Zaten çalışan bir tarama var")
        if self.ayar.proxy_zorunlu and not self.ayar.etkin_proxy:
            raise MotorHatasi("PROXY_ZORUNLU açık ancak PROXY/TOR_PROXY tanımlı değil")
        if not MODULLER:
            raise MotorHatasi("Yüklü modül yok")
        if not hedefler:
            if not self.ayar.kesif_acik:
                raise MotorHatasi("Hedef girin; otomatik keşif kapalı (config: kesif.acik)")
            self.log.info("Otomatik keşif başlatıldı")
            hedefler = await hedefleri_kesfet(self.ayar, self.log)
            if not hedefler:
                raise MotorHatasi("Otomatik keşif sonuç vermedi; hedef girin")
        gecerli, gecersiz = [], []
        for ham in hedefler:
            try:
                url = await dogrula(str(ham), self.ayar)
            except HedefHatasi as hata:
                gecersiz.append({"hedef": str(ham), "hata": str(hata)})
                continue
            if url not in gecerli:
                gecerli.append(url)
        for hata in gecersiz:
            db_audit_yaz(aktor, "hedef_reddedildi", f"{hata['hedef']}: {hata['hata']}")
            self.log.warning("Hedef reddedildi: %s (%s)", hata["hedef"], hata["hata"])
        if not gecerli:
            detail = "; ".join(f"{h['hedef']}: {h['hata']}" for h in gecersiz) or "geçerli hedef yok"
            raise MotorHatasi(f"Geçerli hedef yok ({detail})")
        if len(gecerli) > self.ayar.hedef_limit:
            gecersiz.extend({"hedef": h, "hata": "hedef limiti aşıldı"} for h in gecerli[self.ayar.hedef_limit:])
            gecerli = gecerli[: self.ayar.hedef_limit]

        self._iptal = asyncio.Event()
        tarama_id = uuid.uuid4().hex[:12]
        self.durum = self._bos_durum()
        self.durum.update({
            "calisiyor": True,
            "tarama_id": tarama_id,
            "hedef_sayisi": len(gecerli),
            "aktor": aktor,
            "baslangic": time.strftime("%Y-%m-%d %H:%M:%S"),
            "durum": "calisiyor",
        })
        db_tarama_baslat(tarama_id, aktor, gecerli)
        db_audit_yaz(aktor, "tarama_baslat", f"{tarama_id} hedefler={', '.join(gecerli)}")
        self.log.info("Tarama başlatıldı: %s hedef (%s)", len(gecerli), tarama_id,
                      extra={"tarama_id": tarama_id, "hedef": ",".join(gecerli)})
        await self.ws.yayinla({"tip": "tarama_basladi", "tarama_id": tarama_id, "hedefler": gecerli, "durum": self.durum_bilgisi()})
        self._gorev = asyncio.create_task(self._calistir(tarama_id, gecerli, aktor))
        return {"tarama_id": tarama_id, "hedefler": gecerli, "reddedilen": gecersiz}

    def _sirali_moduller(self):
        etkin = [m for m in MODULLER.values() if self.ayar.modul_acik(m.MODUL_ADI)]
        return sorted(
            etkin,
            key=lambda m: (self.ayar.modul_onceligi(m.MODUL_ADI, int(getattr(m, "ONCELIK", 50))), m.MODUL_ADI),
        )

    async def _calistir(self, tarama_id, hedefler, aktor):
        son_durum = "tamam"
        hata_metni = ""
        zamanlayici = aiohttp.ClientTimeout(total=None, sock_connect=min(15.0, self.ayar.istek_zaman_asimi))
        try:
            async with aiohttp.ClientSession(
                headers={"User-Agent": VARSAYILAN_UA}, timeout=zamanlayici, trust_env=False
            ) as session:
                for sira, hedef in enumerate(hedefler, 1):
                    if self._iptal.is_set():
                        break
                    self.durum.update(hedef=hedef, hedef_sira=sira)
                    db_audit_yaz(aktor, "hedef_taraniyor", f"{tarama_id} {hedef}")
                    await self.ws.yayinla({
                        "tip": "log", "seviye": "info", "hedef": hedef,
                        "mesaj": f"Taranıyor ({sira}/{len(hedefler)}): {hedef}",
                    })
                    moduller = self._sirali_moduller()
                    self.durum["modul_sayisi"] = len(moduller)
                    gorevler = [
                        asyncio.create_task(self._modul_calistir(m, tarama_id, hedef, session))
                        for m in moduller
                    ]
                    sonuclar = await asyncio.gather(*gorevler, return_exceptions=True)
                    for sonuc in sonuclar:
                        if isinstance(sonuc, int):
                            self.durum["bulgu_sayisi"] += sonuc
                    db_audit_yaz(aktor, "hedef_bitti", f"{tarama_id} {hedef}")
                    await self.ws.yayinla({"tip": "tamam", "hedef": hedef, "tarama_id": tarama_id})
            son_durum = "iptal" if self._iptal.is_set() else "tamam"
        except asyncio.CancelledError:
            son_durum = "iptal"
            hata_metni = "görev iptal edildi"
            raise
        except Exception as hata:
            son_durum = "hata"
            hata_metni = f"{type(hata).__name__}: {hata}"
            self.log.exception("Tarama beklenmedik şekilde durdu", extra={"tarama_id": tarama_id})
        finally:
            if son_durum == "tamam" and self._iptal.is_set():
                son_durum = "iptal"
            try:
                db_tarama_bitir(tarama_id, son_durum, hata_metni)
            except Exception:
                self.log.exception("Tarama kaydı güncellenemedi", extra={"tarama_id": tarama_id})
            self.durum.update(calisiyor=False, durum=son_durum, hedef=None)
            try:
                await self.ws.yayinla({
                    "tip": "tarama_bitti", "tarama_id": tarama_id, "durum": son_durum,
                    "bulgu_sayisi": self.durum.get("bulgu_sayisi", 0),
                })
            except Exception:
                self.log.exception("Bitiş mesajı yayınamadı", extra={"tarama_id": tarama_id})
            self.log.info("Tarama bitti: %s (%s)", son_durum, tarama_id, extra={"tarama_id": tarama_id})

    async def _modul_calistir(self, modul, tarama_id, hedef, session):
        ad = modul.MODUL_ADI
        async with self._sem:
            if self._iptal.is_set():
                return 0
            gorev = asyncio.current_task()
            self._aktif_gorevler.add(gorev)
            ctx = Baglam(self.ayar, tarama_id, hedef, session, self.ws, self.onbellek, self._iptal)
            ctx.modul_ata(modul)
            bas = time.monotonic()
            durum = "tamam"
            mesaj = ""
            try:
                await asyncio.wait_for(modul.calistir(hedef, ctx), timeout=self.ayar.modul_zaman_asimi)
                durum = ctx.durum
                mesaj = ctx.durum_mesaji
                if durum == "tamam":
                    mesaj = ""
            except asyncio.TimeoutError:
                durum = "zaman_asimi"
                mesaj = f"{self.ayar.modul_zaman_asimi:g} sn zaman aşımı"
            except asyncio.CancelledError:
                durum = "iptal"
                mesaj = "iptal edildi"
                raise
            except Exception as hata:
                durum = "hata"
                mesaj = f"{type(hata).__name__}: {hata}"
                self.log.exception("Modül hatası: %s -> %s", ad, hedef,
                                   extra={"modul": ad, "hedef": hedef, "tarama_id": tarama_id})
            finally:
                self._aktif_gorevler.discard(gorev)
                sure_ms = int((time.monotonic() - bas) * 1000)
                try:
                    db_modul_durumu(tarama_id, hedef, ad, durum, mesaj, sure_ms)
                except Exception:
                    self.log.exception("Modül durumu yazılamadı", extra={"modul": ad, "hedef": hedef})
                try:
                    await self.ws.yayinla({
                        "tip": "modul_durumu", "hedef": hedef, "modul": ad,
                        "durum": durum, "mesaj": mesaj, "sure_ms": sure_ms,
                    })
                    if durum in ("hata", "zaman_asimi", "atlandi"):
                        seviye = "info" if durum == "atlandi" else "warn"
                        await self.ws.yayinla({
                            "tip": "log", "seviye": seviye, "hedef": hedef, "modul": ad,
                            "mesaj": f"{ad}: {durum} - {mesaj}",
                        })
                except Exception:
                    self.log.exception("Modül durumu yayınamadı", extra={"modul": ad, "hedef": hedef})
                self.log.info("Modül bitti: %s (%s, %s ms) %s", ad, durum, sure_ms, mesaj,
                              extra={"modul": ad, "hedef": hedef, "tarama_id": tarama_id})
            return ctx.bulgu_sayisi


async def son_bulgular(tarama_id=None, limit=200):
    return await asyncio.to_thread(db_rapor, tarama_id, limit)
