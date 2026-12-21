# -*- coding: utf-8 -*-
"""Tarama motoru: modül seçimi, eşzamanlı çalıştırma, bulgu/kanıt kaydı, iptal, retest."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from datetime import timedelta
from urllib.parse import urlsplit

from .baglam import Baglam
from .db import (
    Finding,
    Notification,
    Retest,
    Scan,
    ScanTimeline,
    Setting,
    SlaPolicy,
    simdi,
)
from .denetim import denetim_yaz
from .istemci import session_olustur
from .kanit import kanit_ekle
from .moduller import modulleri_al
from .olay import olay_yaz

log = logging.getLogger("vektor.motor")

VARSAYILAN_SLA = {"critical": 24, "high": 72, "medium": 168, "low": 720, "info": 2160}


class Motor:
    def __init__(self, ayar, fabrika, ws=None):
        self.ayar = ayar
        self.fabrika = fabrika
        self.ws = ws
        self.gorevler: dict[str, asyncio.Task] = {}

    # ------------------------------------------------------------ seçim
    def modul_ayarlari(self, oturum, tenant_id: str) -> dict:
        kayit = oturum.query(Setting).filter(Setting.tenant_id == tenant_id, Setting.key == "moduller").first()
        deger = kayit.value if kayit and isinstance(kayit.value, dict) else {}
        return {"acik": dict(deger.get("acik") or {}), "oncelik": dict(deger.get("oncelik") or {})}

    def modul_sec(self, oturum, tenant_id: str, mode: str = "standard", isimler: list | None = None) -> list:
        ayarlar = self.modul_ayarlari(oturum, tenant_id)
        secilen = []
        for modul in modulleri_al().values():
            ad = modul.MODUL_ADI
            if ayarlar["acik"].get(ad) is False:
                continue
            if mode == "passive" and not getattr(modul, "PASIF", False):
                continue
            if isimler and ad not in isimler:
                continue
            secilen.append(modul)
        secilen.sort(key=lambda m: (ayarlar["oncelik"].get(m.MODUL_ADI, int(getattr(m, "ONCELIK", 50))), m.MODUL_ADI))
        return secilen

    # ------------------------------------------------------------ yaşam döngüsü
    def baslat(self, scan_id: str) -> bool:
        gorev = self.gorevler.get(scan_id)
        if gorev and not gorev.done():
            return False
        self.gorevler[scan_id] = asyncio.create_task(self._calistir(scan_id))
        return True

    def iptal(self, scan_id: str) -> bool:
        gorev = self.gorevler.get(scan_id)
        if gorev and not gorev.done():
            gorev.cancel()
            return True
        return False

    def calisanlar(self) -> list[str]:
        return [sid for sid, g in self.gorevler.items() if not g.done()]

    async def _yayin(self, kanal: str, mesaj: dict):
        if self.ws is not None:
            try:
                await self.ws.yayinla(kanal, mesaj)
            except Exception:
                log.exception("WebSocket yayın hatası (%s)", kanal)

    def _sla_hesapla(self, oturum, tenant_id: str, severity: str):
        politika = (
            oturum.query(SlaPolicy)
            .filter(SlaPolicy.tenant_id == tenant_id, SlaPolicy.severity == severity)
            .first()
        )
        saat = politika.resolution_hours if politika else VARSAYILAN_SLA.get(severity, 168)
        return simdi() + timedelta(hours=int(saat))

    async def _calistir(self, scan_id: str):
        with self.fabrika() as oturum:
            tarama = oturum.get(Scan, scan_id)
            if not tarama or tarama.status != "pending":
                return
            tarama.status = "running"
            tarama.started_at = simdi()
            oturum.commit()
            tenant_id, target_id, hedef = tarama.tenant_id, tarama.target_id, tarama.hedef
            mode, isimler, created_by = tarama.mode, tarama.modules, tarama.created_by

        await self._yayin(f"scan:{scan_id}", {"tip": "tarama_durumu", "scan_id": scan_id, "durum": "running", "hedef": hedef})
        await self._yayin("system", {"tip": "tarama_basladi", "scan_id": scan_id, "hedef": hedef})

        son_durum = "completed"
        hata_metni = ""
        paylasim: dict = {}
        try:
            async with session_olustur(self.ayar) as http:
                with self.fabrika() as oturum:
                    moduller = self.modul_sec(oturum, tenant_id, mode or "standard", isimler)
                es_zamanli = asyncio.Semaphore(max(1, int(self.ayar.eszamanli_limit)))
                gorevler = [
                    asyncio.create_task(self._modul_calistir(scan_id, tenant_id, target_id, hedef, modul, http, paylasim, created_by, es_zamanli))
                    for modul in moduller
                ]
                if gorevler:
                    await asyncio.gather(*gorevler)
        except asyncio.CancelledError:
            son_durum = "cancelled"
            raise
        except Exception as exc:
            son_durum = "error"
            hata_metni = f"{type(exc).__name__}: {exc}"
            log.exception("Tarama beklenmedik şekilde durdu (%s)", scan_id)
        finally:
            try:
                with self.fabrika() as oturum:
                    tarama = oturum.get(Scan, scan_id)
                    if tarama:
                        tarama.status = son_durum
                        tarama.error = hata_metni
                        tarama.completed_at = simdi()
                        bulgu_sayisi = oturum.query(Finding).filter(Finding.scan_id == scan_id).count()
                        self._retest_sonuclandir(oturum, scan_id, tenant_id)
                        olay_yaz(
                            oturum, tenant_id,
                            "scan.completed" if son_durum == "completed" else "scan.error",
                            {"scan_id": scan_id, "hedef": hedef, "durum": son_durum, "bulgu_sayisi": bulgu_sayisi,
                             "hata": hata_metni},
                        )
                        oturum.add(Notification(
                            user_id=created_by, tenant_id=tenant_id, type="tarama",
                            message=f"Tarama {son_durum}: {hedef} ({bulgu_sayisi} bulgu)",
                        ))
                        denetim_yaz(
                            oturum, tenant_id=tenant_id, user_id=created_by, action="tarama_bitti",
                            entity_type="scan", entity_id=scan_id,
                            new={"durum": son_durum, "bulgu_sayisi": bulgu_sayisi, "hata": hata_metni},
                        )
                        oturum.commit()
            except Exception:
                log.exception("Tarama kapanış kaydı yazılamadı (%s)", scan_id)
            await self._yayin(f"scan:{scan_id}", {"tip": "tarama_durumu", "scan_id": scan_id, "durum": son_durum, "hata": hata_metni})
            await self._yayin("system", {"tip": "tarama_bitti", "scan_id": scan_id, "durum": son_durum})
            if created_by:
                await self._yayin(f"user:{created_by}", {"tip": "bildirim", "scan_id": scan_id, "durum": son_durum})
            self.gorevler.pop(scan_id, None)
            log.info("Tarama bitti: %s (%s)", son_durum, scan_id)

    def _retest_sonuclandir(self, oturum, scan_id: str, tenant_id: str):
        retestler = oturum.query(Retest).filter(Retest.scan_id == scan_id, Retest.status == "running").all()
        for retest in retestler:
            finding = oturum.get(Finding, retest.finding_id)
            retest.status = "completed"
            retest.completed_at = simdi()
            if not finding:
                retest.result = "not_found"
                continue
            yeni = (
                oturum.query(Finding)
                .filter(Finding.scan_id == scan_id, Finding.fingerprint_hash == finding.fingerprint_hash)
                .first()
            )
            if yeni:
                retest.result = "confirmed"
                retest.diff = {"onceki_durum": finding.status, "simdiki_durum": "onaylandi", "yeni_bulgu_id": yeni.id}
                finding.status = "onaylandi"
            else:
                retest.result = "not_found"
                retest.diff = {"onceki_durum": finding.status, "simdiki_durum": "inceleniyor", "aciklama": "bulgu yeni taramada görülmedi"}
                finding.status = "inceleniyor"
                oturum.add(Notification(
                    user_id=None, tenant_id=tenant_id, type="retest",
                    message=f"Retest sonucu bulgu doğrulanamadı; incelemeye alındı: {finding.title}",
                ))
            olay_yaz(oturum, tenant_id, "retest.completed", {
                "retest_id": retest.id, "finding_id": retest.finding_id, "sonuc": retest.result, "scan_id": scan_id,
            })

    async def _modul_calistir(self, scan_id: str, tenant_id: str, target_id, hedef: str, modul,
                              http, paylasim: dict, created_by=None, es_zamanli=None):
        if es_zamanli is not None:
            await es_zamanli.acquire()
        try:
            return await self._modul_calistir_ic(scan_id, tenant_id, target_id, hedef, modul, http, paylasim, created_by)
        finally:
            if es_zamanli is not None:
                es_zamanli.release()

    async def _modul_calistir_ic(self, scan_id: str, tenant_id: str, target_id, hedef: str, modul,
                                 http, paylasim: dict, created_by=None):
        ad = modul.MODUL_ADI
        with self.fabrika() as oturum:
            zaman = ScanTimeline(scan_id=scan_id, module=ad, step="çalışıyor", status="running")
            oturum.add(zaman)
            oturum.commit()
            zaman_id = zaman.id
        await self._yayin(f"scan:{scan_id}", {"tip": "modul_basladi", "scan_id": scan_id, "modul": ad})
        baglam = Baglam(self.ayar, hedef, http, scan_id, paylasim=paylasim)
        baglam.modul = ad
        bas = time.monotonic()
        durum = "completed"
        hata = ""
        try:
            await asyncio.wait_for(modul.calistir(hedef, baglam), timeout=self.ayar.modul_zaman_asimi)
        except asyncio.TimeoutError:
            durum = "timeout"
            hata = f"{self.ayar.modul_zaman_asimi:g} sn zaman aşımı"
        except asyncio.CancelledError:
            durum = "cancelled"
            hata = "iptal edildi"
            self._zaman_guncelle(zaman_id, durum, 0, hata)
            raise
        except Exception as exc:
            durum = "error"
            hata = f"{type(exc).__name__}: {exc}"
            log.exception("Modül hatası: %s -> %s", ad, hedef)

        kaydedilen = 0
        yeni_bulgular: list[dict] = []
        if baglam.bulgular:
            try:
                kaydedilen, yeni_bulgular = self._bulgulari_kaydet(
                    scan_id, tenant_id, target_id, hedef, ad, baglam.bulgular, created_by
                )
            except Exception as exc:
                log.exception("Bulgular kaydedilemedi (%s)", ad)
                durum = "error"
                hata = f"bulgu kaydı hatası: {exc}"
        sure_ms = int((time.monotonic() - bas) * 1000)
        self._zaman_guncelle(zaman_id, durum, kaydedilen, hata)
        for bulgu in yeni_bulgular:
            mesaj = {"tip": "bulgu", **bulgu, "scan_id": scan_id}
            await self._yayin(f"scan:{scan_id}", mesaj)
            await self._yayin("system", mesaj)
        await self._yayin(f"scan:{scan_id}", {
            "tip": "modul_bitti", "scan_id": scan_id, "modul": ad, "durum": durum,
            "bulgu": kaydedilen, "sure_ms": sure_ms, "hata": hata,
        })

    def _zaman_guncelle(self, zaman_id: str, durum: str, bulgu: int, hata: str):
        try:
            with self.fabrika() as oturum:
                kayit = oturum.get(ScanTimeline, zaman_id)
                if kayit:
                    kayit.status = durum
                    kayit.finding_count = bulgu
                    kayit.error = hata
                    kayit.finished_at = simdi()
                    oturum.commit()
        except Exception:
            log.exception("Zaman çizelgesi güncellenemedi")

    def _bulgulari_kaydet(self, scan_id: str, tenant_id: str, target_id, hedef: str, modul_adi: str,
                          bulgular: list[dict], created_by=None):
        host = (urlsplit(hedef).hostname or hedef).lower()
        yeni_liste: list[dict] = []
        with self.fabrika() as oturum:
            for bulgu in bulgular:
                parmak = hashlib.sha256(f"{tenant_id}|{modul_adi}|{host}|{bulgu['title']}".encode("utf-8")).hexdigest()
                var = (
                    oturum.query(Finding)
                    .filter(Finding.fingerprint_hash == parmak, Finding.scan_id == scan_id)
                    .first()
                )
                if var:
                    continue
                kayit = Finding(
                    tenant_id=tenant_id, scan_id=scan_id, target_id=target_id,
                    hedef=bulgu.get("url") or hedef, module=modul_adi, title=bulgu["title"],
                    description=bulgu.get("description", ""), evidence_text=bulgu.get("evidence_text", ""),
                    remediation=bulgu.get("remediation", ""), severity=bulgu["severity"],
                    cvss_score=bulgu.get("cvss_score"), cvss_vector=bulgu.get("cvss_vector", ""),
                    cwe=bulgu.get("cwe", ""), owasp=bulgu.get("owasp", ""), mitre=bulgu.get("mitre", ""),
                    fingerprint_hash=parmak, status="yeni",
                    sla_deadline=self._sla_hesapla(oturum, tenant_id, bulgu["severity"]),
                )
                oturum.add(kayit)
                oturum.flush()
                kanit_ekle(oturum, kayit.id, bulgu.get("veri") or {"baslik": kayit.title, "kanit": kayit.evidence_text},
                           tip="output")
                olay_yaz(oturum, tenant_id, "finding.created", {
                    "finding_id": kayit.id, "scan_id": scan_id, "title": kayit.title,
                    "severity": kayit.severity, "hedef": kayit.hedef, "module": modul_adi,
                })
                if bulgu["severity"] in ("critical", "high"):
                    oturum.add(Notification(
                        user_id=created_by, tenant_id=tenant_id, type="kritik_bulgu",
                        message=f"{bulgu['severity']}: {kayit.title} ({host})",
                    ))
                yeni_liste.append({
                    "id": kayit.id, "baslik": kayit.title, "onem": kayit.severity,
                    "modul": modul_adi, "hedef": kayit.hedef,
                })
            oturum.commit()
        return len(yeni_liste), yeni_liste
