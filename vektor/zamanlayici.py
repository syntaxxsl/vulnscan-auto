# -*- coding: utf-8 -*-
"""Zamanlanmış tarama, saklama (retention) temizliği ve oturum temizliği döngüsü."""
from __future__ import annotations

import asyncio
import logging
import os
from datetime import timedelta
from urllib.parse import urlsplit

from .db import (
    ActiveSession,
    Evidence,
    Finding,
    Report,
    RetentionPolicy,
    Retest,
    Scan,
    ScheduledScan,
    ScopeList,
    Target,
    simdi,
)
from .denetim import denetim_yaz
from .kapsam import HedefHatasi, dogrula, host_ayikla, kapsam_denetle

log = logging.getLogger("vektor.zamanlayici")


class Zamanlayici:
    def __init__(self, ayar, fabrika, motor, aralik: float = 30.0):
        self.ayar = ayar
        self.fabrika = fabrika
        self.motor = motor
        self.aralik = aralik
        self._gorev = None
        self._dur = False
        self._son_temizlik = None

    def baslat(self):
        if self._gorev is None or self._gorev.done():
            self._dur = False
            self._gorev = asyncio.create_task(self._dongu())

    async def durdur(self):
        self._dur = True
        if self._gorev:
            self._gorev.cancel()
            try:
                await self._gorev
            except (asyncio.CancelledError, Exception):
                pass
            self._gorev = None

    async def _dongu(self):
        while not self._dur:
            try:
                await self.zamanlanmis_retestleri_calistir()
                await self.zamanlanmis_taramalari_calistir()
                if self._son_temizlik is None or (simdi() - self._son_temizlik).total_seconds() >= 3600:
                    self.temizlik()
                    self._son_temizlik = simdi()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Zamanlayıcı turunda hata")
            try:
                await asyncio.sleep(self.aralik)
            except asyncio.CancelledError:
                raise

    async def zamanlanmis_taramalari_calistir(self):
        an = simdi()
        baslatilacak: list[str] = []
        with self.fabrika() as oturum:
            due = (
                oturum.query(ScheduledScan)
                .filter(ScheduledScan.enabled == True, ScheduledScan.next_run_at.isnot(None),  # noqa: E712
                        ScheduledScan.next_run_at <= an)
                .limit(20).all()
            )
            for zamanli in due:
                hedef = oturum.get(Target, zamanli.target_id)
                if not hedef or hedef.deleted_at:
                    zamanli.next_run_at = an + timedelta(minutes=zamanli.interval_minutes)
                    continue
                ham = hedef.value if hedef.type == "url" else f"https://{hedef.value}/"
                try:
                    url = await dogrula(ham, self.ayar.ozel_ag_izin)
                except HedefHatasi as hata:
                    log.warning("Zamanlanmış tarama hedefi geçersiz (%s): %s", hedef.value, hata)
                    zamanli.next_run_at = an + timedelta(minutes=zamanli.interval_minutes)
                    continue
                kayitlar = oturum.query(ScopeList).filter(ScopeList.tenant_id == zamanli.tenant_id).all()
                allow = [{"target_type": k.target_type, "value": k.value} for k in kayitlar if k.list_type == "allow"]
                deny = [{"target_type": k.target_type, "value": k.value} for k in kayitlar if k.list_type == "deny"]
                host = host_ayikla(url)
                izinli, gerekce = kapsam_denetle(host, allow if zamanli.mode != "passive" else [], deny)
                if not izinli or hedef.scope_status == "out_of_scope":
                    log.warning("Zamanlanmış tarama kapsam dışı (%s): %s", hedef.value, gerekce)
                    zamanli.next_run_at = an + timedelta(minutes=zamanli.interval_minutes)
                    continue
                tarama = Scan(
                    tenant_id=zamanli.tenant_id, project_id=hedef.project_id, target_id=hedef.id,
                    profile_id=zamanli.profile_id, hedef=url, mode=zamanli.mode, status="pending",
                    created_by=zamanli.created_by,
                )
                oturum.add(tarama)
                oturum.flush()
                zamanli.last_run_at = an
                zamanli.next_run_at = an + timedelta(minutes=zamanli.interval_minutes)
                baslatilacak.append(tarama.id)
            oturum.commit()
        for scan_id in baslatilacak:
            self.motor.baslat(scan_id)
            log.info("Zamanlanmış tarama başlatıldı: %s", scan_id)

    async def zamanlanmis_retestleri_calistir(self):
        """Planlanan retestleri (status=pending, scheduled_at <= şimdi) taramaya çevirir."""
        an = simdi()
        baslatilacak: list[str] = []
        with self.fabrika() as oturum:
            due = (
                oturum.query(Retest)
                .filter(Retest.status == "pending", Retest.scheduled_at.isnot(None), Retest.scheduled_at <= an)
                .limit(20).all()
            )
            for retest in due:
                finding = oturum.get(Finding, retest.finding_id)
                if not finding or finding.deleted_at or not finding.target_id:
                    retest.status = "failed"
                    retest.completed_at = an
                    retest.diff = {"aciklama": "bulgu veya hedef bulunamadı"}
                    continue
                hedef = oturum.get(Target, finding.target_id)
                if not hedef or hedef.deleted_at:
                    retest.status = "failed"
                    retest.completed_at = an
                    retest.diff = {"aciklama": "hedef bulunamadı"}
                    continue
                ham = hedef.value if hedef.type == "url" else f"https://{hedef.value}/"
                try:
                    url = await dogrula(ham, self.ayar.ozel_ag_izin)
                except HedefHatasi as hata:
                    log.warning("Planlı retest hedefi geçersiz (%s): %s", hedef.value, hata)
                    retest.status = "failed"
                    retest.completed_at = an
                    retest.diff = {"aciklama": str(hata)}
                    continue
                kayitlar = oturum.query(ScopeList).filter(ScopeList.tenant_id == finding.tenant_id).all()
                allow = [{"target_type": k.target_type, "value": k.value} for k in kayitlar if k.list_type == "allow"]
                deny = [{"target_type": k.target_type, "value": k.value} for k in kayitlar if k.list_type == "deny"]
                host = host_ayikla(url)
                izinli, gerekce = kapsam_denetle(host, allow, deny)
                if not izinli or hedef.scope_status == "out_of_scope":
                    log.warning("Planlı retest kapsam dışı (%s): %s", hedef.value, gerekce)
                    retest.status = "failed"
                    retest.completed_at = an
                    retest.diff = {"aciklama": f"kapsam dışı: {gerekce}"}
                    continue
                tarama = Scan(
                    tenant_id=finding.tenant_id, project_id=hedef.project_id, target_id=hedef.id,
                    hedef=url, mode="standard", modules=[finding.module], status="pending", created_by=None,
                )
                oturum.add(tarama)
                oturum.flush()
                retest.status = "running"
                retest.scan_id = tarama.id
                retest.scheduled_at = an
                denetim_yaz(oturum, tenant_id=finding.tenant_id, user_id=None, action="planli_retest_baslat",
                            entity_type="finding", entity_id=finding.id,
                            new={"retest_id": retest.id, "scan_id": tarama.id, "modul": finding.module})
                baslatilacak.append(tarama.id)
            oturum.commit()
        for scan_id in baslatilacak:
            self.motor.baslat(scan_id)
            log.info("Planlı retest taraması başlatıldı: %s", scan_id)

    def temizlik(self):
        """Saklama süresi dolan kanıt ve raporları, süresi geçen oturumları temizler."""
        an = simdi()
        with self.fabrika() as oturum:
            oturum.query(ActiveSession).filter(ActiveSession.expires_at < an).delete(synchronize_session=False)
            politika_haritasi = {p.tenant_id + "|" + p.data_type: p for p in oturum.query(RetentionPolicy).all()}
            for (anahtar, politika) in politika_haritasi.items():
                tenant_id, veri_turu = anahtar.split("|", 1)
                sinir = an - timedelta(days=politika.retention_days)
                if veri_turu == "evidence":
                    sorgu = (
                        oturum.query(Evidence)
                        .join(Finding, Finding.id == Evidence.finding_id)
                        .filter(Finding.tenant_id == tenant_id, Evidence.created_at < sinir)
                    )
                    if politika.legal_hold_override:
                        sorgu = sorgu.filter(Evidence.legal_hold == False)  # noqa: E712
                    for kanit in sorgu.all():
                        if kanit.file_path and os.path.exists(kanit.file_path):
                            try:
                                os.remove(kanit.file_path)
                            except OSError as hata:
                                log.warning("Kanıt dosyası silinemedi: %s", hata)
                        if kanit.file_path and os.path.isdir(os.path.dirname(kanit.file_path)):
                            try:
                                os.rmdir(os.path.dirname(kanit.file_path))
                            except OSError:
                                pass
                        oturum.delete(kanit)
                elif veri_turu == "reports":
                    raporlar = oturum.query(Report).filter(Report.tenant_id == tenant_id, Report.created_at < sinir).all()
                    for kayit in raporlar:
                        if kayit.file_path and os.path.exists(kayit.file_path):
                            try:
                                os.remove(kayit.file_path)
                            except OSError as hata:
                                log.warning("Rapor dosyası silinemedi: %s", hata)
                        oturum.delete(kayit)
            oturum.commit()
