# -*- coding: utf-8 -*-
"""İşlem uçları: taramalar, bulgular, kanıtlar, raporlar, bildirimler, webhook'lar, yönetim."""
from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import os
import uuid
from datetime import datetime, timedelta
from typing import Optional
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse, Response
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from . import guvenlik, rapor
from .api import (
    AktifKullanici,
    _kullanici_bul,
    aktif,
    db_oturum,
    hedef_json,
    iso,
    izin_gerek,
    kullanici_json,
)
from .db import (
    ApiKey,
    AuditLog,
    Comment,
    DeadLetter,
    Evidence,
    Finding,
    Notification,
    NotificationPref,
    Outbox,
    Project,
    Report,
    Retest,
    RetentionPolicy,
    Scan,
    ScanProfile,
    ScanTimeline,
    ScheduledScan,
    ScopeList,
    Setting,
    SlaPolicy,
    Target,
    User,
    Webhook,
    simdi,
)
from .denetim import denetim_yaz
from .guvenlik import yetki_var
from .kanit import kanit_ekle, zincir_dogrula
from .kapsam import HedefHatasi, dogrula, host_ayikla, kapsam_denetle
from .olay import imza_uret
from .rapor import rapor_icerigi, rapor_imza_dogrula, rapor_imzala, rapor_yaz, tarama_karsilastir

router = APIRouter()

GECERLI_DURUMLAR = ("yeni", "inceleniyor", "onaylandi", "yanlis_alarm", "cozuldu", "ertelendi", "istismar_edildi", "ele_gecirildi")
GECERLI_ONEMLER = ("critical", "high", "medium", "low", "info")
KAPALI_DURUMLAR = ("cozuldu", "yanlis_alarm")


# ------------------------------------------------------------------ yardımcılar

def tarama_json(s: Scan, bulgu_sayisi: int | None = None) -> dict:
    veri = {
        "id": s.id, "tenant_id": s.tenant_id, "project_id": s.project_id, "target_id": s.target_id,
        "profile_id": s.profile_id, "hedef": s.hedef, "mode": s.mode, "modules": s.modules,
        "status": s.status, "error": s.error, "created_by": s.created_by,
        "started_at": iso(s.started_at), "completed_at": iso(s.completed_at), "created_at": iso(s.created_at),
    }
    if bulgu_sayisi is not None:
        veri["bulgu_sayisi"] = bulgu_sayisi
    return veri


def bulgu_json(b: Finding, oturum: Session | None = None) -> dict:
    veri = {
        "id": b.id, "scan_id": b.scan_id, "target_id": b.target_id, "hedef": b.hedef, "module": b.module,
        "title": b.title, "description": b.description, "evidence_text": b.evidence_text,
        "remediation": b.remediation, "severity": b.severity, "cvss_score": b.cvss_score,
        "cvss_vector": b.cvss_vector, "cwe": b.cwe, "owasp": b.owasp, "mitre": b.mitre,
        "fingerprint_hash": b.fingerprint_hash, "status": b.status, "tags": b.tags or [],
        "sla_deadline": iso(b.sla_deadline), "version_no": b.version_no,
        "created_at": iso(b.created_at), "updated_at": iso(b.updated_at),
        "sla_ihlali": bool(b.sla_deadline and b.sla_deadline < simdi() and b.status not in KAPALI_DURUMLAR),
    }
    if oturum is not None:
        veri["kanit_sayisi"] = oturum.query(Evidence).filter(Evidence.finding_id == b.id).count()
    return veri


def rapor_json(r: Report) -> dict:
    return {"id": r.id, "scan_id": r.scan_id, "format": r.format, "hash": r.hash,
            "imzali": bool(r.signature),
            "imza_algoritmasi": "RSA-PSS-SHA256" if r.signature else None,
            "version_no": r.version_no, "created_at": iso(r.created_at), "expires_at": iso(r.expires_at)}


def _kapsam_girdileri(oturum: Session, tenant_id: str):
    kayitlar = oturum.query(ScopeList).filter(ScopeList.tenant_id == tenant_id).all()
    allow = [{"target_type": k.target_type, "value": k.value} for k in kayitlar if k.list_type == "allow"]
    deny = [{"target_type": k.target_type, "value": k.value} for k in kayitlar if k.list_type == "deny"]
    return allow, deny


async def _hedef_hazirla(oturum: Session, kullanici: AktifKullanici, hedef: Target, mode: str, ayar) -> str:
    if hedef.deleted_at or hedef.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Hedef bulunamadı")
    if hedef.scope_status == "out_of_scope":
        raise HTTPException(400, "Hedef kapsam dışı olarak işaretli")
    if hedef.type == "cidr":
        raise HTTPException(400, "CIDR hedefleri tek taramada kullanılamaz")
    ham = hedef.value if hedef.type == "url" else f"https://{hedef.value}/"
    try:
        url = await dogrula(ham, ayar.ozel_ag_izin)
    except HedefHatasi as hata:
        raise HTTPException(400, str(hata))
    host = host_ayikla(url)
    ip = None
    if host.replace(".", "").isdigit() or ":" in host:
        ip = host
    allow, deny = _kapsam_girdileri(oturum, kullanici.tenant_id)
    izinli, gerekce = kapsam_denetle(host, allow if mode != "passive" else [], deny, ip)
    if not izinli:
        raise HTTPException(403, f"Kapsam dışı: {gerekce}")
    return url


async def _tarama_olustur(oturum: Session, kullanici: AktifKullanici, hedef: Target, mode: str,
                          profile_id: str | None, modules: list | None, request: Request) -> Scan:
    ayar = request.app.state.ayar
    if mode not in ("passive", "standard"):
        raise HTTPException(400, "mode passive veya standard olmalı")
    url = await _hedef_hazirla(oturum, kullanici, hedef, mode, ayar)
    if profile_id:
        profil = oturum.get(ScanProfile, profile_id)
        if not profil or profil.tenant_id != kullanici.tenant_id:
            raise HTTPException(404, "Tarama profili bulunamadı")
        mode = profil.mode
        if not modules:
            modules = list(profil.modules or [])
    secili = list(dict.fromkeys(modules or []))
    if secili:
        from .moduller import modulleri_al
        gecerli = set(modulleri_al().keys())
        bilinmeyen = [m for m in secili if m not in gecerli]
        if bilinmeyen:
            raise HTTPException(400, f"Bilinmeyen modül: {', '.join(bilinmeyen)}")
    tarama = Scan(
        tenant_id=kullanici.tenant_id, project_id=hedef.project_id, target_id=hedef.id,
        profile_id=profile_id, hedef=url, mode=mode, modules=secili or None,
        status="pending", created_by=kullanici.id,
    )
    oturum.add(tarama)
    oturum.flush()
    return tarama


# ------------------------------------------------------------------ şemalar

class TaramaIstek(BaseModel):
    target_id: str
    mode: str = "standard"
    profile_id: Optional[str] = None
    modules: Optional[list[str]] = None


class BulguGuncelleIstek(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    tags: Optional[list[str]] = None
    description: Optional[str] = None
    remediation: Optional[str] = None


class TopluIstek(BaseModel):
    ids: list[str]
    status: Optional[str] = None
    severity: Optional[str] = None
    add_tags: list[str] = []
    remove_tags: list[str] = []


class YorumIstek(BaseModel):
    content: str


class RetestIstek(BaseModel):
    mode: Optional[str] = None
    scheduled_at: Optional[str] = None


class RaporIstek(BaseModel):
    scan_id: str
    format: str = "html"


class ZamanlanmisIstek(BaseModel):
    name: str = ""
    target_id: str
    profile_id: Optional[str] = None
    mode: str = "standard"
    interval_minutes: int = 1440
    enabled: bool = True


class WebhookIstek(BaseModel):
    url: str
    events: list[str] = []
    secret: str = ""
    is_active: bool = True


class ApiKeyIstek(BaseModel):
    name: str = ""
    permissions: list[str] = ["read"]
    rate_limit: int = 1000
    expires_days: Optional[int] = None


class AyarIstek(BaseModel):
    value: object


class SlaIstek(BaseModel):
    severity: str
    resolution_hours: int


class RetentionIstek(BaseModel):
    data_type: str
    retention_days: int
    legal_hold_override: bool = True


class BildirimPrefIstek(BaseModel):
    event_type: str
    channel: str = "panel"
    enabled: bool = True


# ------------------------------------------------------------------ taramalar

@router.post("/api/scans", status_code=201)
async def tarama_baslat(istek: TaramaIstek, request: Request,
                        kullanici: AktifKullanici = Depends(izin_gerek("scan")),
                        oturum: Session = Depends(db_oturum)):
    hedef = oturum.get(Target, istek.target_id)
    if not hedef or hedef.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Hedef bulunamadı")
    tarama = await _tarama_olustur(oturum, kullanici, hedef, istek.mode, istek.profile_id, istek.modules, request)
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="tarama_baslat",
                entity_type="scan", entity_id=tarama.id,
                new={"hedef": tarama.hedef, "mode": tarama.mode, "modules": tarama.modules}, istek=request)
    oturum.commit()
    motor = request.app.state.motor
    motor.baslat(tarama.id)
    return tarama_json(tarama)


@router.get("/api/scans")
def taramalar(target_id: Optional[str] = None, status: Optional[str] = None, limit: int = 50, offset: int = 0,
              kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    sorgu = oturum.query(Scan).filter(Scan.tenant_id == kullanici.tenant_id)
    if target_id:
        sorgu = sorgu.filter(Scan.target_id == target_id)
    if status:
        sorgu = sorgu.filter(Scan.status == status)
    toplam = sorgu.count()
    kayitlar = sorgu.order_by(Scan.created_at.desc()).offset(max(0, offset)).limit(min(200, max(1, limit))).all()
    sayimlar = dict(
        oturum.query(Finding.scan_id, func.count(Finding.id))
        .filter(Finding.tenant_id == kullanici.tenant_id, Finding.scan_id.in_([s.id for s in kayitlar] or ["-"]))
        .group_by(Finding.scan_id).all()
    )
    return {"taramalar": [tarama_json(s, sayimlar.get(s.id, 0)) for s in kayitlar], "toplam": toplam}


@router.get("/api/scans/compare")
def tarama_karsilastir_ucu(a: str, b: str, kullanici: AktifKullanici = Depends(izin_gerek("read")),
                           oturum: Session = Depends(db_oturum)):
    for sid in (a, b):
        tarama = oturum.get(Scan, sid)
        if not tarama or tarama.tenant_id != kullanici.tenant_id:
            raise HTTPException(404, f"Tarama bulunamadı: {sid}")
    return tarama_karsilastir(oturum, a, b)


@router.get("/api/scans/{scan_id}")
def tarama_detay(scan_id: str, kullanici: AktifKullanici = Depends(izin_gerek("read")),
                 oturum: Session = Depends(db_oturum)):
    tarama = oturum.get(Scan, scan_id)
    if not tarama or tarama.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Tarama bulunamadı")
    sayi = oturum.query(Finding).filter(Finding.scan_id == scan_id).count()
    zaman = (
        oturum.query(ScanTimeline).filter(ScanTimeline.scan_id == scan_id)
        .order_by(ScanTimeline.started_at.asc()).all()
    )
    bulgular = (
        oturum.query(Finding).filter(Finding.scan_id == scan_id).order_by(Finding.created_at.asc()).all()
    )
    return {
        **tarama_json(tarama, sayi),
        "zaman_cizelgesi": [{
            "id": z.id, "modul": z.module, "step": z.step, "status": z.status, "finding_count": z.finding_count,
            "error": z.error, "started_at": iso(z.started_at), "finished_at": iso(z.finished_at),
        } for z in zaman],
        "bulgular": [bulgu_json(b, oturum) for b in bulgular],
    }


@router.get("/api/scans/{scan_id}/timeline")
def tarama_zaman(scan_id: str, kullanici: AktifKullanici = Depends(izin_gerek("read")),
                 oturum: Session = Depends(db_oturum)):
    tarama = oturum.get(Scan, scan_id)
    if not tarama or tarama.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Tarama bulunamadı")
    zaman = (
        oturum.query(ScanTimeline).filter(ScanTimeline.scan_id == scan_id)
        .order_by(ScanTimeline.started_at.asc()).all()
    )
    return {"scan_id": scan_id, "zaman_cizelgesi": [{
        "id": z.id, "modul": z.module, "status": z.status, "finding_count": z.finding_count,
        "error": z.error, "started_at": iso(z.started_at), "finished_at": iso(z.finished_at),
    } for z in zaman]}


@router.post("/api/scans/{scan_id}/cancel")
def tarama_iptal(scan_id: str, request: Request, kullanici: AktifKullanici = Depends(izin_gerek("scan")),
                 oturum: Session = Depends(db_oturum)):
    tarama = oturum.get(Scan, scan_id)
    if not tarama or tarama.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Tarama bulunamadı")
    motor = request.app.state.motor
    iptal = motor.iptal(scan_id)
    if not iptal:
        if tarama.status in ("pending", "running"):
            tarama.status = "cancelled" if tarama.status == "pending" else tarama.status
            tarama.completed_at = simdi()
            denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="tarama_iptal",
                        entity_type="scan", entity_id=scan_id, istek=request)
            oturum.commit()
        return {"durum": "calisan_tarama_yok", "status": tarama.status}
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="tarama_iptal",
                entity_type="scan", entity_id=scan_id, istek=request)
    oturum.commit()
    return {"durum": "iptal_istendi", "scan_id": scan_id}


# ------------------------------------------------------------------ bulgular

@router.get("/api/findings")
def bulgular(scan_id: Optional[str] = None, target_id: Optional[str] = None, severity: Optional[str] = None,
             status: Optional[str] = None, module: Optional[str] = None, q: Optional[str] = None,
             sla: Optional[str] = None, limit: int = 100, offset: int = 0,
             kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    sorgu = oturum.query(Finding).filter(Finding.tenant_id == kullanici.tenant_id, Finding.deleted_at.is_(None))
    if scan_id:
        sorgu = sorgu.filter(Finding.scan_id == scan_id)
    if target_id:
        sorgu = sorgu.filter(Finding.target_id == target_id)
    if severity:
        sorgu = sorgu.filter(Finding.severity == severity)
    if status:
        sorgu = sorgu.filter(Finding.status == status)
    if module:
        sorgu = sorgu.filter(Finding.module == module)
    if sla == "breach":
        sorgu = sorgu.filter(Finding.sla_deadline.isnot(None), Finding.sla_deadline < simdi(),
                             Finding.status.notin_(KAPALI_DURUMLAR))
    if q:
        desen = f"%{q.strip()}%"
        sorgu = sorgu.filter(Finding.title.ilike(desen) | Finding.hedef.ilike(desen) | Finding.description.ilike(desen))
    toplam = sorgu.count()
    kayitlar = sorgu.order_by(Finding.created_at.desc()).offset(max(0, offset)).limit(min(500, max(1, limit))).all()
    return {"bulgular": [bulgu_json(b, oturum) for b in kayitlar], "toplam": toplam}


@router.get("/api/findings/{bulgu_id}")
def bulgu_detay(bulgu_id: str, kullanici: AktifKullanici = Depends(izin_gerek("read")),
                oturum: Session = Depends(db_oturum)):
    b = oturum.get(Finding, bulgu_id)
    if not b or b.tenant_id != kullanici.tenant_id or b.deleted_at:
        raise HTTPException(404, "Bulgu bulunamadı")
    kanitlar = oturum.query(Evidence).filter(Evidence.finding_id == b.id).order_by(Evidence.created_at.asc()).all()
    yorumlar = oturum.query(Comment).filter(Comment.finding_id == b.id).order_by(Comment.created_at.asc()).all()
    retestler = oturum.query(Retest).filter(Retest.finding_id == b.id).order_by(Retest.created_at.desc()).all()
    iliskiler = oturum.execute(
        __import__("sqlalchemy").text(
            "SELECT from_finding_id, to_finding_id, relation_type FROM finding_relations "
            "WHERE from_finding_id = :fid OR to_finding_id = :fid"
        ), {"fid": b.id}
    ).all()
    return {
        **bulgu_json(b, oturum),
        "kanitlar": [{
            "id": k.id, "type": k.type, "data": k.data, "file_path": os.path.basename(k.file_path) if k.file_path else None,
            "hash": k.hash, "prev_hash": k.prev_hash, "legal_hold": bool(k.legal_hold),
            "manual_note": k.manual_note, "created_at": iso(k.created_at),
        } for k in kanitlar],
        "yorumlar": [{"id": y.id, "user_id": y.user_id, "content": y.content, "created_at": iso(y.created_at)} for y in yorumlar],
        "retestler": [{
            "id": r.id, "scan_id": r.scan_id, "status": r.status, "result": r.result, "diff": r.diff,
            "scheduled_at": iso(r.scheduled_at), "completed_at": iso(r.completed_at), "created_at": iso(r.created_at),
        } for r in retestler],
        "iliskiler": [{"from": a, "to": b_, "type": c} for a, b_, c in iliskiler],
    }


@router.patch("/api/findings/{bulgu_id}")
def bulgu_guncelle(bulgu_id: str, istek: BulguGuncelleIstek, request: Request,
                   kullanici: AktifKullanici = Depends(izin_gerek("finding_write")),
                   oturum: Session = Depends(db_oturum)):
    b = oturum.get(Finding, bulgu_id)
    if not b or b.tenant_id != kullanici.tenant_id or b.deleted_at:
        raise HTTPException(404, "Bulgu bulunamadı")
    eski = {"status": b.status, "severity": b.severity, "tags": b.tags or []}
    if istek.status is not None:
        if istek.status not in GECERLI_DURUMLAR:
            raise HTTPException(400, f"Geçersiz durum. Geçerli: {', '.join(GECERLI_DURUMLAR)}")
        b.status = istek.status
    if istek.severity is not None:
        if istek.severity not in GECERLI_ONEMLER:
            raise HTTPException(400, "Geçersiz önem seviyesi")
        b.severity = istek.severity
    if istek.tags is not None:
        b.tags = list(dict.fromkeys(t.strip() for t in istek.tags if t.strip()))
    if istek.description is not None:
        b.description = istek.description
    if istek.remediation is not None:
        b.remediation = istek.remediation
    b.version_no = (b.version_no or 1) + 1
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="bulgu_guncelle",
                entity_type="finding", entity_id=b.id, old=eski,
                new={"status": b.status, "severity": b.severity, "tags": b.tags or []}, istek=request)
    oturum.commit()
    return bulgu_json(b, oturum)


@router.post("/api/findings/bulk")
def bulgu_toplu(istek: TopluIstek, request: Request,
                kullanici: AktifKullanici = Depends(izin_gerek("finding_write")),
                oturum: Session = Depends(db_oturum)):
    if not istek.ids:
        raise HTTPException(400, "Bulgu seçilmedi")
    if istek.status is not None and istek.status not in GECERLI_DURUMLAR:
        raise HTTPException(400, "Geçersiz durum")
    if istek.severity is not None and istek.severity not in GECERLI_ONEMLER:
        raise HTTPException(400, "Geçersiz önem seviyesi")
    kayitlar = (
        oturum.query(Finding)
        .filter(Finding.id.in_(istek.ids[:500]), Finding.tenant_id == kullanici.tenant_id, Finding.deleted_at.is_(None))
        .all()
    )
    for b in kayitlar:
        if istek.status is not None:
            b.status = istek.status
        if istek.severity is not None:
            b.severity = istek.severity
        etiketler = list(b.tags or [])
        for t in istek.add_tags:
            if t.strip() and t.strip() not in etiketler:
                etiketler.append(t.strip())
        for t in istek.remove_tags:
            if t in etiketler:
                etiketler.remove(t)
        b.tags = etiketler
        b.version_no = (b.version_no or 1) + 1
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="bulgu_toplu",
                entity_type="finding", new={"sayi": len(kayitlar), "status": istek.status,
                                            "severity": istek.severity, "add_tags": istek.add_tags}, istek=request)
    oturum.commit()
    return {"guncellenen": len(kayitlar)}


@router.post("/api/findings/{bulgu_id}/comments", status_code=201)
def yorum_ekle(bulgu_id: str, istek: YorumIstek, request: Request,
               kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    b = oturum.get(Finding, bulgu_id)
    if not b or b.tenant_id != kullanici.tenant_id or b.deleted_at:
        raise HTTPException(404, "Bulgu bulunamadı")
    icerik = istek.content.strip()
    if not icerik:
        raise HTTPException(400, "Yorum boş olamaz")
    yorum = Comment(finding_id=b.id, user_id=kullanici.id, content=icerik[:5000])
    oturum.add(yorum)
    oturum.flush()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="yorum_ekle",
                entity_type="finding", entity_id=b.id, istek=request)
    oturum.commit()
    return {"id": yorum.id, "user_id": yorum.user_id, "content": yorum.content, "created_at": iso(yorum.created_at)}


@router.post("/api/findings/{bulgu_id}/retest", status_code=201)
async def retest_baslat(bulgu_id: str, request: Request, istek: RetestIstek | None = None,
                        kullanici: AktifKullanici = Depends(izin_gerek("retest")),
                        oturum: Session = Depends(db_oturum)):
    b = oturum.get(Finding, bulgu_id)
    if not b or b.tenant_id != kullanici.tenant_id or b.deleted_at:
        raise HTTPException(404, "Bulgu bulunamadı")
    if not b.target_id:
        raise HTTPException(400, "Bulgunun bağlı olduğu hedef yok; retest yapılamaz")
    hedef = oturum.get(Target, b.target_id)
    if not hedef:
        raise HTTPException(404, "Hedef bulunamadı")
    if istek and istek.scheduled_at:
        planlanan = _tarih_coz(istek.scheduled_at)
        if planlanan is None:
            raise HTTPException(400, "scheduled_at geçersiz tarih")
        if planlanan < simdi() - timedelta(seconds=60):
            raise HTTPException(400, "scheduled_at geçmiş bir tarih olamaz")
        planli = Retest(finding_id=b.id, scan_id=None, status="pending", scheduled_at=planlanan)
        oturum.add(planli)
        oturum.flush()
        denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="retest_planla",
                    entity_type="finding", entity_id=b.id, new={"retest_id": planli.id, "scheduled_at": iso(planlanan)}, istek=request)
        oturum.commit()
        return {"retest_id": planli.id, "scan_id": None, "status": planli.status, "modul": b.module,
                "scheduled_at": iso(planlanan)}
    mode = (istek.mode if istek and istek.mode else "standard")
    tarama = await _tarama_olustur(oturum, kullanici, hedef, mode, None, [b.module], request)
    retest = Retest(finding_id=b.id, scan_id=tarama.id, status="running", scheduled_at=simdi())
    oturum.add(retest)
    oturum.flush()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="retest_baslat",
                entity_type="finding", entity_id=b.id, new={"retest_id": retest.id, "scan_id": tarama.id}, istek=request)
    oturum.commit()
    request.app.state.motor.baslat(tarama.id)
    return {"retest_id": retest.id, "scan_id": tarama.id, "status": retest.status, "modul": b.module}


# ------------------------------------------------------------------ kanıtlar

@router.get("/api/findings/{bulgu_id}/evidence")
def kanit_listesi(bulgu_id: str, kullanici: AktifKullanici = Depends(izin_gerek("read")),
                  oturum: Session = Depends(db_oturum)):
    b = oturum.get(Finding, bulgu_id)
    if not b or b.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Bulgu bulunamadı")
    kayitlar = oturum.query(Evidence).filter(Evidence.finding_id == b.id).order_by(Evidence.created_at.asc()).all()
    return {"kanitlar": [{
        "id": k.id, "type": k.type, "data": k.data, "hash": k.hash, "prev_hash": k.prev_hash,
        "legal_hold": bool(k.legal_hold), "manual_note": k.manual_note, "created_at": iso(k.created_at),
    } for k in kayitlar]}


@router.post("/api/findings/{bulgu_id}/evidence", status_code=201)
async def kanit_yukle(bulgu_id: str, request: Request, note: str = Form(""), legal_hold: bool = Form(False),
                      file: UploadFile | None = File(None),
                      kullanici: AktifKullanici = Depends(izin_gerek("finding_write")),
                      oturum: Session = Depends(db_oturum)):
    b = oturum.get(Finding, bulgu_id)
    if not b or b.tenant_id != kullanici.tenant_id or b.deleted_at:
        raise HTTPException(404, "Bulgu bulunamadı")
    if not note.strip() and file is None:
        raise HTTPException(400, "Not veya dosya gerekli")
    dosya_yolu = None
    veri = {"not": note.strip()}
    if file is not None:
        icerik = await file.read(5 * 1024 * 1024 + 1)
        if len(icerik) > 5 * 1024 * 1024:
            raise HTTPException(400, "Dosya 5 MB sınırını aşıyor")
        ayar = request.app.state.ayar
        klasor = os.path.join(ayar.data_dir, "kanit", b.id)
        os.makedirs(klasor, exist_ok=True)
        guvenli_ad = os.path.basename(file.filename or "dosya")[:80] or "dosya"
        dosya_yolu = os.path.join(klasor, f"{uuid.uuid4().hex[:12]}-{guvenli_ad}")
        with open(dosya_yolu, "wb") as dosya:
            dosya.write(icerik)
        veri.update({"dosya": guvenli_ad, "boyut": len(icerik),
                     "icerik_turu": file.content_type or "application/octet-stream",
                     "dosya_hash": hashlib.sha256(icerik).hexdigest()})
    kanit = kanit_ekle(oturum, b.id, veri, tip="manual", manual_note=note.strip(), legal_hold=legal_hold,
                       file_path=dosya_yolu)
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="kanit_ekle",
                entity_type="evidence", entity_id=kanit.id, new={"finding_id": b.id}, istek=request)
    oturum.commit()
    return {"id": kanit.id, "hash": kanit.hash, "prev_hash": kanit.prev_hash, "type": kanit.type,
            "file_path": os.path.basename(dosya_yolu) if dosya_yolu else None}


@router.get("/api/evidence/verify")
def kanit_dogrula(finding_id: str, kullanici: AktifKullanici = Depends(izin_gerek("read")),
                  oturum: Session = Depends(db_oturum)):
    b = oturum.get(Finding, finding_id)
    if not b or b.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Bulgu bulunamadı")
    return {"finding_id": finding_id, **zincir_dogrula(oturum, finding_id)}


# ------------------------------------------------------------------ raporlar

@router.post("/api/reports", status_code=201)
def rapor_olustur(istek: RaporIstek, request: Request,
                  kullanici: AktifKullanici = Depends(izin_gerek("report")), oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    tarama = oturum.get(Scan, istek.scan_id)
    if not tarama or tarama.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Tarama bulunamadı")
    bicim = istek.format.lower()
    if bicim not in rapor.BICIMLER:
        raise HTTPException(400, "Desteklenen biçimler: " + ", ".join(rapor.BICIMLER))
    onceki = oturum.query(Report).filter(Report.scan_id == tarama.id, Report.format == bicim).count()
    try:
        icerik = rapor_icerigi(oturum, tarama.id, bicim)
    except ValueError as hata:
        raise HTTPException(400, str(hata))
    rapor_id = str(uuid.uuid4())
    yol, ozet = rapor_yaz(ayar, rapor_id, tarama.id, bicim, icerik)
    imza = rapor_imzala(ayar, ozet)
    kayit = Report(id=rapor_id, tenant_id=kullanici.tenant_id, scan_id=tarama.id, format=bicim,
                   file_path=yol, hash=ozet, signature=imza, version_no=onceki + 1, created_by=kullanici.id)
    oturum.add(kayit)
    oturum.flush()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="rapor_olustur",
                entity_type="report", entity_id=kayit.id, new={"scan_id": tarama.id, "format": bicim}, istek=request)
    oturum.commit()
    return rapor_json(kayit)


@router.get("/api/reports")
def raporlar(scan_id: Optional[str] = None, kullanici: AktifKullanici = Depends(izin_gerek("read")),
             oturum: Session = Depends(db_oturum)):
    sorgu = oturum.query(Report).filter(Report.tenant_id == kullanici.tenant_id, Report.deleted_at.is_(None))
    if scan_id:
        sorgu = sorgu.filter(Report.scan_id == scan_id)
    kayitlar = sorgu.order_by(Report.created_at.desc()).limit(200).all()
    return {"raporlar": [rapor_json(r) for r in kayitlar]}


def _rapor_yetki(request: Request, oturum: Session, rapor_id: str, token: str | None):
    ayar = request.app.state.ayar
    kayit = oturum.get(Report, rapor_id)
    if not kayit or kayit.deleted_at:
        raise HTTPException(404, "Rapor bulunamadı")
    if token:
        try:
            govde = guvenlik.token_coz(token, ayar, "indirme")
        except guvenlik.KimlikHatasi as hata:
            raise HTTPException(401, str(hata))
        if govde.get("rid") != rapor_id:
            raise HTTPException(403, "İndirme tokenı bu rapora ait değil")
        return kayit
    kullanici = _kullanici_bul(request, oturum)
    if not yetki_var(kullanici.role, "report") or kayit.tenant_id != kullanici.tenant_id:
        raise HTTPException(403, "Bu raporu indirme yetkiniz yok")
    return kayit


@router.get("/api/reports/{rapor_id}")
def rapor_detay(rapor_id: str, kullanici: AktifKullanici = Depends(izin_gerek("read")),
                oturum: Session = Depends(db_oturum)):
    kayit = oturum.get(Report, rapor_id)
    if not kayit or kayit.tenant_id != kullanici.tenant_id or kayit.deleted_at:
        raise HTTPException(404, "Rapor bulunamadı")
    return rapor_json(kayit)


@router.get("/api/reports/{rapor_id}/token")
def rapor_token(rapor_id: str, request: Request, kullanici: AktifKullanici = Depends(izin_gerek("report")),
                oturum: Session = Depends(db_oturum)):
    kayit = oturum.get(Report, rapor_id)
    if not kayit or kayit.tenant_id != kullanici.tenant_id or kayit.deleted_at:
        raise HTTPException(404, "Rapor bulunamadı")
    token = guvenlik.indirme_tokeni_uret(rapor_id, request.app.state.ayar, 24)
    return {"token": token, "url": f"/api/reports/{rapor_id}/download?token={token}", "gecerlilik_saat": 24}


@router.get("/api/reports/{rapor_id}/download")
def rapor_indir(rapor_id: str, request: Request, token: Optional[str] = None,
                oturum: Session = Depends(db_oturum)):
    kayit = _rapor_yetki(request, oturum, rapor_id, token)
    if not kayit.file_path or not os.path.exists(kayit.file_path):
        raise HTTPException(404, "Rapor dosyası bulunamadı")
    medya = rapor.BICIMLER.get(kayit.format, "application/octet-stream")
    return FileResponse(kayit.file_path, media_type=medya,
                        filename=f"vektor-rapor-{kayit.scan_id[:8]}-{kayit.id[:8]}.{kayit.format}")


@router.get("/api/reports/{rapor_id}/verify")
def rapor_dogrula(rapor_id: str, request: Request, kullanici: AktifKullanici = Depends(izin_gerek("read")),
                  oturum: Session = Depends(db_oturum)):
    kayit = oturum.get(Report, rapor_id)
    if not kayit or kayit.tenant_id != kullanici.tenant_id or kayit.deleted_at:
        raise HTTPException(404, "Rapor bulunamadı")
    if not kayit.file_path or not os.path.exists(kayit.file_path):
        return {"gecerli": False, "mesaj": "Dosya bulunamadı"}
    with open(kayit.file_path, "rb") as dosya:
        guncel = hashlib.sha256(dosya.read()).hexdigest()
    hash_gecerli = guncel == kayit.hash
    imza_gecerli = rapor_imza_dogrula(request.app.state.ayar, kayit.hash, kayit.signature or "") if kayit.signature else None
    return {"gecerli": bool(hash_gecerli and imza_gecerli is not False),
            "hash_gecerli": hash_gecerli, "imza_gecerli": imza_gecerli,
            "imza_algoritmasi": "RSA-PSS-SHA256" if kayit.signature else None,
            "beklenen": kayit.hash, "guncel": guncel}


# ------------------------------------------------------------------ zamanlanmış taramalar

@router.get("/api/scheduled-scans")
def zamanlanmislar(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    kayitlar = (
        oturum.query(ScheduledScan).filter(ScheduledScan.tenant_id == kullanici.tenant_id)
        .order_by(ScheduledScan.created_at.desc()).all()
    )
    return {"zamanlanmis": [{
        "id": z.id, "name": z.name, "target_id": z.target_id, "profile_id": z.profile_id, "mode": z.mode,
        "interval_minutes": z.interval_minutes, "enabled": bool(z.enabled),
        "next_run_at": iso(z.next_run_at), "last_run_at": iso(z.last_run_at), "created_at": iso(z.created_at),
    } for z in kayitlar]}


@router.post("/api/scheduled-scans", status_code=201)
def zamanlanmis_olustur(istek: ZamanlanmisIstek, request: Request,
                        kullanici: AktifKullanici = Depends(izin_gerek("scan")),
                        oturum: Session = Depends(db_oturum)):
    hedef = oturum.get(Target, istek.target_id)
    if not hedef or hedef.tenant_id != kullanici.tenant_id or hedef.deleted_at:
        raise HTTPException(404, "Hedef bulunamadı")
    if istek.mode not in ("passive", "standard"):
        raise HTTPException(400, "mode passive veya standard olmalı")
    if istek.interval_minutes < 5 or istek.interval_minutes > 60 * 24 * 90:
        raise HTTPException(400, "interval_minutes 5 ile 129600 arasında olmalı")
    if istek.profile_id:
        profil = oturum.get(ScanProfile, istek.profile_id)
        if not profil or profil.tenant_id != kullanici.tenant_id:
            raise HTTPException(404, "Profil bulunamadı")
    from datetime import timedelta
    kayit = ScheduledScan(
        tenant_id=kullanici.tenant_id, name=istek.name.strip() or f"{hedef.value} zamanlanmış tarama",
        target_id=hedef.id, profile_id=istek.profile_id, mode=istek.mode,
        interval_minutes=istek.interval_minutes, enabled=istek.enabled,
        next_run_at=simdi() + timedelta(minutes=istek.interval_minutes), created_by=kullanici.id,
    )
    oturum.add(kayit)
    oturum.flush()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="zamanlanmis_olustur",
                entity_type="scheduled_scan", entity_id=kayit.id, new={"target_id": hedef.id}, istek=request)
    oturum.commit()
    return {"id": kayit.id, "next_run_at": iso(kayit.next_run_at)}


@router.patch("/api/scheduled-scans/{kayit_id}")
def zamanlanmis_guncelle(kayit_id: str, istek: ZamanlanmisIstek, request: Request,
                         kullanici: AktifKullanici = Depends(izin_gerek("scan")),
                         oturum: Session = Depends(db_oturum)):
    kayit = oturum.get(ScheduledScan, kayit_id)
    if not kayit or kayit.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Zamanlanmış tarama bulunamadı")
    from datetime import timedelta
    if istek.interval_minutes < 5 or istek.interval_minutes > 60 * 24 * 90:
        raise HTTPException(400, "interval_minutes 5 ile 129600 arasında olmalı")
    if istek.target_id:
        hedef = oturum.get(Target, istek.target_id)
        if not hedef or hedef.tenant_id != kullanici.tenant_id:
            raise HTTPException(404, "Hedef bulunamadı")
        kayit.target_id = hedef.id
    kayit.name = istek.name.strip() or kayit.name
    kayit.mode = istek.mode
    kayit.interval_minutes = istek.interval_minutes
    kayit.enabled = istek.enabled
    kayit.next_run_at = simdi() + timedelta(minutes=istek.interval_minutes)
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="zamanlanmis_guncelle",
                entity_type="scheduled_scan", entity_id=kayit.id, istek=request)
    oturum.commit()
    return {"id": kayit.id, "enabled": kayit.enabled, "next_run_at": iso(kayit.next_run_at)}


@router.delete("/api/scheduled-scans/{kayit_id}")
def zamanlanmis_sil(kayit_id: str, request: Request, kullanici: AktifKullanici = Depends(izin_gerek("scan")),
                    oturum: Session = Depends(db_oturum)):
    kayit = oturum.get(ScheduledScan, kayit_id)
    if not kayit or kayit.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Zamanlanmış tarama bulunamadı")
    oturum.delete(kayit)
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="zamanlanmis_sil",
                entity_type="scheduled_scan", entity_id=kayit_id, istek=request)
    oturum.commit()
    return {"durum": "silindi"}


# ------------------------------------------------------------------ bildirimler

@router.get("/api/notifications")
def bildirimler(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    kayitlar = (
        oturum.query(Notification)
        .filter(Notification.tenant_id == kullanici.tenant_id,
                (Notification.user_id == kullanici.id) | (Notification.user_id.is_(None)))
        .order_by(Notification.created_at.desc()).limit(100).all()
    )
    return {"bildirimler": [{
        "id": n.id, "type": n.type, "message": n.message, "is_read": bool(n.is_read),
        "channel": n.channel, "created_at": iso(n.created_at),
    } for n in kayitlar]}


@router.post("/api/notifications/{bildirim_id}/read")
def bildirim_okundu(bildirim_id: str, kullanici: AktifKullanici = Depends(izin_gerek("read")),
                    oturum: Session = Depends(db_oturum)):
    n = oturum.get(Notification, bildirim_id)
    if not n or n.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Bildirim bulunamadı")
    n.is_read = True
    oturum.commit()
    return {"durum": "okundu"}


@router.post("/api/notifications/read-all")
def bildirimleri_oku(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    kayitlar = oturum.query(Notification).filter(
        Notification.tenant_id == kullanici.tenant_id, Notification.is_read == False  # noqa: E712
    ).all()
    for n in kayitlar:
        n.is_read = True
    oturum.commit()
    return {"okunan": len(kayitlar)}


@router.get("/api/notifications/prefs")
def bildirim_tercihleri(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    kayitlar = oturum.query(NotificationPref).filter(NotificationPref.user_id == kullanici.id).all()
    return {"tercihler": [{"id": p.id, "event_type": p.event_type, "channel": p.channel, "enabled": bool(p.enabled)}
                          for p in kayitlar]}


@router.put("/api/notifications/prefs")
def bildirim_tercihi_kaydet(istek: BildirimPrefIstek, kullanici: AktifKullanici = Depends(izin_gerek("read")),
                            oturum: Session = Depends(db_oturum)):
    kayit = oturum.query(NotificationPref).filter(
        NotificationPref.user_id == kullanici.id, NotificationPref.event_type == istek.event_type,
        NotificationPref.channel == istek.channel,
    ).first()
    if kayit:
        kayit.enabled = istek.enabled
    else:
        kayit = NotificationPref(user_id=kullanici.id, event_type=istek.event_type,
                                 channel=istek.channel, enabled=istek.enabled)
        oturum.add(kayit)
    oturum.commit()
    return {"event_type": kayit.event_type, "channel": kayit.channel, "enabled": bool(kayit.enabled)}


# ------------------------------------------------------------------ webhook'lar

@router.get("/api/webhooks")
def webhooklar(kullanici: AktifKullanici = Depends(izin_gerek("manage")), oturum: Session = Depends(db_oturum)):
    kayitlar = oturum.query(Webhook).filter(Webhook.tenant_id == kullanici.tenant_id).all()
    return {"webhooklar": [{"id": w.id, "url": w.url, "events": w.events or [], "is_active": bool(w.is_active),
                            "secret_maske": (w.secret[:4] + "…") if w.secret else "",
                            "created_at": iso(w.created_at)} for w in kayitlar]}


@router.post("/api/webhooks", status_code=201)
def webhook_olustur(istek: WebhookIstek, request: Request,
                    kullanici: AktifKullanici = Depends(izin_gerek("manage")),
                    oturum: Session = Depends(db_oturum)):
    url = istek.url.strip()
    if not (url.startswith("http://") or url.startswith("https://")):
        raise HTTPException(400, "Webhook adresi http:// veya https:// ile başlamalı")
    gizli = istek.secret.strip() or __import__("secrets").token_urlsafe(24)
    kayit = Webhook(tenant_id=kullanici.tenant_id, url=url, events=list(istek.events or []),
                    secret=gizli, is_active=istek.is_active)
    oturum.add(kayit)
    oturum.flush()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="webhook_olustur",
                entity_type="webhook", entity_id=kayit.id, new={"url": url}, istek=request)
    oturum.commit()
    return {"id": kayit.id, "url": kayit.url, "events": kayit.events, "secret": gizli, "is_active": kayit.is_active}


@router.delete("/api/webhooks/{webhook_id}")
def webhook_sil(webhook_id: str, request: Request, kullanici: AktifKullanici = Depends(izin_gerek("manage")),
                oturum: Session = Depends(db_oturum)):
    kayit = oturum.get(Webhook, webhook_id)
    if not kayit or kayit.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Webhook bulunamadı")
    oturum.delete(kayit)
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="webhook_sil",
                entity_type="webhook", entity_id=webhook_id, istek=request)
    oturum.commit()
    return {"durum": "silindi"}


@router.post("/api/webhooks/{webhook_id}/test")
async def webhook_test(webhook_id: str, kullanici: AktifKullanici = Depends(izin_gerek("manage")),
                       oturum: Session = Depends(db_oturum)):
    kayit = oturum.get(Webhook, webhook_id)
    if not kayit or kayit.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Webhook bulunamadı")
    import aiohttp
    govde = json.dumps({"event": "webhook.test", "created_at": iso(simdi()), "data": {"mesaj": "Vektör test"}}).encode()
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8), trust_env=False) as s:
            async with s.post(kayit.url, data=govde, headers={
                "Content-Type": "application/json", "X-Vektor-Event": "webhook.test",
                "X-Vektor-Signature": imza_uret(govde, kayit.secret or ""),
            }) as yanit:
                return {"basarili": 200 <= yanit.status < 300, "durum": yanit.status}
    except Exception as hata:
        return {"basarili": False, "hata": f"{type(hata).__name__}: {hata}"}


# ------------------------------------------------------------------ yönetim

def _tarih_coz(metin: str | None) -> datetime | None:
    if not metin:
        return None
    try:
        return datetime.fromisoformat(metin.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        raise HTTPException(400, f"Geçersiz tarih: {metin}")


def _audit_suzgec(oturum: Session, kullanici: AktifKullanici, action, user_id, entity_type, baslangic, bitis):
    sorgu = oturum.query(AuditLog).filter(AuditLog.tenant_id == kullanici.tenant_id)
    if action:
        sorgu = sorgu.filter(AuditLog.action == action)
    if user_id:
        sorgu = sorgu.filter(AuditLog.user_id == user_id)
    if entity_type:
        sorgu = sorgu.filter(AuditLog.entity_type == entity_type)
    t1, t2 = _tarih_coz(baslangic), _tarih_coz(bitis)
    if t1:
        sorgu = sorgu.filter(AuditLog.created_at >= t1)
    if t2:
        sorgu = sorgu.filter(AuditLog.created_at <= t2)
    return sorgu


@router.get("/api/admin/audit-logs")
def denetim_kayitlari(action: Optional[str] = None, user_id: Optional[str] = None,
                      entity_type: Optional[str] = None, date_from: Optional[str] = None,
                      date_to: Optional[str] = None, limit: int = 100, offset: int = 0,
                      kullanici: AktifKullanici = Depends(izin_gerek("audit")),
                      oturum: Session = Depends(db_oturum)):
    sorgu = _audit_suzgec(oturum, kullanici, action, user_id, entity_type, date_from, date_to)
    toplam = sorgu.count()
    kayitlar = sorgu.order_by(AuditLog.created_at.desc()).offset(max(0, offset)).limit(min(500, max(1, limit))).all()
    return {"toplam": toplam, "kayitlar": [{
        "id": a.id, "user_id": a.user_id, "action": a.action, "entity_type": a.entity_type,
        "entity_id": a.entity_id, "old_value": a.old_value, "new_value": a.new_value,
        "ip_address": a.ip_address, "user_agent": a.user_agent, "created_at": iso(a.created_at),
    } for a in kayitlar]}


@router.get("/api/admin/audit-logs/export")
def denetim_disa_aktar(format: str = "csv", action: Optional[str] = None, user_id: Optional[str] = None,
                       entity_type: Optional[str] = None, date_from: Optional[str] = None,
                       date_to: Optional[str] = None, kullanici: AktifKullanici = Depends(izin_gerek("audit")),
                       oturum: Session = Depends(db_oturum)):
    kayitlar = _audit_suzgec(oturum, kullanici, action, user_id, entity_type, date_from, date_to).order_by(
        AuditLog.created_at.desc()).limit(5000).all()
    satirlar = [{
        "id": a.id, "created_at": iso(a.created_at), "user_id": a.user_id, "action": a.action,
        "entity_type": a.entity_type, "entity_id": a.entity_id, "ip_address": a.ip_address,
        "old_value": json.dumps(a.old_value, ensure_ascii=False) if a.old_value is not None else "",
        "new_value": json.dumps(a.new_value, ensure_ascii=False) if a.new_value is not None else "",
    } for a in kayitlar]
    if format == "json":
        return Response(json.dumps(satirlar, ensure_ascii=False, indent=2), media_type="application/json",
                        headers={"Content-Disposition": "attachment; filename=denetim.json"})
    if format != "csv":
        raise HTTPException(400, "format csv veya json olmalı")
    tampon = io.StringIO()
    yazici = csv.DictWriter(tampon, fieldnames=list(satirlar[0].keys()) if satirlar else
                            ["id", "created_at", "user_id", "action", "entity_type", "entity_id", "ip_address",
                             "old_value", "new_value"])
    yazici.writeheader()
    yazici.writerows(satirlar)
    return Response(tampon.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=denetim.csv"})


@router.get("/api/admin/api-keys")
def api_anahtarlari(kullanici: AktifKullanici = Depends(izin_gerek("manage")), oturum: Session = Depends(db_oturum)):
    kayitlar = oturum.query(ApiKey).filter(ApiKey.tenant_id == kullanici.tenant_id).order_by(ApiKey.created_at.desc()).all()
    return {"anahtarlar": [{
        "id": k.id, "name": k.name, "key_prefix": k.key_prefix, "permissions": k.permissions or [],
        "rate_limit": k.rate_limit, "is_active": bool(k.is_active), "user_id": k.user_id,
        "created_at": iso(k.created_at), "expires_at": iso(k.expires_at),
    } for k in kayitlar]}


@router.post("/api/admin/api-keys", status_code=201)
def api_anahtari_olustur(istek: ApiKeyIstek, request: Request,
                         kullanici: AktifKullanici = Depends(izin_gerek("manage")),
                         oturum: Session = Depends(db_oturum)):
    from datetime import timedelta
    tam, onek, hash_metni = guvenlik.api_anahtari_uret()
    kayit = ApiKey(
        tenant_id=kullanici.tenant_id, user_id=kullanici.id, name=istek.name.strip()[:120],
        key_hash=hash_metni, key_prefix=onek, permissions=list(istek.permissions or []),
        rate_limit=max(1, int(istek.rate_limit)),
        expires_at=(simdi() + timedelta(days=istek.expires_days)) if istek.expires_days else None,
    )
    oturum.add(kayit)
    oturum.flush()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="api_anahtari_olustur",
                entity_type="api_key", entity_id=kayit.id, new={"name": kayit.name, "prefix": onek}, istek=request)
    oturum.commit()
    return {"id": kayit.id, "anahtar": tam, "key_prefix": onek, "name": kayit.name,
            "expires_at": iso(kayit.expires_at)}


@router.delete("/api/admin/api-keys/{anahtar_id}")
def api_anahtari_iptal(anahtar_id: str, request: Request,
                       kullanici: AktifKullanici = Depends(izin_gerek("manage")),
                       oturum: Session = Depends(db_oturum)):
    kayit = oturum.get(ApiKey, anahtar_id)
    if not kayit or kayit.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "API anahtarı bulunamadı")
    kayit.is_active = False
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="api_anahtari_iptal",
                entity_type="api_key", entity_id=kayit.id, istek=request)
    oturum.commit()
    return {"durum": "iptal_edildi"}


@router.get("/api/admin/settings")
def ayarlar(kullanici: AktifKullanici = Depends(izin_gerek("settings")), oturum: Session = Depends(db_oturum)):
    kayitlar = oturum.query(Setting).filter(Setting.tenant_id == kullanici.tenant_id).all()
    return {"ayarlar": {k.key: {"value": k.value, "version_no": k.version_no, "updated_at": iso(k.updated_at)}
                        for k in kayitlar}}


@router.put("/api/admin/settings/{anahtar}")
def ayar_kaydet(anahtar: str, istek: AyarIstek, request: Request,
                kullanici: AktifKullanici = Depends(izin_gerek("settings")), oturum: Session = Depends(db_oturum)):
    if not anahtar.replace("_", "").replace("-", "").isalnum():
        raise HTTPException(400, "Geçersiz ayar anahtarı")
    if anahtar == "moduller":
        deger = istek.value if isinstance(istek.value, dict) else {}
        from .moduller import modulleri_al
        gecerli = set(modulleri_al().keys())
        for ad in list((deger.get("acik") or {}).keys()) + list((deger.get("oncelik") or {}).keys()):
            if ad not in gecerli:
                raise HTTPException(400, f"Bilinmeyen modül: {ad}")
        for ad, acik in (deger.get("acik") or {}).items():
            if not isinstance(acik, bool):
                raise HTTPException(400, f"{ad} için acik true/false olmalı")
        for ad, oncelik in (deger.get("oncelik") or {}).items():
            if not isinstance(oncelik, int) or oncelik < 0 or oncelik > 1000:
                raise HTTPException(400, f"{ad} için oncelik 0-1000 arası sayı olmalı")
    eski = oturum.query(Setting).filter(Setting.tenant_id == kullanici.tenant_id, Setting.key == anahtar).first()
    eski_deger = eski.value if eski else None
    if eski:
        eski.value = istek.value
        eski.version_no = (eski.version_no or 1) + 1
    else:
        eski = Setting(tenant_id=kullanici.tenant_id, key=anahtar, value=istek.value)
        oturum.add(eski)
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="ayar_kaydet",
                entity_type="setting", entity_id=anahtar, old={"value": eski_deger}, new={"value": istek.value}, istek=request)
    oturum.commit()
    return {"key": anahtar, "value": eski.value, "version_no": eski.version_no}


@router.get("/api/admin/sla-policies")
def sla_politikalari(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    kayitlar = oturum.query(SlaPolicy).filter(SlaPolicy.tenant_id == kullanici.tenant_id).all()
    return {"politikalar": [{"id": s.id, "severity": s.severity, "resolution_hours": s.resolution_hours}
                            for s in kayitlar]}


@router.put("/api/admin/sla-policies")
def sla_politikasi_kaydet(istek: SlaIstek, request: Request,
                          kullanici: AktifKullanici = Depends(izin_gerek("settings")),
                          oturum: Session = Depends(db_oturum)):
    if istek.severity not in GECERLI_ONEMLER:
        raise HTTPException(400, "Geçersiz önem seviyesi")
    if istek.resolution_hours < 1 or istek.resolution_hours > 8760:
        raise HTTPException(400, "resolution_hours 1-8760 arası olmalı")
    kayit = oturum.query(SlaPolicy).filter(SlaPolicy.tenant_id == kullanici.tenant_id,
                                           SlaPolicy.severity == istek.severity).first()
    if kayit:
        kayit.resolution_hours = istek.resolution_hours
    else:
        kayit = SlaPolicy(tenant_id=kullanici.tenant_id, severity=istek.severity, resolution_hours=istek.resolution_hours)
        oturum.add(kayit)
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="sla_kaydet",
                entity_type="sla_policy", entity_id=kayit.id, new={"severity": istek.severity, "saat": istek.resolution_hours}, istek=request)
    oturum.commit()
    return {"severity": kayit.severity, "resolution_hours": kayit.resolution_hours}


@router.get("/api/admin/retention-policies")
def saklama_politikalari(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    kayitlar = oturum.query(RetentionPolicy).filter(RetentionPolicy.tenant_id == kullanici.tenant_id).all()
    return {"politikalar": [{"id": r.id, "data_type": r.data_type, "retention_days": r.retention_days,
                             "legal_hold_override": bool(r.legal_hold_override)} for r in kayitlar]}


@router.put("/api/admin/retention-policies")
def saklama_politikasi_kaydet(istek: RetentionIstek, request: Request,
                              kullanici: AktifKullanici = Depends(izin_gerek("settings")),
                              oturum: Session = Depends(db_oturum)):
    if istek.data_type not in ("evidence", "reports"):
        raise HTTPException(400, "data_type evidence veya reports olmalı")
    if istek.retention_days < 1 or istek.retention_days > 3650:
        raise HTTPException(400, "retention_days 1-3650 arası olmalı")
    kayit = oturum.query(RetentionPolicy).filter(RetentionPolicy.tenant_id == kullanici.tenant_id,
                                                 RetentionPolicy.data_type == istek.data_type).first()
    if kayit:
        kayit.retention_days = istek.retention_days
        kayit.legal_hold_override = istek.legal_hold_override
    else:
        kayit = RetentionPolicy(tenant_id=kullanici.tenant_id, data_type=istek.data_type,
                                retention_days=istek.retention_days, legal_hold_override=istek.legal_hold_override)
        oturum.add(kayit)
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="saklama_kaydet",
                entity_type="retention_policy", entity_id=kayit.id, istek=request)
    oturum.commit()
    return {"data_type": kayit.data_type, "retention_days": kayit.retention_days}


@router.get("/api/admin/dead-letters")
def olu_mektuplar(kullanici: AktifKullanici = Depends(izin_gerek("manage")), oturum: Session = Depends(db_oturum)):
    kayitlar = oturum.query(DeadLetter).order_by(DeadLetter.created_at.desc()).limit(100).all()
    return {"kayitlar": [{"id": d.id, "webhook_id": d.webhook_id, "error": d.error, "retry_count": d.retry_count,
                          "payload": d.payload, "created_at": iso(d.created_at)} for d in kayitlar]}


@router.get("/api/admin/modules-health")
def modul_sagligi(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    from .moduller import modulleri_al, modul_bilgisi
    satirlar = (
        oturum.query(ScanTimeline.module, ScanTimeline.status, func.count(ScanTimeline.id))
        .join(Scan, Scan.id == ScanTimeline.scan_id)
        .filter(Scan.tenant_id == kullanici.tenant_id)
        .group_by(ScanTimeline.module, ScanTimeline.status).all()
    )
    sureler = (
        oturum.query(ScanTimeline.module, ScanTimeline.started_at, ScanTimeline.finished_at)
        .join(Scan, Scan.id == ScanTimeline.scan_id)
        .filter(Scan.tenant_id == kullanici.tenant_id, ScanTimeline.finished_at.isnot(None))
        .all()
    )
    sure_toplam: dict[str, list[float]] = {}
    for modul, bas, bit in sureler:
        sure_toplam.setdefault(modul, []).append(max(0.0, (bit - bas).total_seconds()))
    son = (
        oturum.query(ScanTimeline.module, func.max(ScanTimeline.started_at))
        .join(Scan, Scan.id == ScanTimeline.scan_id)
        .filter(Scan.tenant_id == kullanici.tenant_id)
        .group_by(ScanTimeline.module).all()
    )
    son_harita = {modul: iso(tarih) for modul, tarih in son}
    veri = {}
    for modul, durum, sayi in satirlar:
        kayit = veri.setdefault(modul, {"modul": modul, "toplam": 0, "tamam": 0, "hata": 0,
                                        "zaman_asimi": 0, "iptal": 0, "son_calisma": son_harita.get(modul)})
        kayit["toplam"] += sayi
        if durum in kayit:
            kayit[durum] += sayi
    ayarlar = oturum.query(Setting).filter(Setting.tenant_id == kullanici.tenant_id, Setting.key == "moduller").first()
    ayar_deger = ayarlar.value if ayarlar and isinstance(ayarlar.value, dict) else {}
    for ad, modul in sorted(modulleri_al().items()):
        kayit = veri.setdefault(ad, {"modul": ad, "toplam": 0, "tamam": 0, "hata": 0, "zaman_asimi": 0,
                                     "iptal": 0, "son_calisma": None})
        kayit.update({k: v for k, v in modul_bilgisi(modul).items() if k not in ("ad",)})
        kayit["acik"] = (ayar_deger.get("acik") or {}).get(ad, True) is not False
        sureler_mod = sure_toplam.get(ad, [])
        kayit["ortalama_sure_ms"] = int(sum(sureler_mod) / len(sureler_mod) * 1000) if sureler_mod else None
        kayit["basari_orani"] = round(kayit["tamam"] / kayit["toplam"] * 100, 1) if kayit["toplam"] else None
    return {"moduller": list(veri.values())}


# ------------------------------------------------------------------ panel / sistem

@router.get("/api/modules")
def modul_listesi(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    from .moduller import modulleri_al, modul_bilgisi
    kayit = oturum.query(Setting).filter(Setting.tenant_id == kullanici.tenant_id, Setting.key == "moduller").first()
    deger = kayit.value if kayit and isinstance(kayit.value, dict) else {}
    acik_ayar = deger.get("acik") or {}
    oncelik_ayar = deger.get("oncelik") or {}
    liste = []
    for ad, modul in modulleri_al().items():
        bilgi = modul_bilgisi(modul)
        bilgi["oncelik"] = oncelik_ayar.get(ad, bilgi["oncelik"])
        bilgi["acik"] = acik_ayar.get(ad, True) is not False
        liste.append(bilgi)
    liste.sort(key=lambda x: (x["oncelik"], x["ad"]))
    return {"moduller": liste}


@router.get("/api/dashboard")
def panel(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    tid = kullanici.tenant_id
    simdi_ = simdi()
    onem_sayim = dict(
        oturum.query(Finding.severity, func.count(Finding.id))
        .filter(Finding.tenant_id == tid, Finding.deleted_at.is_(None), Finding.status.notin_(KAPALI_DURUMLAR))
        .group_by(Finding.severity).all()
    )
    durum_sayim = dict(
        oturum.query(Finding.status, func.count(Finding.id))
        .filter(Finding.tenant_id == tid, Finding.deleted_at.is_(None))
        .group_by(Finding.status).all()
    )
    tarama_durum = dict(
        oturum.query(Scan.status, func.count(Scan.id)).filter(Scan.tenant_id == tid).group_by(Scan.status).all()
    )
    sla_ihlali = (
        oturum.query(Finding)
        .filter(Finding.tenant_id == tid, Finding.deleted_at.is_(None), Finding.sla_deadline.isnot(None),
                 Finding.sla_deadline < simdi_, Finding.status.notin_(KAPALI_DURUMLAR))
        .count()
    )
    son_taramalar = oturum.query(Scan).filter(Scan.tenant_id == tid).order_by(Scan.created_at.desc()).limit(8).all()
    son_bulgular = (
        oturum.query(Finding).filter(Finding.tenant_id == tid, Finding.deleted_at.is_(None))
        .order_by(Finding.created_at.desc()).limit(8).all()
    )
    return {
        "sayaclar": {
            "proje": oturum.query(func.count(Project.id)).filter(Project.tenant_id == tid).scalar() or 0,
            "hedef": oturum.query(func.count(Target.id)).filter(Target.tenant_id == tid, Target.deleted_at.is_(None)).scalar() or 0,
            "tarama": oturum.query(func.count(Scan.id)).filter(Scan.tenant_id == tid).scalar() or 0,
            "acik_bulgu": sum(v for k, v in onem_sayim.items()),
            "sla_ihlali": sla_ihlali,
        },
        "onem": {k: onem_sayim.get(k, 0) for k in GECERLI_ONEMLER},
        "durum": durum_sayim,
        "tarama_durum": tarama_durum,
        "son_taramalar": [tarama_json(s) for s in son_taramalar],
        "son_bulgular": [bulgu_json(b) for b in son_bulgular],
    }


@router.get("/api/health")
def saglik_detay(request: Request, kullanici: AktifKullanici = Depends(izin_gerek("read")),
                 oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    bilesenler = {}
    try:
        oturum.execute(__import__("sqlalchemy").text("SELECT 1"))
        bilesenler["veritabani"] = {"durum": "ok", "tur": oturum.get_bind().dialect.name}
    except Exception as hata:
        bilesenler["veritabani"] = {"durum": "hata", "mesaj": str(hata)}
    motor = request.app.state.motor
    bilesenler["tarama_motoru"] = {"durum": "ok", "calisan_taramalar": len(motor.calisanlar())}
    bilesenler["websocket"] = {"durum": "ok", "bagli": request.app.state.ws.bagli_sayisi() if request.app.state.ws else 0}
    bilesenler["rapor_dizini"] = {"durum": "ok" if os.path.isdir(ayar.rapor_dizini) else "yok", "yol": ayar.rapor_dizini}
    bilesenler["proxy"] = {"durum": "ok", "etkin": bool(ayar.etkin_proxy)}
    from .moduller import eklenti_sayisi, modulleri_al
    bilesenler["moduller"] = {"durum": "ok", "sayi": len(modulleri_al()), "eklenti": eklenti_sayisi()}
    bilesenler["bildirim_kanallari"] = {"durum": "ok", "eposta": bool(ayar.email_etkin), "telegram": bool(ayar.telegram_etkin)}
    bilesenler["ai_analisti"] = {"durum": "ok", "etkin": bool(ayar.ai_etkin), "model": ayar.ai_model if ayar.ai_etkin else None}
    genel = "ok" if all(b["durum"] == "ok" for b in bilesenler.values() if "durum" in b) else "bozuk"
    return {"durum": genel, "bilesenler": bilesenler}
