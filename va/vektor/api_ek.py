# -*- coding: utf-8 -*-
"""Ek uçlar: AI analizi, bulgu dışa aktarma (DefectDojo/Jira), rapor imza açık anahtarı."""
from __future__ import annotations

import csv
import io
import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .ai import analiz_et
from .api import AktifKullanici, db_oturum, izin_gerek
from .db import Evidence, Finding, simdi
from .rapor import genel_anahtar_pem

router = APIRouter()

DD_ONEM = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
JIRA_ONCELIK = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low", "info": "Lowest"}


class AIAnalizIstek(BaseModel):
    soru: str = ""


@router.post("/api/findings/{bulgu_id}/ai-analiz")
async def ai_analiz(bulgu_id: str, request: Request, istek: AIAnalizIstek | None = None,
                    kullanici: AktifKullanici = Depends(izin_gerek("read")),
                    oturum: Session = Depends(db_oturum)):
    bulgu = oturum.get(Finding, bulgu_id)
    if not bulgu or bulgu.tenant_id != kullanici.tenant_id or bulgu.deleted_at:
        raise HTTPException(404, "Bulgu bulunamadı")
    kanitlar = (
        oturum.query(Evidence).filter(Evidence.finding_id == bulgu.id).order_by(Evidence.created_at.asc()).all()
    )
    sonuc = await analiz_et(request.app.state.ayar, bulgu, kanitlar, istek.soru if istek else "")
    return {"finding_id": bulgu.id, **sonuc}


@router.get("/api/report-signing-key")
def rapor_imza_anahtari(request: Request, kullanici: AktifKullanici = Depends(izin_gerek("read"))):
    return {"algoritma": "RSA-PSS-SHA256", "acik_anahtar": genel_anahtar_pem(request.app.state.ayar)}


@router.get("/api/export/findings")
def bulgu_disa_aktar(format: str = "defectdojo", scan_id: Optional[str] = None, severity: Optional[str] = None,
                     status: Optional[str] = None,
                     kullanici: AktifKullanici = Depends(izin_gerek("read")),
                     oturum: Session = Depends(db_oturum)):
    bicim = (format or "defectdojo").lower()
    if bicim not in ("defectdojo", "jira"):
        raise HTTPException(400, "format defectdojo veya jira olmalı")
    sorgu = oturum.query(Finding).filter(Finding.tenant_id == kullanici.tenant_id, Finding.deleted_at.is_(None))
    if scan_id:
        sorgu = sorgu.filter(Finding.scan_id == scan_id)
    if severity:
        sorgu = sorgu.filter(Finding.severity == severity)
    if status:
        sorgu = sorgu.filter(Finding.status == status)
    kayitlar = sorgu.order_by(Finding.created_at.desc()).limit(5000).all()

    if bicim == "defectdojo":
        bulgular = []
        for b in kayitlar:
            cwe = None
            if b.cwe and b.cwe.upper().startswith("CWE-"):
                try:
                    cwe = int(b.cwe.split("-", 1)[1])
                except ValueError:
                    cwe = None
            aciklama = "\n".join(
                parca for parca in [
                    b.description,
                    f"Hedef: {b.hedef}",
                    f"Modül: {b.module}",
                    (f"Kanıt: {b.evidence_text}" if b.evidence_text else ""),
                ] if parca
            )
            bulgular.append({
                "title": b.title,
                "severity": DD_ONEM.get(b.severity, "Info"),
                "description": aciklama[:6000],
                "mitigation": b.remediation or "",
                "references": " ".join(x for x in [b.owasp, b.mitre] if x),
                "cwe": cwe,
                "cvssv3": b.cvss_vector or None,
                "cvss_score": b.cvss_score,
                "date": (b.created_at or simdi()).strftime("%Y-%m-%d"),
                "active": b.status not in ("cozuldu", "yanlis_alarm"),
                "verified": b.status == "onaylandi",
                "url": b.hedef,
                "unique_id_from_tool": b.fingerprint_hash,
                "tags": ["vektor", b.module, b.severity] + list(b.tags or []),
                "found_by": [b.module],
            })
        icerik = json.dumps({"findings": bulgular}, ensure_ascii=False, indent=2)
        return Response(icerik, media_type="application/json; charset=utf-8",
                        headers={"Content-Disposition": "attachment; filename=vektor-defectdojo.json"})

    alanlar = ["Summary", "Issue Type", "Priority", "Description", "Labels", "External Issue ID", "Target", "Module",
               "Severity", "CWE", "CVSS", "Remediation"]
    tampon = io.StringIO()
    yazici = csv.DictWriter(tampon, fieldnames=alanlar)
    yazici.writeheader()
    for b in kayitlar:
        aciklama = "\n".join(
            parca for parca in [b.description, f"Hedef: {b.hedef}", f"Modül: {b.module}",
                                (f"Kanıt:\n{b.evidence_text}" if b.evidence_text else "")] if parca
        )
        yazici.writerow({
            "Summary": b.title,
            "Issue Type": "Bug",
            "Priority": JIRA_ONCELIK.get(b.severity, "Lowest"),
            "Description": aciklama[:6000],
            "Labels": " ".join(["vektor", b.module, b.severity] + list(b.tags or [])),
            "External Issue ID": b.id,
            "Target": b.hedef,
            "Module": b.module,
            "Severity": b.severity,
            "CWE": b.cwe,
            "CVSS": b.cvss_score if b.cvss_score is not None else "",
            "Remediation": b.remediation or "",
        })
    return Response(tampon.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=vektor-jira.csv"})
