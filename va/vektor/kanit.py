# -*- coding: utf-8 -*-
"""Kanıt hash zinciri: ekleme ve doğrulama."""
from __future__ import annotations

import hashlib
import json

from .db import Evidence

BASLANGIC_HASH = "0" * 64


def _ozet(prev_hash: str, tip: str, veri: dict, manual_note: str = "") -> str:
    govde = json.dumps(
        {"prev": prev_hash, "tip": tip, "data": veri or {}, "not": manual_note or ""},
        sort_keys=True, ensure_ascii=False, default=str,
    ).encode("utf-8")
    return hashlib.sha256(govde).hexdigest()


def kanit_ekle(oturum, finding_id: str, veri: dict | None, *, tip: str = "request_response",
               manual_note: str = "", legal_hold: bool = False, file_path: str | None = None) -> Evidence:
    son = (
        oturum.query(Evidence)
        .filter(Evidence.finding_id == finding_id)
        .order_by(Evidence.created_at.desc())
        .first()
    )
    prev = son.hash if son else BASLANGIC_HASH
    veri = veri or {}
    h = _ozet(prev, tip, veri, manual_note)
    kanit = Evidence(
        finding_id=finding_id, type=tip, data=veri, file_path=file_path,
        hash=h, prev_hash=prev, manual_note=manual_note or "", legal_hold=bool(legal_hold),
    )
    oturum.add(kanit)
    oturum.flush()
    return kanit


def zincir_dogrula(oturum, finding_id: str) -> dict:
    kayitlar = (
        oturum.query(Evidence)
        .filter(Evidence.finding_id == finding_id)
        .order_by(Evidence.created_at.asc(), Evidence.id.asc())
        .all()
    )
    if not kayitlar:
        return {"gecerli": True, "kanit_sayisi": 0, "kirik_id": None, "mesaj": "kanıt yok"}
    beklenen_prev = BASLANGIC_HASH
    for sira, kayit in enumerate(kayitlar, 1):
        if kayit.prev_hash != beklenen_prev:
            return {
                "gecerli": False, "kanit_sayisi": len(kayitlar), "kirik_id": kayit.id,
                "mesaj": f"{sira}. kanıtın önceki hash bağlantısı kopuk",
            }
        hesaplanan = _ozet(kayit.prev_hash, kayit.type, kayit.data or {}, kayit.manual_note or "")
        if hesaplanan != kayit.hash:
            return {
                "gecerli": False, "kanit_sayisi": len(kayitlar), "kirik_id": kayit.id,
                "mesaj": f"{sira}. kanıtın içeriği hash ile uyuşmuyor (değiştirilmiş olabilir)",
            }
        beklenen_prev = kayit.hash
    return {"gecerli": True, "kanit_sayisi": len(kayitlar), "kirik_id": None, "mesaj": "zincir bütün"}
