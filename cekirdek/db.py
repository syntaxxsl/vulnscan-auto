# -*- coding: utf-8 -*-
"""SQLite katmanı: WAL modu, yazma kilidi, şema göçü ve sorgular."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time

DB_YOLU = os.environ.get("DB_PATH", "tarama.db")
_kilit = threading.RLock()

TABLOLAR = """
CREATE TABLE IF NOT EXISTS taramalar(
    id TEXT PRIMARY KEY, aktor TEXT, hedefler TEXT, baslangic TEXT, bitis TEXT,
    durum TEXT, hata TEXT);
CREATE TABLE IF NOT EXISTS sonuclar(
    id INTEGER PRIMARY KEY AUTOINCREMENT, tarama_id TEXT, hedef TEXT, url TEXT,
    modul TEXT, kategori TEXT, tip TEXT, bulgu TEXT, kanit TEXT, onem TEXT, zaman TEXT);
CREATE TABLE IF NOT EXISTS modul_durumlari(
    id INTEGER PRIMARY KEY AUTOINCREMENT, tarama_id TEXT, hedef TEXT, modul TEXT,
    durum TEXT, mesaj TEXT, sure_ms INTEGER, zaman TEXT);
CREATE TABLE IF NOT EXISTS audit(
    id INTEGER PRIMARY KEY AUTOINCREMENT, aktor TEXT, islem TEXT, detay TEXT, zaman TEXT);
"""


def db_ayarla(yol):
    global DB_YOLU
    DB_YOLU = yol
    return DB_YOLU


def _simdi():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _baglan():
    con = sqlite3.connect(DB_YOLU, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout=15000")
    return con


def _kolon_var(con, tablo, kolon):
    return any(s["name"] == kolon for s in con.execute(f"PRAGMA table_info({tablo})").fetchall())


def _kolon_ekle(con, tablo, kolon, tanim):
    if not _kolon_var(con, tablo, kolon):
        con.execute(f"ALTER TABLE {tablo} ADD COLUMN {kolon} {tanim}")
        return True
    return False


def db_init(yol=None):
    if yol:
        db_ayarla(yol)
    klasor = os.path.dirname(os.path.abspath(DB_YOLU))
    if klasor:
        os.makedirs(klasor, exist_ok=True)
    with _kilit:
        con = _baglan()
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=NORMAL")
            con.executescript(TABLOLAR)
            yeni_tip = _kolon_ekle(con, "sonuclar", "tarama_id", "TEXT")
            _kolon_ekle(con, "sonuclar", "url", "TEXT")
            yeni_tip = _kolon_ekle(con, "sonuclar", "tip", "TEXT") or yeni_tip
            if yeni_tip:
                con.execute("UPDATE sonuclar SET tip='bulgu' WHERE tip IS NULL")
            if _kolon_ekle(con, "audit", "aktor", "TEXT"):
                con.execute("UPDATE audit SET aktor='eski' WHERE aktor IS NULL")
            con.commit()
        finally:
            con.close()


def _yaz(sql, params):
    with _kilit:
        con = _baglan()
        try:
            imlec = con.execute(sql, params)
            con.commit()
            return imlec.lastrowid
        finally:
            con.close()


def _oku(sql, params=()):
    with _kilit:
        con = _baglan()
        try:
            return [dict(s) for s in con.execute(sql, params).fetchall()]
        finally:
            con.close()


def db_yaz(hedef, modul, kategori, bulgu, kanit="", onem="bilgi", tip="bulgu", tarama_id="", url=""):
    return _yaz(
        "INSERT INTO sonuclar(tarama_id, hedef, url, modul, kategori, tip, bulgu, kanit, onem, zaman)"
        " VALUES(?,?,?,?,?,?,?,?,?,?)",
        (tarama_id, hedef, url or hedef, modul, kategori, tip, bulgu, kanit, onem, _simdi()),
    )


def db_tarama_baslat(tarama_id, aktor, hedefler):
    hedef_metni = json.dumps(list(hedefler), ensure_ascii=False)
    _yaz(
        "INSERT INTO taramalar(id, aktor, hedefler, baslangic, durum) VALUES(?,?,?,?,?)",
        (tarama_id, aktor, hedef_metni, _simdi(), "calisiyor"),
    )


def db_tarama_bitir(tarama_id, durum, hata=""):
    _yaz("UPDATE taramalar SET bitis=?, durum=?, hata=? WHERE id=?", (_simdi(), durum, hata, tarama_id))


def db_modul_durumu(tarama_id, hedef, modul, durum, mesaj="", sure_ms=0):
    _yaz(
        "INSERT INTO modul_durumlari(tarama_id, hedef, modul, durum, mesaj, sure_ms, zaman) VALUES(?,?,?,?,?,?,?)",
        (tarama_id, hedef, modul, durum, mesaj[:1000], int(sure_ms), _simdi()),
    )


def db_modul_durumlari(tarama_id=None, limit=500):
    if tarama_id:
        return _oku("SELECT * FROM modul_durumlari WHERE tarama_id=? ORDER BY id DESC LIMIT ?", (tarama_id, limit))
    return _oku("SELECT * FROM modul_durumlari ORDER BY id DESC LIMIT ?", (limit,))


def db_audit_yaz(aktor, islem, detay=""):
    return _yaz(
        "INSERT INTO audit(aktor, islem, detay, zaman) VALUES(?,?,?,?)",
        (aktor or "anonim", islem, str(detay)[:2000], _simdi()),
    )


def db_rapor(tarama_id=None, limit=None):
    if tarama_id:
        satirlar = _oku("SELECT * FROM sonuclar WHERE tarama_id=? ORDER BY id DESC", (tarama_id,))
    else:
        satirlar = _oku("SELECT * FROM sonuclar ORDER BY id DESC")
    if limit:
        return satirlar[:limit]
    return satirlar


def db_hedef_sonuclari(tarama_id, hedef):
    return _oku(
        "SELECT * FROM sonuclar WHERE tarama_id=? AND hedef=? ORDER BY id ASC", (tarama_id, hedef)
    )


def db_audit(limit=200):
    return _oku("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))


def db_taramalar(limit=50):
    satirlar = _oku("SELECT * FROM taramalar ORDER BY baslangic DESC LIMIT ?", (limit,))
    for satir in satirlar:
        try:
            satir["hedefler"] = json.loads(satir.get("hedefler") or "[]")
        except (ValueError, TypeError):
            satir["hedefler"] = []
        satir["bulgu_sayisi"] = len(_oku("SELECT id FROM sonuclar WHERE tarama_id=? AND tip='bulgu'", (satir["id"],)))
    return satirlar
