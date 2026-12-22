# -*- coding: utf-8 -*-
"""Modül kayıt defteri: yerleşik modüller + eklenti klasöründen yüklenen modüller."""
from __future__ import annotations

import importlib
import importlib.util
import logging
import os
import pkgutil

MODULLER: dict = {}
log = logging.getLogger("vektor.moduller")


def _eklentileri_yukle(klasor: str):
    if not klasor or not os.path.isdir(klasor):
        return
    for dosya in sorted(os.listdir(klasor)):
        if not dosya.endswith(".py") or dosya.startswith("_"):
            continue
        yol = os.path.join(klasor, dosya)
        ad = f"vektor_eklenti_{dosya[:-3]}"
        try:
            spec = importlib.util.spec_from_file_location(ad, yol)
            if spec is None or spec.loader is None:
                continue
            modul = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(modul)
            modul_adi = getattr(modul, "MODUL_ADI", None)
            if not modul_adi or not hasattr(modul, "calistir"):
                log.warning("Eklenti geçersiz (MODUL_ADI veya calistir yok): %s", dosya)
                continue
            if modul_adi in MODULLER:
                log.warning("Eklenti adı zaten kayıtlı, atlandı: %s (%s)", modul_adi, dosya)
                continue
            MODULLER[modul_adi] = modul
            log.info("Eklenti yüklendi: %s (%s)", modul_adi, dosya)
        except Exception:
            log.exception("Eklenti yüklenemedi: %s", dosya)


def _yukle():
    if MODULLER:
        return MODULLER
    import vektor.moduller as paket
    for bilgi in pkgutil.iter_modules(paket.__path__):
        if bilgi.name.startswith("_") or bilgi.name == "base":
            continue
        modul = importlib.import_module(f"vektor.moduller.{bilgi.name}")
        ad = getattr(modul, "MODUL_ADI", None)
        if ad and hasattr(modul, "calistir"):
            MODULLER[ad] = modul
    klasor = (os.environ.get("VEKTOR_PLUGIN_DIR") or "").strip()
    if not klasor:
        kok = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        klasor = os.path.join(kok, "eklentiler")
    _eklentileri_yukle(klasor)
    return MODULLER


def modulleri_al() -> dict:
    return _yukle()


def eklenti_sayisi() -> int:
    return sum(1 for modul in modulleri_al().values() if getattr(modul, "__name__", "").startswith("vektor_eklenti_"))


def modul_bilgisi(modul) -> dict:
    return {
        "ad": modul.MODUL_ADI,
        "baslik": getattr(modul, "BASLIK", modul.MODUL_ADI),
        "kategori": getattr(modul, "KATEGORI", "genel"),
        "aciklama": getattr(modul, "ACIKLAMA", ""),
        "oncelik": int(getattr(modul, "ONCELIK", 50)),
        "pasif": bool(getattr(modul, "PASIF", False)),
        "kapsam_gerekli": bool(getattr(modul, "KAPSAM_GEREKLI", not getattr(modul, "PASIF", False))),
        "eklenti": getattr(modul, "__name__", "").startswith("vektor_eklenti_"),
    }
