# -*- coding: utf-8 -*-
"""Modül kayıt defteri: moduller/ paketindeki modülleri yükler."""
from __future__ import annotations

import importlib
import pkgutil

from cekirdek.loglama import logger_al

MODULLER = {}
log = logger_al("kayit")


def modul_bilgisi(modul) -> dict:
    return {
        "ad": getattr(modul, "MODUL_ADI", modul.__name__),
        "kategori": getattr(modul, "KATEGORI", "genel"),
        "oncelik": int(getattr(modul, "ONCELIK", 50)),
        "aciklama": getattr(modul, "ACIKLAMA", ""),
    }


def modulleri_yukle():
    import moduller

    for _, ad, _ in pkgutil.iter_modules(moduller.__path__):
        if ad.startswith("_") or ad == "payloadlar":
            continue
        try:
            m = importlib.import_module(f"moduller.{ad}")
        except Exception as hata:
            log.exception("Modül içe aktarılamadı: %s (%s)", ad, hata)
            continue
        if hasattr(m, "calistir") and hasattr(m, "MODUL_ADI"):
            if m.MODUL_ADI in MODULLER:
                log.warning("Yinelenen modül adı atlandı: %s", m.MODUL_ADI)
                continue
            MODULLER[m.MODUL_ADI] = m
        else:
            log.debug("Modül arayüzüne uymayan dosya atlandı: %s", ad)
    return MODULLER


modulleri_yukle()
