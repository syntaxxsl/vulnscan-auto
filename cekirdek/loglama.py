# -*- coding: utf-8 -*-
"""Yapılandırılmış (JSON satırı) loglama."""
from __future__ import annotations

import json
import logging
import sys
import time


class JsonBicim(logging.Formatter):
    def format(self, record):
        veri = {
            "zaman": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)),
            "seviye": record.levelname,
            "kaynak": record.name,
            "mesaj": record.getMessage(),
        }
        for alan in ("modul", "hedef", "tarama_id"):
            deger = getattr(record, alan, None)
            if deger is not None:
                veri[alan] = deger
        if record.exc_info:
            veri["hata"] = self.formatException(record.exc_info)
        return json.dumps(veri, ensure_ascii=False)


def kayit_kur(seviye=None):
    kok = logging.getLogger("vulnscan")
    if not kok.handlers:
        isleyici = logging.StreamHandler(sys.stdout)
        isleyici.setFormatter(JsonBicim())
        kok.addHandler(isleyici)
    kok.setLevel((seviye or "INFO").upper())
    kok.propagate = False
    return kok


def logger_al(ad="genel"):
    return logging.getLogger(f"vulnscan.{ad}")
