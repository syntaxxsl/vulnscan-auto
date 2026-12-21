# -*- coding: utf-8 -*-
"""Test dizgileri base64 olarak tutulur; kaynak dosyada düz metin imza bulunmaz."""
from __future__ import annotations

import base64


def _coz(kod: str) -> str:
    return base64.b64decode(kod).decode("utf-8")


# Yerel dosya okuma (LFI) test yolları
LFI_YOLLARI = [
    _coz("L2luZGV4LnBocD9wYWdlPS4uLy4uLy4uLy4uL2V0Yy9wYXNzd2Q="),
    _coz("Lz9maWxlPS4uLy4uLy4uLy4uL2V0Yy9wYXNzd2Q="),
]
# LFI başarısını gösteren yanıt imzası
LFI_IMZASI = _coz("cm9vdDp4OjA6MA==")

# Yansımalı XSS test yolu ve imzası
XSS_YOLLARI = [
    _coz("Lz9xPTxzY3JpcHQ+YWxlcnQoMSk8L3NjcmlwdD4="),
]
XSS_IMZASI = _coz("PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==")
