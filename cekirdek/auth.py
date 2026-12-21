# -*- coding: utf-8 -*-
"""Oturum çerezi (HMAC imzalı), API token doğrulaması."""
from __future__ import annotations

import base64
import hashlib
import hmac
import time

COOKIE_AD = "vs_oturum"


def _b64yaz(veri: bytes) -> str:
    return base64.urlsafe_b64encode(veri).decode("ascii").rstrip("=")


def _b64oku(metin: str) -> bytes:
    return base64.urlsafe_b64decode(metin + "=" * (-len(metin) % 4))


def _imza(veri: str, anahtar: str) -> str:
    return _b64yaz(hmac.new(anahtar.encode("utf-8"), veri.encode("ascii"), hashlib.sha256).digest())


def token_uret(kullanici: str, ayar, sure=None) -> str:
    sure = int(sure if sure is not None else ayar.oturum_suresi)
    govde = f"{kullanici}|{int(time.time()) + sure}"
    kod = _b64yaz(govde.encode("utf-8"))
    return f"{kod}.{_imza(kod, ayar.gizli_anahtar)}"


def token_dogrula(token: str, ayar):
    if not token or "." not in token:
        return None
    try:
        kod, imza = token.split(".", 1)
    except ValueError:
        return None
    beklenen = _imza(kod, ayar.gizli_anahtar)
    if not hmac.compare_digest(imza, beklenen):
        return None
    try:
        kullanici, bitis = _b64oku(kod).decode("utf-8").rsplit("|", 1)
        if int(bitis) < int(time.time()):
            return None
    except (ValueError, UnicodeDecodeError):
        return None
    return kullanici


def sifre_dogrula(kullanici: str, sifre: str, ayar) -> bool:
    k_esit = hmac.compare_digest(str(kullanici), str(ayar.admin_user))
    s_esit = hmac.compare_digest(str(sifre), str(ayar.admin_pass))
    return k_esit and s_esit


def istek_kimlik(request, ayar):
    """(kullanici, yontem) döndürür; doğrulanamazsa (None, None)."""
    token_baslik = request.headers.get("x-api-token", "")
    bearer = request.headers.get("authorization", "")
    if bearer.lower().startswith("bearer "):
        token_baslik = token_baslik or bearer[7:].strip()
    if token_baslik:
        if ayar.api_token and hmac.compare_digest(token_baslik, ayar.api_token):
            return "api", "token"
        return None, None
    cerez = request.cookies.get(COOKIE_AD) or request.query_params.get("token")
    kullanici = token_dogrula(cerez, ayar)
    if kullanici:
        return kullanici, "oturum"
    return None, None
