# -*- coding: utf-8 -*-
"""Kimlik doğrulama, izinler, JWT, 2FA, API anahtarları ve şifreleme yardımcıları."""
from __future__ import annotations

import base64
import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
import pyotp
from cryptography.fernet import Fernet, InvalidToken

ALGORITMA = "HS256"
API_ONEKI = "vk_"

# Rol -> izin kümesi. "admin" tüm izinlere sahiptir.
IZINLER = {
    "viewer": {"read"},
    "test_expert": {"read", "scan", "finding_write", "retest", "report"},
    "tenant_admin": {"read", "scan", "finding_write", "retest", "report", "manage", "users", "audit", "settings"},
    "admin": {"read", "scan", "finding_write", "retest", "report", "manage", "users", "audit", "settings", "admin"},
}
ROLLER = tuple(IZINLER.keys())


class KimlikHatasi(Exception):
    pass


def yetki_var(rol: str, izin: str) -> bool:
    izinler = IZINLER.get(rol, set())
    if "admin" in izinler:
        return True
    return izin in izinler


# ------------------------------------------------------------------ şifreler

def sifre_hashle(sifre: str) -> str:
    return bcrypt.hashpw(sifre.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("ascii")


def sifre_dogrula(sifre: str, hash_metni: str) -> bool:
    try:
        return bcrypt.checkpw(sifre.encode("utf-8"), hash_metni.encode("ascii"))
    except (ValueError, TypeError):
        return False


def sifre_politikasi(sifre: str) -> str | None:
    """Kural ihlali varsa açıklama, uygunsa None döndürür."""
    if not sifre or len(sifre) < 8:
        return "Şifre en az 8 karakter olmalı"
    if len(sifre) > 128:
        return "Şifre en çok 128 karakter olabilir"
    if not any(k.isalpha() for k in sifre) or not any(k.isdigit() for k in sifre):
        return "Şifre en az bir harf ve bir rakam içermeli"
    if sifre.lower() in ("12345678", "password1", "sifre1234", "admin1234", "qwerty123"):
        return "Şifre çok yaygın; daha güçlü bir şifre seçin"
    return None


# ------------------------------------------------------------------ şifreleme

def _fernet(ayar) -> Fernet:
    anahtar = base64.urlsafe_b64encode(hashlib.sha256(ayar.gizli_anahtar.encode("utf-8")).digest())
    return Fernet(anahtar)


def sifrele(metin: str, ayar) -> str:
    return _fernet(ayar).encrypt(metin.encode("utf-8")).decode("ascii")


def coz(metin: str | None, ayar) -> str | None:
    if not metin:
        return None
    try:
        return _fernet(ayar).decrypt(metin.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


# ------------------------------------------------------------------ JWT

def _simdi() -> datetime:
    return datetime.now(timezone.utc)


def erisim_tokeni_uret(kullanici, ayar, oturum_jti: str | None = None) -> tuple[str, str]:
    jti = uuid.uuid4().hex
    simdi = _simdi()
    govde = {
        "sub": kullanici.id,
        "tid": kullanici.tenant_id,
        "rol": kullanici.role,
        "tip": "erisim",
        "jti": jti,
        "sid": oturum_jti,
        "iat": simdi,
        "exp": simdi + timedelta(minutes=ayar.erisim_dakika),
    }
    return jwt.encode(govde, ayar.gizli_anahtar, algorithm=ALGORITMA), jti


def yenileme_tokeni_uret(kullanici, ayar) -> tuple[str, str, datetime]:
    jti = uuid.uuid4().hex
    simdi = _simdi()
    bitis = simdi + timedelta(days=ayar.yenileme_gun)
    govde = {
        "sub": kullanici.id,
        "tid": kullanici.tenant_id,
        "tip": "yenileme",
        "jti": jti,
        "iat": simdi,
        "exp": bitis,
    }
    return jwt.encode(govde, ayar.gizli_anahtar, algorithm=ALGORITMA), jti, bitis.replace(tzinfo=None)


def token_coz(token: str, ayar, beklenen_tip: str | None = None) -> dict:
    try:
        govde = jwt.decode(token, ayar.gizli_anahtar, algorithms=[ALGORITMA])
    except jwt.ExpiredSignatureError:
        raise KimlikHatasi("Oturum süresi doldu")
    except jwt.InvalidTokenError:
        raise KimlikHatasi("Geçersiz token")
    if beklenen_tip and govde.get("tip") != beklenen_tip:
        raise KimlikHatasi("Yanlış token türü")
    return govde


# ------------------------------------------------------------------ 2FA

def totp_uret(ayar) -> tuple[str, str]:
    sir = pyotp.random_base32()
    return sir, sifrele(sir, ayar)


def totp_dogrula(sir: str, kod: str) -> bool:
    if not sir or not kod:
        return False
    try:
        return pyotp.TOTP(sir).verify(str(kod).strip().replace(" ", ""), valid_window=1)
    except Exception:
        return False


def totp_uri(eposta: str, sir: str) -> str:
    return pyotp.TOTP(sir).provisioning_uri(name=eposta, issuer_name="Vektor")


def yedek_kodlar_uret(adet: int = 8) -> tuple[list[str], list[str]]:
    kodlar = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(adet)]
    return kodlar, [sifre_hashle(k) for k in kodlar]


def yedek_kod_dogrula(kod: str, hash_listesi: list | None) -> tuple[bool, list]:
    """Doğruysa kodu listeden çıkarılmış yeni listeyle (True, yeni_liste) döndürür."""
    kalan = []
    bulundu = False
    for hash_metni in hash_listesi or []:
        if not bulundu and sifre_dogrula(kod.strip(), hash_metni):
            bulundu = True
            continue
        kalan.append(hash_metni)
    return bulundu, kalan


# ------------------------------------------------------------------ API anahtarları

def api_anahtari_uret() -> tuple[str, str, str]:
    ham = secrets.token_urlsafe(32)
    tam = f"{API_ONEKI}{ham}"
    onek = tam[:10]
    return tam, onek, sifre_hashle(tam)


def api_anahtari_dogrula(tam: str, hash_metni: str) -> bool:
    return sifre_dogrula(tam, hash_metni)


# ------------------------------------------------------------------ indirme tokenı

def indirme_tokeni_uret(rapor_id: str, ayar, saat: int = 24) -> str:
    simdi = _simdi()
    govde = {"rid": rapor_id, "tip": "indirme", "exp": simdi + timedelta(hours=saat), "iat": simdi}
    return jwt.encode(govde, ayar.gizli_anahtar, algorithm=ALGORITMA)
