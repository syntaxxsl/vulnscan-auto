# -*- coding: utf-8 -*-
"""API temel parçaları: bağımlılıklar, kimlik doğrulama, kullanıcı, proje, hedef, kapsam, profil."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from . import guvenlik
from .db import (
    ActiveSession,
    ApiKey,
    AuditLog,
    NotificationPref,
    Project,
    ScopeList,
    Scan,
    ScanProfile,
    Target,
    User,
    simdi,
)
from .denetim import denetim_yaz
from .guvenlik import KimlikHatasi, yetki_var
from .kapsam import HedefHatasi, hedef_duzenle

router = APIRouter()

EPOSTA_DESENI = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Giriş denemesi koruması: aynı IP + e-posta için 5 dakikada 5 hatalı denemeden sonra geçici kilit.
GIRIS_DENEME_SINIRI = 5
GIRIS_DENEME_PENCERESI = 300.0
_giris_hatalari: dict[str, list[float]] = {}


def _giris_anahtari(request: Request, eposta: str) -> str:
    ip = request.client.host if request.client else "?"
    return f"{ip}|{eposta}"


def _giris_kilitli(anahtar: str) -> bool:
    an = time.monotonic()
    gecmis = [t for t in _giris_hatalari.get(anahtar, []) if an - t < GIRIS_DENEME_PENCERESI]
    if len(_giris_hatalari) > 2000:
        _giris_hatalari.clear()
    _giris_hatalari[anahtar] = gecmis
    return len(gecmis) >= GIRIS_DENEME_SINIRI


def _giris_hatasi_kaydet(anahtar: str):
    an = time.monotonic()
    gecmis = [t for t in _giris_hatalari.get(anahtar, []) if an - t < GIRIS_DENEME_PENCERESI]
    gecmis.append(an)
    _giris_hatalari[anahtar] = gecmis


def _giris_hatasi_temizle(anahtar: str):
    _giris_hatalari.pop(anahtar, None)


def _https_mi(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    return request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() == "https"


# ------------------------------------------------------------------ yardımcılar

def iso(deger: datetime | None) -> str | None:
    return deger.isoformat() + "Z" if deger else None


@dataclass
class AktifKullanici:
    id: str
    tenant_id: str
    role: str
    email: str
    full_name: str
    yontem: str = "oturum"


def db_oturum(request: Request):
    oturum: Session = request.app.state.fabrika()
    try:
        yield oturum
    finally:
        oturum.close()


def _kullanici_bul(request: Request, oturum: Session) -> AktifKullanici:
    ayar = request.app.state.ayar
    bearer = request.headers.get("authorization", "")
    api_anahtari = request.headers.get("x-api-key", "")
    token = None
    yontem = "oturum"

    if bearer.lower().startswith("bearer "):
        token = bearer[7:].strip()
        yontem = "token"

    if not token and api_anahtari:
        onek = api_anahtari[:10]
        for anahtar in oturum.query(ApiKey).filter(ApiKey.key_prefix == onek, ApiKey.is_active == True).all():  # noqa: E712
            if guvenlik.api_anahtari_dogrula(api_anahtari, anahtar.key_hash):
                if anahtar.expires_at and anahtar.expires_at < simdi():
                    raise HTTPException(401, "API anahtarının süresi dolmuş")
                kullanici = oturum.get(User, anahtar.user_id)
                if not kullanici or not kullanici.is_active or kullanici.deleted_at:
                    raise HTTPException(401, "Kullanıcı aktif değil")
                return AktifKullanici(kullanici.id, kullanici.tenant_id, kullanici.role,
                                      kullanici.email, kullanici.full_name, "api_anahtari")
        raise HTTPException(401, "Geçersiz API anahtarı")

    if not token:
        token = request.cookies.get("vektor_at")
        yontem = "oturum"
    if not token:
        raise HTTPException(401, "Kimlik doğrulaması gerekli")

    try:
        govde = guvenlik.token_coz(token, ayar, "erisim")
    except KimlikHatasi as hata:
        raise HTTPException(401, str(hata))
    oturum_kaydi = None
    if govde.get("sid"):
        oturum_kaydi = oturum.query(ActiveSession).filter(ActiveSession.jti == govde.get("sid")).first()
    if (not oturum_kaydi or oturum_kaydi.revoked_at or oturum_kaydi.expires_at <= simdi()
            or oturum_kaydi.user_id != govde.get("sub")):
        raise HTTPException(401, "Oturum sonlandırılmış; yeniden giriş yapın")
    kullanici = oturum.get(User, govde.get("sub"))
    if not kullanici or not kullanici.is_active or kullanici.deleted_at:
        raise HTTPException(401, "Kullanıcı aktif değil")
    return AktifKullanici(kullanici.id, kullanici.tenant_id, kullanici.role,
                          kullanici.email, kullanici.full_name, yontem)


def aktif(request: Request, oturum: Session = Depends(db_oturum)) -> AktifKullanici:
    return _kullanici_bul(request, oturum)


def izin_gerek(izin: str):
    def kontrol(kullanici: AktifKullanici = Depends(aktif)) -> AktifKullanici:
        if not yetki_var(kullanici.role, izin):
            raise HTTPException(403, "Bu işlem için yetkiniz yok")
        return kullanici
    return kontrol


def kullanici_json(u: User) -> dict:
    return {
        "id": u.id, "tenant_id": u.tenant_id, "email": u.email, "full_name": u.full_name,
        "role": u.role, "totp_enabled": bool(u.totp_enabled), "is_active": bool(u.is_active),
        "created_at": iso(u.created_at),
    }


def proje_json(p: Project) -> dict:
    return {"id": p.id, "name": p.name, "description": p.description, "owner_id": p.owner_id,
            "created_at": iso(p.created_at), "updated_at": iso(p.updated_at)}


def hedef_json(t: Target) -> dict:
    return {
        "id": t.id, "project_id": t.project_id, "type": t.type, "value": t.value,
        "scope_status": t.scope_status, "priority": t.priority, "tags": t.tags or [],
        "notes": t.notes, "version_no": t.version_no,
        "created_at": iso(t.created_at), "updated_at": iso(t.updated_at),
    }


def kapsam_json(k: ScopeList) -> dict:
    return {"id": k.id, "list_type": k.list_type, "target_type": k.target_type,
            "value": k.value, "note": k.note, "created_at": iso(k.created_at)}


def profil_json(p: ScanProfile) -> dict:
    return {"id": p.id, "name": p.name, "description": p.description, "modules": p.modules or [],
            "mode": p.mode, "created_at": iso(p.created_at), "updated_at": iso(p.updated_at)}


def cerez_kur(response: Response, erisim: str, yenileme: str | None, ayar, guvenli: bool = False):
    response.set_cookie("vektor_at", erisim, max_age=ayar.erisim_dakika * 60, httponly=True,
                        samesite="lax", path="/", secure=guvenli)
    if yenileme:
        response.set_cookie("vektor_rt", yenileme, max_age=ayar.yenileme_gun * 86400, httponly=True,
                            samesite="lax", path="/api/auth", secure=guvenli)


# ------------------------------------------------------------------ şemalar

class GirisIstek(BaseModel):
    email: str
    password: str
    totp_code: Optional[str] = None


class YenilemeIstek(BaseModel):
    refresh_token: Optional[str] = None


class SifreDegistirIstek(BaseModel):
    eski_sifre: str
    yeni_sifre: str


class TotpKodIstek(BaseModel):
    code: str


class TotpKapatIstek(BaseModel):
    password: str
    code: str


class KullaniciOlusturIstek(BaseModel):
    email: str
    password: str
    full_name: str = ""
    role: str = "test_expert"


class KullaniciGuncelleIstek(BaseModel):
    full_name: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None


class ProjeIstek(BaseModel):
    name: str
    description: str = ""


class HedefIstek(BaseModel):
    project_id: str
    type: str = "url"
    value: str
    priority: int = 3
    tags: list[str] = []
    notes: str = ""
    scope_status: str = "in_scope"


class HedefGuncelleIstek(BaseModel):
    type: Optional[str] = None
    value: Optional[str] = None
    priority: Optional[int] = None
    tags: Optional[list[str]] = None
    notes: Optional[str] = None
    scope_status: Optional[str] = None


class HedefTopluIstek(BaseModel):
    project_id: str
    targets: list[dict]


class KapsamIstek(BaseModel):
    list_type: str = "allow"
    target_type: str = "domain"
    value: str
    note: str = ""


class ProfilIstek(BaseModel):
    name: str
    description: str = ""
    modules: list[str] = []
    mode: str = "standard"


# ------------------------------------------------------------------ auth uçları

@router.post("/api/auth/login")
def giris(istek: GirisIstek, request: Request, response: Response, oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    eposta = istek.email.strip().lower()
    anahtar = _giris_anahtari(request, eposta)
    if _giris_kilitli(anahtar):
        denetim_yaz(oturum, tenant_id=None, user_id=None, action="giris_kilitli",
                    entity_type="user", entity_id="", istek=request)
        oturum.commit()
        raise HTTPException(429, "Çok fazla başarısız giriş denemesi; birkaç dakika sonra tekrar deneyin")
    kullanici = oturum.query(User).filter(User.email == eposta, User.deleted_at.is_(None)).first()
    if not kullanici or not guvenlik.sifre_dogrula(istek.password, kullanici.password_hash):
        _giris_hatasi_kaydet(anahtar)
        denetim_yaz(oturum, tenant_id=kullanici.tenant_id if kullanici else None,
                    user_id=kullanici.id if kullanici else None, action="giris_basarisiz",
                    entity_type="user", entity_id=kullanici.id if kullanici else "", istek=request)
        oturum.commit()
        raise HTTPException(401, "E-posta veya şifre hatalı")
    if not kullanici.is_active:
        raise HTTPException(403, "Hesap askıya alınmış")
    if kullanici.totp_enabled:
        if not istek.totp_code:
            raise HTTPException(400, "İki adımlı doğrulama kodu gerekli")
        sir = guvenlik.coz(kullanici.totp_secret, ayar)
        if not guvenlik.totp_dogrula(sir or "", istek.totp_code):
            gecerli, kalan = guvenlik.yedek_kod_dogrula(istek.totp_code, kullanici.backup_codes)
            if not gecerli:
                _giris_hatasi_kaydet(anahtar)
                denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id,
                            action="giris_2fa_basarisiz", entity_type="user", entity_id=kullanici.id, istek=request)
                oturum.commit()
                raise HTTPException(401, "Doğrulama kodu geçersiz")
            kullanici.backup_codes = kalan
    _giris_hatasi_temizle(anahtar)
    yenileme, jti, bitis = guvenlik.yenileme_tokeni_uret(kullanici, ayar)
    erisim, _ = guvenlik.erisim_tokeni_uret(kullanici, ayar, jti)
    oturum.add(ActiveSession(
        user_id=kullanici.id, jti=jti, device=(request.headers.get("user-agent") or "")[:120],
        ip=request.client.host if request.client else "", user_agent=(request.headers.get("user-agent") or "")[:300],
        expires_at=bitis,
    ))
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="giris",
                entity_type="user", entity_id=kullanici.id, istek=request)
    oturum.commit()
    cerez_kur(response, erisim, yenileme, ayar, _https_mi(request))
    return {"access_token": erisim, "refresh_token": yenileme, "token_type": "bearer",
            "kullanici": kullanici_json(kullanici)}


@router.post("/api/auth/refresh")
def yenile(request: Request, response: Response, istek: YenilemeIstek | None = None,
           oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    token = (istek.refresh_token if istek else None) or request.cookies.get("vektor_rt")
    if not token:
        raise HTTPException(401, "Yenileme tokenı yok")
    try:
        govde = guvenlik.token_coz(token, ayar, "yenileme")
    except KimlikHatasi as hata:
        raise HTTPException(401, str(hata))
    kayit = oturum.query(ActiveSession).filter(ActiveSession.jti == govde.get("jti")).first()
    if not kayit or kayit.revoked_at:
        raise HTTPException(401, "Oturum sonlandırılmış; yeniden giriş yapın")
    kullanici = oturum.get(User, govde.get("sub"))
    if not kullanici or not kullanici.is_active or kullanici.deleted_at:
        raise HTTPException(401, "Kullanıcı aktif değil")
    kayit.revoked_at = simdi()  # yenileme tokenı rotasyonu
    yeni_yenileme, jti, bitis = guvenlik.yenileme_tokeni_uret(kullanici, ayar)
    erisim, _ = guvenlik.erisim_tokeni_uret(kullanici, ayar, jti)
    oturum.add(ActiveSession(
        user_id=kullanici.id, jti=jti, device=kayit.device, ip=kayit.ip, user_agent=kayit.user_agent, expires_at=bitis,
    ))
    oturum.commit()
    cerez_kur(response, erisim, yeni_yenileme, ayar, _https_mi(request))
    return {"access_token": erisim, "refresh_token": yeni_yenileme, "token_type": "bearer",
            "kullanici": kullanici_json(kullanici)}


@router.post("/api/auth/logout")
def cikis(request: Request, response: Response, istek: YenilemeIstek | None = None,
          kullanici: AktifKullanici = Depends(aktif), oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    jtiler: set[str] = set()
    # erişim tokenının bağlı olduğu oturumu da kapat (çıkışta token anında geçersiz olur)
    bearer = request.headers.get("authorization", "")
    for aday in (bearer[7:].strip() if bearer.lower().startswith("bearer ") else "", request.cookies.get("vektor_at") or ""):
        if aday:
            try:
                sid = guvenlik.token_coz(aday, ayar, "erisim").get("sid")
                if sid:
                    jtiler.add(sid)
            except KimlikHatasi:
                pass
    token = (istek.refresh_token if istek else None) or request.cookies.get("vektor_rt")
    if token:
        try:
            govde = guvenlik.token_coz(token, ayar, "yenileme")
            if govde.get("jti"):
                jtiler.add(govde.get("jti"))
        except KimlikHatasi:
            pass
    for jti in jtiler:
        kayit = oturum.query(ActiveSession).filter(ActiveSession.jti == jti).first()
        if kayit and not kayit.revoked_at:
            kayit.revoked_at = simdi()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="cikis",
                entity_type="user", entity_id=kullanici.id, istek=request)
    oturum.commit()
    response.delete_cookie("vektor_at", path="/")
    response.delete_cookie("vektor_rt", path="/api/auth")
    return {"durum": "cikis_yapildi"}


@router.get("/api/auth/me")
def ben(kullanici: AktifKullanici = Depends(aktif), oturum: Session = Depends(db_oturum)):
    u = oturum.get(User, kullanici.id)
    bilgi = kullanici_json(u)
    bilgi["izinler"] = sorted(guvenlik.IZINLER.get(u.role, set()))
    return bilgi


@router.post("/api/auth/change-password")
def sifre_degistir(istek: SifreDegistirIstek, request: Request,
                   kullanici: AktifKullanici = Depends(aktif), oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    u = oturum.get(User, kullanici.id)
    if not guvenlik.sifre_dogrula(istek.eski_sifre, u.password_hash):
        raise HTTPException(400, "Mevcut şifre hatalı")
    hata = guvenlik.sifre_politikasi(istek.yeni_sifre)
    if hata:
        raise HTTPException(400, hata)
    u.password_hash = guvenlik.sifre_hashle(istek.yeni_sifre)
    # şifre değişince diğer tüm oturumlar kapatılır; mevcut oturum açık kalır
    mevcut_sid = None
    bearer = request.headers.get("authorization", "")
    token = bearer[7:].strip() if bearer.lower().startswith("bearer ") else request.cookies.get("vektor_at")
    if token:
        try:
            mevcut_sid = guvenlik.token_coz(token, ayar, "erisim").get("sid")
        except KimlikHatasi:
            mevcut_sid = None
    for s in oturum.query(ActiveSession).filter(ActiveSession.user_id == u.id, ActiveSession.revoked_at.is_(None)).all():
        if s.jti != mevcut_sid:
            s.revoked_at = simdi()
    denetim_yaz(oturum, tenant_id=u.tenant_id, user_id=u.id, action="sifre_degistir",
                entity_type="user", entity_id=u.id, istek=request)
    oturum.commit()
    return {"durum": "sifre_degistirildi"}


@router.post("/api/auth/2fa/setup")
def totp_kur(request: Request, kullanici: AktifKullanici = Depends(aktif), oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    u = oturum.get(User, kullanici.id)
    sir, sifreli = guvenlik.totp_uret(ayar)
    u.totp_secret = sifreli
    u.totp_enabled = False
    oturum.commit()
    return {"secret": sir, "otpauth_uri": guvenlik.totp_uri(u.email, sir)}


@router.post("/api/auth/2fa/verify")
def totp_dogrula_ucu(istek: TotpKodIstek, request: Request,
                     kullanici: AktifKullanici = Depends(aktif), oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    u = oturum.get(User, kullanici.id)
    sir = guvenlik.coz(u.totp_secret, ayar)
    if not sir or not guvenlik.totp_dogrula(sir, istek.code):
        raise HTTPException(400, "Doğrulama kodu geçersiz")
    duz_kodlar, hash_kodlar = guvenlik.yedek_kodlar_uret()
    u.totp_enabled = True
    u.backup_codes = hash_kodlar
    denetim_yaz(oturum, tenant_id=u.tenant_id, user_id=u.id, action="2fa_acildi",
                entity_type="user", entity_id=u.id, istek=request)
    oturum.commit()
    return {"durum": "2fa_acildi", "yedek_kodlar": duz_kodlar}


@router.post("/api/auth/2fa/disable")
def totp_kapat(istek: TotpKapatIstek, request: Request,
               kullanici: AktifKullanici = Depends(aktif), oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    u = oturum.get(User, kullanici.id)
    if not guvenlik.sifre_dogrula(istek.password, u.password_hash):
        raise HTTPException(400, "Şifre hatalı")
    sir = guvenlik.coz(u.totp_secret, ayar)
    if not guvenlik.totp_dogrula(sir or "", istek.code):
        raise HTTPException(400, "Doğrulama kodu geçersiz")
    u.totp_enabled = False
    u.totp_secret = None
    u.backup_codes = None
    denetim_yaz(oturum, tenant_id=u.tenant_id, user_id=u.id, action="2fa_kapatildi",
                entity_type="user", entity_id=u.id, istek=request)
    oturum.commit()
    return {"durum": "2fa_kapatildi"}


@router.get("/api/auth/sessions")
def oturumlar(kullanici: AktifKullanici = Depends(aktif), oturum: Session = Depends(db_oturum)):
    kayitlar = (
        oturum.query(ActiveSession)
        .filter(ActiveSession.user_id == kullanici.id, ActiveSession.revoked_at.is_(None))
        .order_by(ActiveSession.created_at.desc())
        .all()
    )
    return {"oturumlar": [{
        "id": s.id, "device": s.device, "ip": s.ip, "user_agent": s.user_agent,
        "created_at": iso(s.created_at), "expires_at": iso(s.expires_at),
    } for s in kayitlar if s.expires_at > simdi()]}


@router.delete("/api/auth/sessions/{oturum_id}")
def oturum_iptal(oturum_id: str, kullanici: AktifKullanici = Depends(aktif), oturum: Session = Depends(db_oturum)):
    kayit = oturum.get(ActiveSession, oturum_id)
    if not kayit or kayit.user_id != kullanici.id:
        raise HTTPException(404, "Oturum bulunamadı")
    kayit.revoked_at = simdi()
    oturum.commit()
    return {"durum": "oturum_iptal_edildi"}


@router.delete("/api/auth/sessions")
def tum_oturumlari_iptal(kullanici: AktifKullanici = Depends(aktif), oturum: Session = Depends(db_oturum)):
    kayitlar = (
        oturum.query(ActiveSession)
        .filter(ActiveSession.user_id == kullanici.id, ActiveSession.revoked_at.is_(None))
        .all()
    )
    for kayit in kayitlar:
        kayit.revoked_at = simdi()
    oturum.commit()
    return {"durum": "tum_oturumlar_iptal_edildi", "sayi": len(kayitlar)}


# ------------------------------------------------------------------ kullanıcılar

@router.get("/api/users")
def kullanicilar(kullanici: AktifKullanici = Depends(izin_gerek("users")), oturum: Session = Depends(db_oturum)):
    kayitlar = (
        oturum.query(User)
        .filter(User.tenant_id == kullanici.tenant_id, User.deleted_at.is_(None))
        .order_by(User.created_at.asc())
        .all()
    )
    return {"kullanicilar": [kullanici_json(u) for u in kayitlar]}


@router.post("/api/users", status_code=201)
def kullanici_olustur(istek: KullaniciOlusturIstek, request: Request,
                      kullanici: AktifKullanici = Depends(izin_gerek("users")), oturum: Session = Depends(db_oturum)):
    eposta = istek.email.strip().lower()
    if not EPOSTA_DESENI.match(eposta):
        raise HTTPException(400, "Geçersiz e-posta adresi")
    if istek.role not in guvenlik.ROLLER:
        raise HTTPException(400, "Geçersiz rol")
    if istek.role == "admin" and kullanici.role != "admin":
        raise HTTPException(403, "Yönetici rolü yalnızca admin tarafından verilebilir")
    if oturum.query(User).filter(User.email == eposta).first():
        raise HTTPException(409, "Bu e-posta zaten kayıtlı")
    hata = guvenlik.sifre_politikasi(istek.password)
    if hata:
        raise HTTPException(400, hata)
    yeni = User(
        tenant_id=kullanici.tenant_id, email=eposta, full_name=istek.full_name.strip(),
        password_hash=guvenlik.sifre_hashle(istek.password), role=istek.role,
    )
    oturum.add(yeni)
    oturum.flush()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="kullanici_olustur",
                entity_type="user", entity_id=yeni.id, new={"email": eposta, "role": istek.role}, istek=request)
    oturum.commit()
    return kullanici_json(yeni)


@router.patch("/api/users/{kullanici_id}")
def kullanici_guncelle(kullanici_id: str, istek: KullaniciGuncelleIstek, request: Request,
                       kullanici: AktifKullanici = Depends(izin_gerek("users")), oturum: Session = Depends(db_oturum)):
    hedef = oturum.get(User, kullanici_id)
    if not hedef or hedef.tenant_id != kullanici.tenant_id or hedef.deleted_at:
        raise HTTPException(404, "Kullanıcı bulunamadı")
    eski = kullanici_json(hedef)
    if istek.role is not None:
        if istek.role not in guvenlik.ROLLER:
            raise HTTPException(400, "Geçersiz rol")
        if (istek.role == "admin" or hedef.role == "admin") and kullanici.role != "admin":
            raise HTTPException(403, "Yönetici rolü yalnızca admin tarafından değiştirilebilir")
        hedef.role = istek.role
    if istek.full_name is not None:
        hedef.full_name = istek.full_name.strip()
    if istek.is_active is not None:
        if hedef.id == kullanici.id and not istek.is_active:
            raise HTTPException(400, "Kendi hesabınızı askıya alamazsınız")
        hedef.is_active = istek.is_active
        if not istek.is_active:
            for s in oturum.query(ActiveSession).filter(ActiveSession.user_id == hedef.id, ActiveSession.revoked_at.is_(None)).all():
                s.revoked_at = simdi()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="kullanici_guncelle",
                entity_type="user", entity_id=hedef.id, old=eski, new=kullanici_json(hedef), istek=request)
    oturum.commit()
    return kullanici_json(hedef)


@router.delete("/api/users/{kullanici_id}")
def kullanici_sil(kullanici_id: str, request: Request,
                  kullanici: AktifKullanici = Depends(izin_gerek("users")), oturum: Session = Depends(db_oturum)):
    hedef = oturum.get(User, kullanici_id)
    if not hedef or hedef.tenant_id != kullanici.tenant_id or hedef.deleted_at:
        raise HTTPException(404, "Kullanıcı bulunamadı")
    if hedef.id == kullanici.id:
        raise HTTPException(400, "Kendi hesabınızı silemezsiniz")
    hedef.is_active = False
    hedef.deleted_at = simdi()
    for s in oturum.query(ActiveSession).filter(ActiveSession.user_id == hedef.id, ActiveSession.revoked_at.is_(None)).all():
        s.revoked_at = simdi()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="kullanici_sil",
                entity_type="user", entity_id=hedef.id, istek=request)
    oturum.commit()
    return {"durum": "kullanici_silindi"}


# ------------------------------------------------------------------ projeler

@router.get("/api/projects")
def projeler(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    kayitlar = (
        oturum.query(Project).filter(Project.tenant_id == kullanici.tenant_id)
        .order_by(Project.created_at.desc()).all()
    )
    return {"projeler": [proje_json(p) for p in kayitlar]}


@router.post("/api/projects", status_code=201)
def proje_olustur(istek: ProjeIstek, request: Request,
                  kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    ad = istek.name.strip()
    if not ad:
        raise HTTPException(400, "Proje adı boş olamaz")
    proje = Project(tenant_id=kullanici.tenant_id, name=ad, description=istek.description.strip(), owner_id=kullanici.id)
    oturum.add(proje)
    oturum.flush()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="proje_olustur",
                entity_type="project", entity_id=proje.id, new=proje_json(proje), istek=request)
    oturum.commit()
    return proje_json(proje)


@router.get("/api/projects/{proje_id}")
def proje_detay(proje_id: str, kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    proje = oturum.get(Project, proje_id)
    if not proje or proje.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Proje bulunamadı")
    hedefler = oturum.query(Target).filter(Target.project_id == proje.id, Target.deleted_at.is_(None)).all()
    return {**proje_json(proje), "hedefler": [hedef_json(t) for t in hedefler]}


@router.patch("/api/projects/{proje_id}")
def proje_guncelle(proje_id: str, istek: ProjeIstek, request: Request,
                   kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    proje = oturum.get(Project, proje_id)
    if not proje or proje.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Proje bulunamadı")
    eski = proje_json(proje)
    proje.name = istek.name.strip() or proje.name
    proje.description = istek.description.strip()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="proje_guncelle",
                entity_type="project", entity_id=proje.id, old=eski, new=proje_json(proje), istek=request)
    oturum.commit()
    return proje_json(proje)


@router.delete("/api/projects/{proje_id}")
def proje_sil(proje_id: str, request: Request,
              kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    proje = oturum.get(Project, proje_id)
    if not proje or proje.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Proje bulunamadı")
    oturum.delete(proje)
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="proje_sil",
                entity_type="project", entity_id=proje_id, istek=request)
    oturum.commit()
    return {"durum": "proje_silindi"}


# ------------------------------------------------------------------ hedefler

def _hedef_kaydet(oturum, tenant_id: str, proje_id: str, tur: str, deger: str, ayar, **ek) -> Target:
    duzenli = hedef_duzenle(tur, deger, ayar.ozel_ag_izin)
    hedef = Target(
        tenant_id=tenant_id, project_id=proje_id, type=duzenli["tur"], value=duzenli["deger"],
        priority=int(ek.get("priority", 3)), tags=list(ek.get("tags") or []),
        notes=ek.get("notes", "") or "", scope_status=ek.get("scope_status", "in_scope"),
    )
    oturum.add(hedef)
    oturum.flush()
    return hedef


@router.get("/api/targets")
def hedefler(project_id: Optional[str] = None, kullanici: AktifKullanici = Depends(izin_gerek("read")),
             oturum: Session = Depends(db_oturum)):
    sorgu = oturum.query(Target).filter(Target.tenant_id == kullanici.tenant_id, Target.deleted_at.is_(None))
    if project_id:
        sorgu = sorgu.filter(Target.project_id == project_id)
    kayitlar = sorgu.order_by(Target.created_at.desc()).all()
    return {"hedefler": [hedef_json(t) for t in kayitlar]}


@router.post("/api/targets", status_code=201)
def hedef_olustur(istek: HedefIstek, request: Request,
                  kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    proje = oturum.get(Project, istek.project_id)
    if not proje or proje.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Proje bulunamadı")
    if istek.scope_status not in ("in_scope", "out_of_scope"):
        raise HTTPException(400, "Geçersiz kapsam durumu")
    try:
        hedef = _hedef_kaydet(oturum, kullanici.tenant_id, proje.id, istek.type, istek.value, ayar,
                              priority=istek.priority, tags=istek.tags, notes=istek.notes,
                              scope_status=istek.scope_status)
    except HedefHatasi as hata:
        raise HTTPException(400, str(hata))
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="hedef_olustur",
                entity_type="target", entity_id=hedef.id, new=hedef_json(hedef), istek=request)
    oturum.commit()
    return hedef_json(hedef)


@router.post("/api/targets/bulk", status_code=201)
def hedef_toplu(istek: HedefTopluIstek, request: Request,
                kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    proje = oturum.get(Project, istek.project_id)
    if not proje or proje.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Proje bulunamadı")
    eklenen, hatali = [], []
    for ham in istek.targets[:200]:
        try:
            hedef = _hedef_kaydet(oturum, kullanici.tenant_id, proje.id,
                                  str(ham.get("type", "url")), str(ham.get("value", "")), ayar)
            eklenen.append(hedef_json(hedef))
        except HedefHatasi as hata:
            hatali.append({"hedef": ham, "hata": str(hata)})
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="hedef_toplu_ekle",
                entity_type="target", entity_id=proje.id, new={"sayi": len(eklenen)}, istek=request)
    oturum.commit()
    return {"eklenen": eklenen, "hatali": hatali}


@router.patch("/api/targets/{hedef_id}")
def hedef_guncelle(hedef_id: str, istek: HedefGuncelleIstek, request: Request,
                   kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    ayar = request.app.state.ayar
    hedef = oturum.get(Target, hedef_id)
    if not hedef or hedef.tenant_id != kullanici.tenant_id or hedef.deleted_at:
        raise HTTPException(404, "Hedef bulunamadı")
    eski = hedef_json(hedef)
    if istek.type is not None or istek.value is not None:
        try:
            duzenli = hedef_duzenle(istek.type or hedef.type, istek.value or hedef.value, ayar.ozel_ag_izin)
        except HedefHatasi as hata:
            raise HTTPException(400, str(hata))
        hedef.type, hedef.value = duzenli["tur"], duzenli["deger"]
    if istek.priority is not None:
        hedef.priority = int(istek.priority)
    if istek.tags is not None:
        hedef.tags = list(istek.tags)
    if istek.notes is not None:
        hedef.notes = istek.notes
    if istek.scope_status is not None:
        if istek.scope_status not in ("in_scope", "out_of_scope"):
            raise HTTPException(400, "Geçersiz kapsam durumu")
        hedef.scope_status = istek.scope_status
    hedef.version_no = (hedef.version_no or 1) + 1
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="hedef_guncelle",
                entity_type="target", entity_id=hedef.id, old=eski, new=hedef_json(hedef), istek=request)
    oturum.commit()
    return hedef_json(hedef)


@router.delete("/api/targets/{hedef_id}")
def hedef_sil(hedef_id: str, request: Request,
              kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    hedef = oturum.get(Target, hedef_id)
    if not hedef or hedef.tenant_id != kullanici.tenant_id or hedef.deleted_at:
        raise HTTPException(404, "Hedef bulunamadı")
    hedef.deleted_at = simdi()
    hedef.version_no = (hedef.version_no or 1) + 1
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="hedef_sil",
                entity_type="target", entity_id=hedef.id, istek=request)
    oturum.commit()
    return {"durum": "hedef_silindi"}


# ------------------------------------------------------------------ kapsam listeleri

@router.get("/api/scope-lists")
def kapsam_listesi(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    kayitlar = (
        oturum.query(ScopeList).filter(ScopeList.tenant_id == kullanici.tenant_id)
        .order_by(ScopeList.list_type.asc(), ScopeList.value.asc()).all()
    )
    return {"kapsam": [kapsam_json(k) for k in kayitlar]}


@router.post("/api/scope-lists", status_code=201)
def kapsam_ekle(istek: KapsamIstek, request: Request,
                kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    if istek.list_type not in ("allow", "deny"):
        raise HTTPException(400, "list_type allow veya deny olmalı")
    if istek.target_type not in ("domain", "ip", "cidr", "url"):
        raise HTTPException(400, "target_type domain/ip/cidr/url olmalı")
    deger = istek.value.strip().lower()
    if not deger:
        raise HTTPException(400, "değer boş olamaz")
    if istek.target_type == "cidr":
        import ipaddress
        try:
            deger = str(ipaddress.ip_network(deger, strict=False))
        except ValueError:
            raise HTTPException(400, "geçersiz CIDR")
    elif istek.target_type == "ip":
        import ipaddress
        try:
            deger = str(ipaddress.ip_address(deger))
        except ValueError:
            raise HTTPException(400, "geçersiz IP")
    elif istek.target_type == "url":
        from .kapsam import url_normallestir
        try:
            deger = url_normallestir(deger, True)
        except HedefHatasi as hata:
            raise HTTPException(400, str(hata))
    kayit = ScopeList(tenant_id=kullanici.tenant_id, list_type=istek.list_type,
                      target_type=istek.target_type, value=deger, note=istek.note.strip())
    oturum.add(kayit)
    oturum.flush()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="kapsam_ekle",
                entity_type="scope_list", entity_id=kayit.id, new=kapsam_json(kayit), istek=request)
    oturum.commit()
    return kapsam_json(kayit)


@router.delete("/api/scope-lists/{kayit_id}")
def kapsam_sil(kayit_id: str, request: Request,
               kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    kayit = oturum.get(ScopeList, kayit_id)
    if not kayit or kayit.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Kapsam kaydı bulunamadı")
    oturum.delete(kayit)
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="kapsam_sil",
                entity_type="scope_list", entity_id=kayit_id, istek=request)
    oturum.commit()
    return {"durum": "kapsam_silindi"}


# ------------------------------------------------------------------ tarama profilleri

@router.get("/api/profiles")
def profiller(kullanici: AktifKullanici = Depends(izin_gerek("read")), oturum: Session = Depends(db_oturum)):
    kayitlar = (
        oturum.query(ScanProfile).filter(ScanProfile.tenant_id == kullanici.tenant_id)
        .order_by(ScanProfile.created_at.asc()).all()
    )
    return {"profiller": [profil_json(p) for p in kayitlar]}


@router.post("/api/profiles", status_code=201)
def profil_olustur(istek: ProfilIstek, request: Request,
                   kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    if istek.mode not in ("passive", "standard"):
        raise HTTPException(400, "mode passive veya standard olmalı")
    from .moduller import modulleri_al
    gecerli = set(modulleri_al().keys())
    bilinmeyen = [m for m in istek.modules if m not in gecerli]
    if bilinmeyen:
        raise HTTPException(400, f"Bilinmeyen modül: {', '.join(bilinmeyen)}")
    profil = ScanProfile(tenant_id=kullanici.tenant_id, name=istek.name.strip(), description=istek.description.strip(),
                         modules=list(dict.fromkeys(istek.modules)), mode=istek.mode)
    if not profil.name:
        raise HTTPException(400, "Profil adı boş olamaz")
    oturum.add(profil)
    oturum.flush()
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="profil_olustur",
                entity_type="scan_profile", entity_id=profil.id, new=profil_json(profil), istek=request)
    oturum.commit()
    return profil_json(profil)


@router.patch("/api/profiles/{profil_id}")
def profil_guncelle(profil_id: str, istek: ProfilIstek, request: Request,
                    kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    profil = oturum.get(ScanProfile, profil_id)
    if not profil or profil.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Profil bulunamadı")
    eski = profil_json(profil)
    if istek.mode not in ("passive", "standard"):
        raise HTTPException(400, "mode passive veya standard olmalı")
    from .moduller import modulleri_al
    gecerli = set(modulleri_al().keys())
    bilinmeyen = [m for m in istek.modules if m not in gecerli]
    if bilinmeyen:
        raise HTTPException(400, f"Bilinmeyen modül: {', '.join(bilinmeyen)}")
    profil.name = istek.name.strip() or profil.name
    profil.description = istek.description.strip()
    profil.modules = list(dict.fromkeys(istek.modules))
    profil.mode = istek.mode
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="profil_guncelle",
                entity_type="scan_profile", entity_id=profil.id, old=eski, new=profil_json(profil), istek=request)
    oturum.commit()
    return profil_json(profil)


@router.delete("/api/profiles/{profil_id}")
def profil_sil(profil_id: str, request: Request,
               kullanici: AktifKullanici = Depends(izin_gerek("scan")), oturum: Session = Depends(db_oturum)):
    profil = oturum.get(ScanProfile, profil_id)
    if not profil or profil.tenant_id != kullanici.tenant_id:
        raise HTTPException(404, "Profil bulunamadı")
    oturum.delete(profil)
    denetim_yaz(oturum, tenant_id=kullanici.tenant_id, user_id=kullanici.id, action="profil_sil",
                entity_type="scan_profile", entity_id=profil_id, istek=request)
    oturum.commit()
    return {"durum": "profil_silindi"}
