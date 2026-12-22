# -*- coding: utf-8 -*-
"""Vektör — FastAPI uygulaması: API, WebSocket, arayüz."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from sqlalchemy import func

from vektor import __surum__
from vektor.api import router as api_router
from vektor.api_ek import router as ek_router
from vektor.api_islem import router as islem_router
from vektor.ayar import KOK, yukle
from vektor.db import (
    ActiveSession,
    Finding,
    Scan,
    Target,
    User,
    motor_olustur,
    oturum_fabrikasi,
    tablolari_kur,
    simdi,
)
from vektor.guvenlik import KimlikHatasi, token_coz
from vektor.kurulum import baslangic_kur
from vektor.motor import Motor
from vektor.olay import WebhookGonderici
from vektor.ws import WSYonetici
from vektor.zamanlayici import Zamanlayici

log = logging.getLogger("vektor")
BASLANGIC = time.time()


def kayit_kur(seviye: str = "INFO"):
    logging.basicConfig(
        level=getattr(logging, seviye.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


@asynccontextmanager
async def yasam(app: FastAPI):
    ayar = yukle()
    kayit_kur(os.environ.get("VEKTOR_LOG_SEVIYE", "INFO"))
    os.makedirs(ayar.data_dir, exist_ok=True)
    os.makedirs(ayar.rapor_dizini, exist_ok=True)
    engine = motor_olustur(ayar.veritabani_url)
    tablolari_kur(engine)
    fabrika = oturum_fabrikasi(engine)
    kurulum = baslangic_kur(ayar, fabrika)
    ws = WSYonetici()
    motor = Motor(ayar, fabrika, ws)
    gonderici = WebhookGonderici(fabrika, ayar)
    gonderici.baslat()
    zamanlayici = Zamanlayici(ayar, fabrika, motor)
    zamanlayici.baslat()
    app.state.ayar = ayar
    app.state.engine = engine
    app.state.fabrika = fabrika
    app.state.ws = ws
    app.state.motor = motor
    app.state.gonderici = gonderici
    app.state.zamanlayici = zamanlayici
    if kurulum.get("uretilen_sifre"):
        log.warning("İlk yönetici şifresi üretildi; %s/ilk_sifre.txt dosyasına bakın", ayar.data_dir)
    log.info("Vektör %s hazır (%s)", __surum__, engine.dialect.name)
    try:
        yield
    finally:
        await zamanlayici.durdur()
        await gonderici.durdur()
        for scan_id in motor.calisanlar():
            motor.iptal(scan_id)
        engine.dispose()
        log.info("Vektör kapatıldı")


app = FastAPI(title="Vektör", version=__surum__, lifespan=yasam)
app.include_router(api_router)
app.include_router(islem_router)
app.include_router(ek_router)


# ------------------------------------------------------------------ güvenlik başlıkları

GUVENLIK_BASLIKLARI = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'"
    ),
}


def _istek_https(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    return request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() == "https"


@app.middleware("http")
async def guvenlik_basliklari(request: Request, call_next):
    yanit = await call_next(request)
    for ad, deger in GUVENLIK_BASLIKLARI.items():
        yanit.headers.setdefault(ad, deger)
    if _istek_https(request):
        yanit.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return yanit


# ------------------------------------------------------------------ hız sınırı

_hiz: dict[str, list[float]] = {}
_hiz_kilit = asyncio.Lock()
HIZ_LIMIT = int(os.environ.get("VEKTOR_API_HIZ_LIMIT", "1000"))
GIRIS_HIZ_LIMIT = int(os.environ.get("VEKTOR_GIRIS_HIZ_LIMIT", "120"))


@app.middleware("http")
async def hiz_siniri(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        an = time.monotonic()
        ip = request.client.host if request.client else "?"
        if request.url.path == "/api/auth/login":
            anahtar, sinir = "giris|" + ip, GIRIS_HIZ_LIMIT
        else:
            ham = request.headers.get("x-api-key") or request.headers.get("authorization") or ip
            anahtar = "api|" + (ip if ham == ip else hashlib.sha256(ham.encode("utf-8")).hexdigest()[:16])
            sinir = HIZ_LIMIT
        async with _hiz_kilit:
            if len(_hiz) > 3000:
                temiz = {k: v for k, v in _hiz.items() if v and an - v[-1] < 60}
                _hiz.clear()
                _hiz.update(temiz)
            pencere = [t for t in _hiz.get(anahtar, []) if an - t < 60]
            if len(pencere) >= sinir:
                _hiz[anahtar] = pencere
                return JSONResponse({"detail": "İstek sınırı aşıldı; bir dakika sonra deneyin"}, status_code=429)
            pencere.append(an)
            _hiz[anahtar] = pencere
    return await call_next(request)


@app.get("/health")
@app.get("/healthz")
def saglik():
    return {"durum": "ok", "surum": __surum__}


@app.get("/metrics", response_class=PlainTextResponse)
def metrikler(request: Request):
    with request.app.state.fabrika() as oturum:
        tarama = oturum.query(func.count(Scan.id)).scalar() or 0
        bulgu = oturum.query(func.count(Finding.id)).scalar() or 0
        hedef = oturum.query(func.count(Target.id)).filter(Target.deleted_at.is_(None)).scalar() or 0
    calisan = len(request.app.state.motor.calisanlar())
    satirlar = [
        "# HELP vektor_scans_total Toplam tarama sayısı",
        "# TYPE vektor_scans_total counter",
        f"vektor_scans_total {tarama}",
        "# HELP vektor_findings_total Toplam bulgu sayısı",
        "# TYPE vektor_findings_total counter",
        f"vektor_findings_total {bulgu}",
        "# HELP vektor_targets_total Toplam hedef sayısı",
        "# TYPE vektor_targets_total gauge",
        f"vektor_targets_total {hedef}",
        "# HELP vektor_running_scans Çalışan tarama sayısı",
        "# TYPE vektor_running_scans gauge",
        f"vektor_running_scans {calisan}",
        "# HELP vektor_uptime_seconds Çalışma süresi",
        "# TYPE vektor_uptime_seconds gauge",
        f"vektor_uptime_seconds {int(time.time() - BASLANGIC)}",
    ]
    return "\n".join(satirlar) + "\n"


# ------------------------------------------------------------------ WebSocket

def _ws_yetki(request_oturum, kullanici, kanal: str) -> bool:
    if kanal == "system":
        return kullanici.role == "admin"
    if kanal.startswith("user:"):
        return kanal == f"user:{kullanici.id}" or kullanici.role == "admin"
    if kanal.startswith("scan:"):
        tarama = request_oturum.get(Scan, kanal.split(":", 1)[1])
        return bool(tarama and tarama.tenant_id == kullanici.tenant_id)
    if kanal.startswith("finding:"):
        bulgu = request_oturum.get(Finding, kanal.split(":", 1)[1])
        return bool(bulgu and bulgu.tenant_id == kullanici.tenant_id)
    return False


@app.websocket("/ws")
async def ws_ucu(ws: WebSocket, kanal: str = "system"):
    ayar = ws.app.state.ayar
    token = ws.query_params.get("token") or ws.cookies.get("vektor_at")
    govde = None
    if token:
        try:
            govde = token_coz(token, ayar, "erisim")
        except KimlikHatasi:
            govde = None
    if not govde:
        await ws.close(code=1008)
        return
    with ws.app.state.fabrika() as oturum:
        kullanici = oturum.get(User, govde.get("sub"))
        if not kullanici or not kullanici.is_active or kullanici.deleted_at:
            await ws.close(code=1008)
            return
        oturum_kaydi = None
        if govde.get("sid"):
            oturum_kaydi = oturum.query(ActiveSession).filter(ActiveSession.jti == govde.get("sid")).first()
        if (not oturum_kaydi or oturum_kaydi.revoked_at or oturum_kaydi.expires_at <= simdi()
                or oturum_kaydi.user_id != kullanici.id):
            await ws.close(code=1008)
            return
        if not _ws_yetki(oturum, kullanici, kanal):
            await ws.close(code=1008)
            return
    await ws.accept()
    await ws.app.state.ws.bagla(ws, kanal)
    try:
        await ws.send_json({"tip": "bagli", "kanal": kanal})
        mesajlar: list[float] = []
        while True:
            await ws.receive_text()
            an = time.monotonic()
            mesajlar = [t for t in mesajlar if an - t < 60]
            mesajlar.append(an)
            if len(mesajlar) > 100:
                await ws.close(code=1008)
                break
    except WebSocketDisconnect:
        pass
    except Exception as hata:
        log.debug("WebSocket hatası: %s", hata)
    finally:
        await ws.app.state.ws.ayir(ws, kanal)


# ------------------------------------------------------------------ arayüz

@app.get("/", response_class=HTMLResponse)
def ana_sayfa():
    with open(os.path.join(KOK, "arayuz", "index.html"), "r", encoding="utf-8") as dosya:
        return HTMLResponse(dosya.read())


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
