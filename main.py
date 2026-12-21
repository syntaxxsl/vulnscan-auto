# -*- coding: utf-8 -*-
"""FastAPI uygulaması: kimlik doğrulamalı API, WebSocket ve arayüz."""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import List, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response as HamResponse
from pydantic import BaseModel

from cekirdek import auth, db, raporlama
from cekirdek.ayar import KOK, yukle
from cekirdek.kayit import MODULLER, modul_bilgisi
from cekirdek.loglama import kayit_kur, logger_al
from cekirdek.motor import Motor, MotorHatasi
from cekirdek.ws import ws_manager


@asynccontextmanager
async def yasam(app: FastAPI):
    ayar = yukle()
    kayit_kur(os.environ.get("LOG_SEVIYE", "INFO"))
    log = logger_al("sunucu")
    db.db_ayarla(ayar.db_yolu)
    db.db_init()
    os.makedirs(ayar.rapor_dizini, exist_ok=True)
    app.state.ayar = ayar
    app.state.motor = Motor(ayar, ws_manager)
    log.info("Sunucu hazır: %s modül, %s eşzamanlılık sınırı", len(MODULLER), ayar.eszamanli_limit)
    if ayar.admin_pass == "admin":
        log.warning("Varsayılan yönetici şifresi kullanılıyor; ADMIN_PASS ortam değişkenini ayarlayın")
    if not ayar.etkin_proxy:
        log.warning("PROXY/TOR_PROXY tanımlı değil; HTTP istekleri sunucunun gerçek IP'sinden gider")
    yield
    log.info("Sunucu kapanıyor")


app = FastAPI(title="vulnscan-auto", docs_url=None, redoc_url=None, openapi_url=None, lifespan=yasam)


class GirisIstegi(BaseModel):
    kullanici: str
    sifre: str


class ScanRequest(BaseModel):
    hedefler: Optional[List[str]] = None


def kimlik(request: Request) -> str:
    ayar = request.app.state.ayar
    kullanici, _ = auth.istek_kimlik(request, ayar)
    if not kullanici:
        raise HTTPException(status_code=401, detail="Kimlik doğrulaması gerekli")
    return kullanici


def _son_tarama_id(motor, ayar) -> Optional[str]:
    if motor.durum.get("tarama_id"):
        return motor.durum["tarama_id"]
    gecmis = db.db_taramalar(1)
    return gecmis[0]["id"] if gecmis else None


@app.get("/healthz")
async def saglik():
    return {"durum": "ok"}


@app.post("/api/login")
async def giris(istek: GirisIstegi, response: Response, request: Request):
    ayar = request.app.state.ayar
    if not auth.sifre_dogrula(istek.kullanici, istek.sifre, ayar):
        db.db_audit_yaz(istek.kullanici, "giris_basarisiz", request.client.host if request.client else "")
        raise HTTPException(status_code=401, detail="Kullanıcı adı veya şifre hatalı")
    token = auth.token_uret(istek.kullanici, ayar)
    response.set_cookie(
        auth.COOKIE_AD, token, max_age=ayar.oturum_suresi, httponly=True, samesite="lax", path="/"
    )
    db.db_audit_yaz(istek.kullanici, "giris", request.client.host if request.client else "")
    return {"durum": "giris_basarili", "kullanici": istek.kullanici}


@app.post("/api/logout")
async def cikis(response: Response, request: Request, kullanici: str = Depends(kimlik)):
    response.delete_cookie(auth.COOKIE_AD, path="/")
    db.db_audit_yaz(kullanici, "cikis", "")
    return {"durum": "cikis_yapildi"}


@app.get("/api/durum")
async def api_durum(request: Request, kullanici: str = Depends(kimlik)):
    motor = request.app.state.motor
    tarama_id = _son_tarama_id(motor, request.app.state.ayar)
    return {
        "motor": motor.durum_bilgisi(),
        "tarama_id": tarama_id,
        "bulgular": db.db_rapor(tarama_id, 200) if tarama_id else [],
        "modul_durumlari": db.db_modul_durumlari(tarama_id, 300) if tarama_id else [],
    }


@app.post("/api/scan")
async def api_scan(req: ScanRequest, request: Request, kullanici: str = Depends(kimlik)):
    motor = request.app.state.motor
    try:
        sonuc = await motor.basla(req.hedefler, kullanici)
    except MotorHatasi as hata:
        db.db_audit_yaz(kullanici, "tarama_reddedildi", str(hata))
        raise HTTPException(status_code=400, detail=str(hata))
    return {"durum": "baslatildi", **sonuc}


@app.post("/api/scan/iptal")
async def api_iptal(request: Request, kullanici: str = Depends(kimlik)):
    motor = request.app.state.motor
    if not motor.iptal_et(kullanici):
        return {"durum": "calisan_tarama_yok"}
    return {"durum": "iptal_istendi"}


def _rapor_yaniti(request: Request, bicim: str, tarama_id: Optional[str]):
    bicim = (bicim or "json").lower()
    tarama_id = tarama_id or _son_tarama_id(request.app.state.motor, request.app.state.ayar)
    satirlar = db.db_rapor(tarama_id) if tarama_id else []
    if bicim == "csv":
        return HamResponse(
            content=raporlama.rapor_csv(satirlar),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": "attachment; filename=rapor.csv"},
        )
    if bicim == "html":
        return HTMLResponse(raporlama.rapor_html(satirlar, "vulnscan-auto Raporu"))
    if bicim == "json":
        return JSONResponse(
            content={"tarama_id": tarama_id, "bulgular": satirlar},
            headers={"Content-Disposition": "inline; filename=rapor.json"},
        )
    raise HTTPException(status_code=400, detail="Desteklenen biçimler: json, csv, html")


@app.get("/api/report")
async def api_report(request: Request, format: str = "json", tarama_id: Optional[str] = None,
                     kullanici: str = Depends(kimlik)):
    return _rapor_yaniti(request, format, tarama_id)


@app.get("/api/report/csv")
async def api_report_csv(request: Request, tarama_id: Optional[str] = None, kullanici: str = Depends(kimlik)):
    return _rapor_yaniti(request, "csv", tarama_id)


@app.get("/api/report/html")
async def api_report_html(request: Request, tarama_id: Optional[str] = None, kullanici: str = Depends(kimlik)):
    return _rapor_yaniti(request, "html", tarama_id)


@app.get("/api/report/json")
async def api_report_json(request: Request, tarama_id: Optional[str] = None, kullanici: str = Depends(kimlik)):
    return _rapor_yaniti(request, "json", tarama_id)


@app.get("/api/moduller")
async def api_moduller(request: Request, kullanici: str = Depends(kimlik)):
    ayar = request.app.state.ayar
    liste = []
    for modul in sorted(MODULLER.values(), key=lambda m: (ayar.modul_onceligi(m.MODUL_ADI, int(getattr(m, "ONCELIK", 50))), m.MODUL_ADI)):
        bilgi = modul_bilgisi(modul)
        bilgi["oncelik"] = ayar.modul_onceligi(bilgi["ad"], bilgi["oncelik"])
        bilgi["acik"] = ayar.modul_acik(bilgi["ad"])
        liste.append(bilgi)
    return {"moduller": liste}


@app.get("/api/modul-durumlari")
async def api_modul_durumlari(request: Request, tarama_id: Optional[str] = None, kullanici: str = Depends(kimlik)):
    tarama_id = tarama_id or _son_tarama_id(request.app.state.motor, request.app.state.ayar)
    return {"tarama_id": tarama_id, "durumlar": db.db_modul_durumlari(tarama_id, 500) if tarama_id else []}


@app.get("/api/audit")
async def api_audit(kullanici: str = Depends(kimlik)):
    return {"audit": db.db_audit(200)}


@app.get("/api/taramalar")
async def api_taramalar(kullanici: str = Depends(kimlik)):
    return {"taramalar": db.db_taramalar(50)}


@app.websocket("/ws")
async def websocket_ucu(ws: WebSocket):
    ayar = ws.app.state.ayar
    token = ws.cookies.get(auth.COOKIE_AD) or ws.query_params.get("token")
    kullanici = auth.token_dogrula(token, ayar) if token else None
    if not kullanici and ws.query_params.get("token") and ayar.api_token:
        if ws.query_params.get("token") == ayar.api_token:
            kullanici = "api"
    if not kullanici:
        await ws.close(code=1008)
        return
    await ws_manager.bagla(ws)
    motor = ws.app.state.motor
    tarama_id = _son_tarama_id(motor, ayar)
    try:
        await ws.send_json({"tip": "durum", "durum": motor.durum_bilgisi(), "tarama_id": tarama_id})
        if tarama_id:
            await ws.send_json({"tip": "bulgular", "tarama_id": tarama_id, "bulgular": db.db_rapor(tarama_id, 200)})
            await ws.send_json({"tip": "modul_durumlari", "tarama_id": tarama_id,
                                "durumlar": db.db_modul_durumlari(tarama_id, 300)})
    except Exception:
        ws_manager.ayir(ws)
        return
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.ayir(ws)
    except Exception as hata:
        logger_al("ws").debug("WebSocket okuma hatası: %s", hata)
        ws_manager.ayir(ws)


@app.get("/", response_class=HTMLResponse)
async def index():
    with open(os.path.join(KOK, "arayuz", "index.html"), "r", encoding="utf-8") as dosya:
        return dosya.read()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
