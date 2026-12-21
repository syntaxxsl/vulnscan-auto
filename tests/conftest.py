# -*- coding: utf-8 -*-
import asyncio
import base64
import json

import aiohttp
import pytest
from aiohttp import web

from cekirdek import db
from cekirdek.ayar import Ayar
from cekirdek.baglam import Baglam
from cekirdek.loglama import kayit_kur
from cekirdek.onbellek import Onbellek

kayit_kur("WARNING")


def b64(metin: str) -> str:
    return base64.b64decode(metin).decode("utf-8")


def jwt_uret(baslik: dict, govde: dict, imza: str = "") -> str:
    def parca(veri):
        return base64.urlsafe_b64encode(json.dumps(veri).encode("utf-8")).decode("ascii").rstrip("=")

    return f"{parca(baslik)}.{parca(govde)}.{imza}"


class SahteWS:
    def __init__(self):
        self.mesajlar = []

    async def yayinla(self, mesaj):
        self.mesajlar.append(mesaj)


@pytest.fixture
def ayar(tmp_path):
    a = Ayar(
        data_dir=str(tmp_path),
        db_yolu=str(tmp_path / "test.db"),
        rapor_dizini=str(tmp_path / "raporlar"),
        ozel_ag_izin=True,
        admin_user="admin",
        admin_pass="gizli-sifre",
        api_token="api-anahtar",
        deneme_sayisi=2,
        deneme_bekleme=0.01,
        istek_zaman_asimi=5.0,
        modul_zaman_asimi=5.0,
        onbellek_ttl=60.0,
    )
    a.gizli_anahtar = "test-anahtari"
    db.db_init(a.db_yolu)
    return a


@pytest.fixture
def sahte_ws():
    return SahteWS()


@pytest.fixture
async def oturum():
    async with aiohttp.ClientSession() as s:
        yield s


@pytest.fixture
def baglam(ayar, sahte_ws, oturum):
    def _yap(hedef, modul=None, tarama_id="t1"):
        b = Baglam(ayar, tarama_id, hedef, oturum, sahte_ws, Onbellek(ayar.onbellek_ttl), asyncio.Event())
        if modul is not None:
            b.modul_ata(modul)
        return b

    return _yap


@pytest.fixture
async def yerel_sunucu():
    durum = {"ana_sayac": 0, "sinir_sayac": 0}
    lfi_imzasi = b64("cm9vdDp4OjA6MA==")
    sizinti_metni = (
        "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n"
        "AIza" + "A" * 35 + "\n"
        + b64("NDExMSAxMTExIDExMTEgMTExMQ==") + "\n"
        + b64("MTAwMDAwMDAxNDY=") + "\n"
    )

    async def ana(request):
        durum["ana_sayac"] += 1
        if "q" in request.query:
            return web.Response(text=request.query["q"], content_type="text/html")
        metin = (
            "<html><body><p>host: %s</p>"
            "<a href='/hakkinda'>Hakkinda</a><form action='/ara'></form></body></html>"
        ) % request.host
        yanit = web.Response(text=metin, content_type="text/html")
        yanit.set_cookie("oturum", "duz-deger")  # HttpOnly yok, Secure yok
        yanit.set_cookie("jeton", jwt_uret({"alg": "none", "typ": "JWT"}, {"kullanici": "admin"}))
        return yanit

    async def env_acik(request):
        return web.Response(text="SECRET=1", content_type="text/plain")

    async def bulunamadi(request):
        return web.Response(text="yok", status=404)

    async def yasak(request):
        return web.Response(text="yasak", status=403)

    async def yonlendir(request):
        raise web.HTTPFound(location="/wp-login")

    async def graphql(request):
        return web.json_response({"data": {"__schema": {"types": [{"name": "Query"}]}}})

    async def oauth(request):
        raise web.HTTPFound(location=request.query.get("redirect_uri", "/"))

    async def cors(request):
        yanit = web.Response(text="ok")
        yanit.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin", "")
        yanit.headers["Access-Control-Allow-Credentials"] = "true"
        return yanit

    async def sinirli(request):
        durum["sinir_sayac"] += 1
        if durum["sinir_sayac"] >= 3:
            return web.Response(text="cok fazla", status=429, headers={"Retry-After": "30"})
        return web.Response(text="tamam")

    async def sizinti(request):
        return web.Response(text=sizinti_metni, content_type="text/html")

    async def hs256(request):
        yanit = web.Response(text="imzali", content_type="text/html")
        yanit.set_cookie("hs", jwt_uret({"alg": "HS256", "typ": "JWT"}, {"kullanici": "admin"}, "imza"))
        return yanit

    async def yavas(request):
        await asyncio.sleep(1.5)
        return web.Response(text="yavas")

    async def lfi(request):
        if "page" in request.query or "file" in request.query:
            return web.Response(text="kullanici\n" + lfi_imzasi + "\n", content_type="text/plain")
        return web.Response(text="ana", content_type="text/html")

    app = web.Application()
    app.router.add_get("/", ana)
    app.router.add_get("/index.php", lfi)
    app.router.add_get("/.env", env_acik)
    app.router.add_get("/backup.sql", bulunamadi)
    app.router.add_get("/admin", yasak)
    app.router.add_get("/wp-admin", yonlendir)
    app.router.add_post("/graphql", graphql)
    app.router.add_get("/oauth/authorize", oauth)
    app.router.add_get("/cors", cors)
    app.router.add_get("/sinirli", sinirli)
    app.router.add_get("/guvenli-cerez", ana)
    app.router.add_get("/sizinti", sizinti)
    app.router.add_get("/hs256", hs256)
    app.router.add_get("/yavas", yavas)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = runner.addresses[0][1]
    try:
        yield {"url": f"http://127.0.0.1:{port}", "port": port, "durum": durum}
    finally:
        await runner.cleanup()
