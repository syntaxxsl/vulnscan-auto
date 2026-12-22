# -*- coding: utf-8 -*-
"""Test yardımcıları: geçici veritabanı, sahte hedef sunucusu, TestClient."""
from __future__ import annotations

import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class SahteHedef(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        govde = b"<html><body><h1>Test hedefi</h1><a href='/hakkinda'>Hakkinda</a></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(govde)))
        self.send_header("Server", "TestServer/1.2.3")
        self.end_headers()
        self.wfile.write(govde)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="session")
def sahte_hedef():
    sunucu = ThreadingHTTPServer(("127.0.0.1", 0), SahteHedef)
    port = sunucu.server_address[1]
    iplik = threading.Thread(target=sunucu.serve_forever, daemon=True)
    iplik.start()
    try:
        yield {"url": f"http://127.0.0.1:{port}/", "port": port}
    finally:
        sunucu.shutdown()
        sunucu.server_close()


@pytest.fixture
def ayar(tmp_path):
    from vektor.ayar import Ayarlar

    a = Ayarlar(
        data_dir=str(tmp_path),
        veritabani_url=f"sqlite:///{tmp_path}/test.db",
        gizli_anahtar="test-gizli-anahtar-uzun-ve-rastgele-1234567890",
        admin_eposta="admin@test.local",
        admin_sifre="Test!2345",
        ozel_ag_izin=True,
        eszamanli_limit=4,
        modul_zaman_asimi=8.0,
        istek_zaman_asimi=4.0,
        en_cok_hedef=10,
        deneme_sayisi=1,
    )
    a.rapor_dizini = os.path.join(str(tmp_path), "raporlar")
    os.makedirs(a.rapor_dizini, exist_ok=True)
    return a


@pytest.fixture
def veritabani(ayar):
    from vektor.db import motor_olustur, oturum_fabrikasi, tablolari_kur
    from vektor.kurulum import baslangic_kur

    engine = motor_olustur(ayar.veritabani_url)
    tablolari_kur(engine)
    fabrika = oturum_fabrikasi(engine)
    baslangic_kur(ayar, fabrika)
    try:
        yield {"engine": engine, "fabrika": fabrika, "ayar": ayar}
    finally:
        engine.dispose()


@pytest.fixture
def istemci(tmp_path, monkeypatch, sahte_hedef):
    from fastapi.testclient import TestClient
    import main

    monkeypatch.setenv("VEKTOR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("VEKTOR_DB_URL", f"sqlite:///{tmp_path}/api.db")
    monkeypatch.setenv("VEKTOR_SECRET_KEY", "api-test-anahtari-0123456789-abcdefghij")
    monkeypatch.setenv("VEKTOR_ADMIN_EMAIL", "admin@test.local")
    monkeypatch.setenv("VEKTOR_ADMIN_PASSWORD", "Test!2345")
    monkeypatch.setenv("VEKTOR_OZEL_AG_IZIN", "true")
    monkeypatch.setenv("VEKTOR_ADMIN_NAME", "Test Yönetici")
    with TestClient(main.app) as c:
        yield c


def giris_yap(istemci, eposta="admin@test.local", sifre="Test!2345", totp=None):
    govde = {"email": eposta, "password": sifre}
    if totp:
        govde["totp_code"] = totp
    y = istemci.post("/api/auth/login", json=govde)
    assert y.status_code == 200, y.text
    return y.json()


def tarama_bekle(istemci, scan_id, sure=20.0):
    bitis = time.time() + sure
    while time.time() < bitis:
        y = istemci.get(f"/api/scans/{scan_id}")
        assert y.status_code == 200
        veri = y.json()
        if veri["status"] not in ("pending", "running"):
            return veri
        time.sleep(0.1)
    raise AssertionError("Tarama zamanında bitmedi")
