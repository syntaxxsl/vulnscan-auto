# -*- coding: utf-8 -*-
import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture
def istemci(monkeypatch, tmp_path):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ADMIN_USER", "admin")
    monkeypatch.setenv("ADMIN_PASS", "test-sifre-123")
    monkeypatch.setenv("API_TOKEN", "api-token-123")
    monkeypatch.setenv("OZEL_AG_IZIN", "false")
    monkeypatch.setenv("KESIF_ACIK", "false")
    monkeypatch.setenv("LOG_SEVIYE", "ERROR")
    with TestClient(main.app) as c:
        yield c


def giris(c):
    yanit = c.post("/api/login", json={"kullanici": "admin", "sifre": "test-sifre-123"})
    assert yanit.status_code == 200
    return yanit


def test_saglik_ve_arayuz(istemci):
    assert istemci.get("/healthz").json() == {"durum": "ok"}
    yanit = istemci.get("/")
    assert yanit.status_code == 200 and "vulnscan-auto" in yanit.text
    assert "girisForm" in yanit.text


def test_kimlik_dogrulamasi(istemci):
    assert istemci.get("/api/durum").status_code == 401
    assert istemci.post("/api/scan", json={"hedefler": ["https://example.com"]}).status_code == 401
    assert istemci.get("/api/moduller").status_code == 401
    yanlis = istemci.post("/api/login", json={"kullanici": "admin", "sifre": "yanlis"})
    assert yanlis.status_code == 401

    giris(istemci)
    assert istemci.get("/api/durum").status_code == 200
    assert istemci.get("/api/moduller").status_code == 200
    assert istemci.post("/api/logout").status_code == 200
    assert istemci.get("/api/durum").status_code == 401


def test_api_token_ile_erisim(istemci):
    assert istemci.get("/api/durum", headers={"X-API-Token": "yanlis"}).status_code == 401
    yanit = istemci.get("/api/durum", headers={"X-API-Token": "api-token-123"})
    assert yanit.status_code == 200
    bearer = istemci.get("/api/moduller", headers={"Authorization": "Bearer api-token-123"})
    assert bearer.status_code == 200


def test_modul_listesi(istemci):
    giris(istemci)
    veri = istemci.get("/api/moduller").json()
    adlar = {m["ad"] for m in veri["moduller"]}
    assert len(adlar) == 25 and "dizin" in adlar and "rapor" in adlar
    dizin = [m for m in veri["moduller"] if m["ad"] == "dizin"][0]
    assert dizin["acik"] is True and "aciklama" in dizin and "oncelik" in dizin


def test_scan_ssrf_ve_eksik_hedef_reddedilir(istemci):
    giris(istemci)
    yanit = istemci.post("/api/scan", json={"hedefler": ["http://127.0.0.1/"]})
    assert yanit.status_code == 400
    assert "Geçerli hedef yok" in yanit.json()["detail"]
    bos = istemci.post("/api/scan", json={})
    assert bos.status_code == 400
    assert "keşif" in bos.json()["detail"].lower()
    iptal = istemci.post("/api/scan/iptal")
    assert iptal.status_code == 200 and iptal.json()["durum"] == "calisan_tarama_yok"


def test_rapor_bicimleri_ve_audit(istemci):
    giris(istemci)
    json_y = istemci.get("/api/report")
    assert json_y.status_code == 200 and "bulgular" in json_y.json()
    csv_y = istemci.get("/api/report/csv")
    assert csv_y.status_code == 200 and csv_y.headers["content-type"].startswith("text/csv")
    assert "bulgu" in csv_y.text
    html_y = istemci.get("/api/report/html")
    assert html_y.status_code == 200 and "<html" in html_y.text.lower()
    farkli = istemci.get("/api/report?format=xml")
    assert farkli.status_code == 400
    audit = istemci.get("/api/audit").json()["audit"]
    assert any(a["islem"] == "giris" and a["aktor"] == "admin" for a in audit)
    assert istemci.get("/api/taramalar").status_code == 200
    assert istemci.get("/api/modul-durumlari").status_code == 200


def test_websocket_kimlik_ve_durum(istemci):
    with pytest.raises(Exception):
        with istemci.websocket_connect("/ws") as ws:
            ws.receive_json()
    giris(istemci)
    with istemci.websocket_connect("/ws") as ws:
        ilk = ws.receive_json()
        assert ilk["tip"] == "durum"
        assert ilk["durum"]["calisiyor"] is False
