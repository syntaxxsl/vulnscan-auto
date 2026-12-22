# -*- coding: utf-8 -*-
"""Güvenli web tespit modülleri (sqli, xss, ssrf) testleri: sahte hedefle uçtan uca."""
from __future__ import annotations

import asyncio
import threading
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from vektor.baglam import Baglam
from vektor.istemci import session_olustur


class ZafiyetHedefi(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        parca = urlsplit(self.path)
        q = {k: v[-1] for k, v in parse_qs(parca.query, keep_blank_values=True).items()}
        govde = self._govde(parca.path, q)
        ham = govde.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(ham)))
        self.end_headers()
        self.wfile.write(ham)

    def _govde(self, yol: str, q: dict) -> str:
        if yol == "/":
            return ("<html><body><h1>Test</h1>"
                    "<form action='/ara' method='get'><input name='s' value=''>"
                    "<input type='password' name='sifre'><button type='submit'>Ara</button></form>"
                    "</body></html>")
        if yol == "/ara":
            s = q.get("s", "")
            if "'" in s:
                return "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
            if '"><vktx>' in s:
                return f"<html><body>Sonuc: {s}</body></html>"
            return f"<html><body>Sonuc: {escape(s)}</body></html>"
        if yol == "/sqli":
            deger = q.get("id", "")
            if "'" in deger or '"' in deger:
                return "Warning: mysql_fetch_array(): You have an error in your SQL syntax near '" + escape(deger) + "'"
            return "<html><body>Kayit: " + escape(deger) + "</body></html>"
        if yol == "/mantik":
            deger = q.get("id", "")
            if "AND '1'='2" in deger:
                return "Kayit bulunamadi."
            return "<html><body>Kayit listesi: " + escape(deger) + " " + ("x" * 200) + "</body></html>"
        if yol == "/xss":
            deger = q.get("q", "")
            if '"><vktx>' in deger:
                return f"<html><body>Sonuc: {deger}</body></html>"
            return f"<html><body>Sonuc: {escape(deger)}</body></html>"
        if yol == "/ssrf":
            deger = q.get("url", "")
            if "vktr-ssrf.invalid" in deger:
                return "cURL error: Could not resolve host: vktr-ssrf.invalid"
            if "127.0.0.1:1" in deger:
                return "cURL error: Connection refused"
            return "<html><body>Icerik yuklendi.</body></html>"
        if yol == "/shell.php":
            return "<?php eval($_POST['cmd']); ?>"
        if yol == "/temiz":
            return f"<html><body>Sonuc: {escape(q.get('q', ''))}</body></html>"
        if yol == "/baglantili":
            return ("<html><body><a href='/sqli?id=1'>Detay</a>"
                    "<a href='/sil?delete=1'>Sil</a></body></html>")
        return "bulunamadi"

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def zafiyet_hedefi():
    sunucu = ThreadingHTTPServer(("127.0.0.1", 0), ZafiyetHedefi)
    port = sunucu.server_address[1]
    iplik = threading.Thread(target=sunucu.serve_forever, daemon=True)
    iplik.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        sunucu.shutdown()
        sunucu.server_close()


def _calistir(modul_adi: str, url: str, ayar):
    from vektor.moduller import modulleri_al

    modul = modulleri_al()[modul_adi]

    async def git():
        async with session_olustur(ayar) as oturum:
            ctx = Baglam(ayar, url, oturum)
            ctx.modul = modul_adi
            await modul.calistir(url, ctx)
            return ctx.bulgular

    return asyncio.run(git())


def test_modul_bilgileri():
    from vektor.moduller import modulleri_al, modul_bilgisi

    moduller = modulleri_al()
    for ad in ("sqli", "xss", "ssrf", "webshell"):
        assert ad in moduller, ad
        bilgi = modul_bilgisi(moduller[ad])
        assert bilgi["pasif"] is False and bilgi["kapsam_gerekli"] is True
        assert bilgi["eklenti"] is False


def test_sqli_hata_tabanli_ve_mantiksal(zafiyet_hedefi, ayar):
    bulgular = _calistir("sqli", f"{zafiyet_hedefi}/sqli?id=1", ayar)
    assert len(bulgular) == 1
    assert bulgular[0]["severity"] == "high" and "id" in bulgular[0]["title"]
    assert bulgular[0]["cwe"] == "CWE-89"
    assert "sql syntax" in bulgular[0]["evidence_text"].lower()

    bulgular = _calistir("sqli", f"{zafiyet_hedefi}/mantik?id=1", ayar)
    assert len(bulgular) == 1
    assert bulgular[0]["severity"] == "medium" and "mantıksal" in bulgular[0]["title"]

    assert _calistir("sqli", f"{zafiyet_hedefi}/temiz?q=merhaba", ayar) == []


def test_sqli_sayfa_baglantisi_ve_riskli_baglanti_atlanir(zafiyet_hedefi, ayar):
    bulgular = _calistir("sqli", f"{zafiyet_hedefi}/baglantili", ayar)
    assert len(bulgular) == 1
    assert "id parametresi" in bulgular[0]["title"] and "bağlantı" in bulgular[0]["evidence_text"]
    assert all("delete" not in b["title"] and "delete" not in b["evidence_text"] for b in bulgular)


def test_sqli_get_formu(zafiyet_hedefi, ayar):
    bulgular = _calistir("sqli", f"{zafiyet_hedefi}/", ayar)
    assert len(bulgular) == 1
    assert bulgular[0]["severity"] == "high" and "s parametresi" in bulgular[0]["title"]
    assert "sifre" not in bulgular[0]["title"]


def test_xss_yansima(zafiyet_hedefi, ayar):
    bulgular = _calistir("xss", f"{zafiyet_hedefi}/xss?q=merhaba", ayar)
    assert len(bulgular) == 1
    assert bulgular[0]["severity"] == "medium" and "q parametresi" in bulgular[0]["title"]
    assert bulgular[0]["cwe"] == "CWE-79"
    assert "<script" not in bulgular[0]["evidence_text"].lower()

    bulgular = _calistir("xss", f"{zafiyet_hedefi}/", ayar)
    assert len(bulgular) == 1 and "s parametresi" in bulgular[0]["title"]

    assert _calistir("xss", f"{zafiyet_hedefi}/temiz?q=merhaba", ayar) == []


def test_ssrf_suphesi(zafiyet_hedefi, ayar):
    bulgular = _calistir("ssrf", f"{zafiyet_hedefi}/ssrf?url=http://example.com/", ayar)
    assert len(bulgular) == 1
    assert bulgular[0]["severity"] == "medium" and "url parametresi" in bulgular[0]["title"]
    assert bulgular[0]["cwe"] == "CWE-918"

    assert _calistir("ssrf", f"{zafiyet_hedefi}/temiz?q=merhaba", ayar) == []


def test_webshell_mevcut_dosya_tespiti(zafiyet_hedefi, ayar):
    bulgular = _calistir("webshell", f"{zafiyet_hedefi}/", ayar)
    assert len(bulgular) == 1
    assert bulgular[0]["severity"] == "high" and "/shell.php" in bulgular[0]["title"]
    assert bulgular[0]["cwe"] == "CWE-506"
    assert "eval" in bulgular[0]["evidence_text"].lower() or "imza" in bulgular[0]["evidence_text"].lower()
    assert "$_POST" not in bulgular[0]["evidence_text"]  # içerik dışarı aktarılmaz
