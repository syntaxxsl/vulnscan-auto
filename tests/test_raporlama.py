# -*- coding: utf-8 -*-
import csv
import io
import json

from cekirdek import raporlama


def ornek_satirlar():
    return [
        {
            "id": 1,
            "tarama_id": "t1",
            "hedef": "https://example.com/",
            "url": "https://example.com/.env",
            "modul": "dizin",
            "kategori": "web",
            "tip": "bulgu",
            "bulgu": "Açık yol: <script>alert(1)</script>",
            "kanit": "kanıt <b>x</b>",
            "onem": "kritik",
            "zaman": "2026-01-01 10:00:00",
        }
    ]


def test_html_kacis_yapar():
    cikti = raporlama.rapor_html(ornek_satirlar(), "Rapor <x>")
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in cikti
    assert "<script>alert(1)</script>" not in cikti
    assert "&lt;b&gt;x&lt;/b&gt;" in cikti
    assert "Rapor &lt;x&gt;" in cikti
    assert "kritik" in cikti


def test_csv_kolonlari():
    cikti = raporlama.rapor_csv(ornek_satirlar())
    satirlar = list(csv.DictReader(io.StringIO(cikti)))
    assert len(satirlar) == 1
    assert set(satirlar[0].keys()) == set(raporlama.KOLONLAR)
    assert satirlar[0]["modul"] == "dizin" and satirlar[0]["onem"] == "kritik"


def test_json_ve_bos_liste():
    veri = json.loads(raporlama.rapor_json(ornek_satirlar(), {"hedef": "x"}))
    assert veri["tarama"]["hedef"] == "x" and len(veri["bulgular"]) == 1
    assert "olusturma" in veri
    bos = raporlama.rapor_csv([])
    assert bos.strip() == ",".join(raporlama.KOLONLAR)
